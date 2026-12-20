//! Trust bundle / issuer keyset 接收与持久化（peer 侧）。
//!
//! - 落盘：`trust_bundle_store` + sidecar `*.revision`（0600，`O_EXCL` 临时文件 + rename）
//! - `revision` / `generation` 严格单调；同/低版本幂等返回 `applied=false`
//! - 验签公钥：`trust_bundle_verifier_keys`（未配时回退 `issuer_public_keys`）
//! - keyset 更新必须由接入时 pin 的 root 公钥验签（online 钥不能自签）

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::watch;
use wist_auth::signing::{SignatureAlgorithm, VerifierKey};
use wist_auth::trust_bundle::{
    BundleError, IssuerKeySet, IssuerRootState, KeyPurpose, KeyStatus, TrustBundle,
    issuer_root_state_path, keyset_root_keys, verify_bundle_with_keysets, verify_keyset,
};

use crate::config::Config;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustError {
    Bundle(BundleError),
    KeysetVerifyFailed,
    KeysetGenerationStale,
    Store(String),
}

impl TrustError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Bundle(error) => error.code(),
            Self::KeysetVerifyFailed => "issuer_keys_verify_failed",
            Self::KeysetGenerationStale => "issuer_keys_generation_stale",
            Self::Store(_) => "trust_bundle_store_unavailable",
        }
    }

    pub fn status(&self) -> u16 {
        match self {
            Self::Store(_) => 503,
            _ => 400,
        }
    }
}

impl std::fmt::Display for TrustError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bundle(error) => write!(f, "{error}"),
            Self::KeysetVerifyFailed => write!(
                f,
                "issuer keyset signature does not verify with the pinned issuer root key"
            ),
            Self::KeysetGenerationStale => write!(
                f,
                "issuer keyset generation is older than the generation already trusted"
            ),
            Self::Store(reason) => write!(f, "trust state store error: {reason}"),
        }
    }
}

impl std::error::Error for TrustError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyResult {
    pub revision: u64,
    pub accepted: bool,
    pub applied: bool,
}

#[derive(Default)]
struct TrustState {
    bundle: Option<Arc<TrustBundle>>,
    revision: u64,
    keyset_generation: u64,
    keyset: Option<IssuerKeySet>,
    /// 当前信任的 root 集合（可由 root-signed keyset 的 `roots` 元数据自动更新）。
    root_keys: Vec<VerifierKey>,
    /// 持久化 root 状态/最后一次采纳的 keyset 代次（单调不回退）。
    root_generation: u64,
    verifier_keys: Vec<VerifierKey>,
    /// 凭据验签公钥（来自 keyset 的 credential 用途钥；无 keyset 时回退 base）。
    credential_keys: Vec<VerifierKey>,
}

pub(crate) struct TrustRuntime {
    bundle_path: Option<PathBuf>,
    keyset_path: Option<PathBuf>,
    root_state_path: Option<PathBuf>,
    base_verifier_keys: Vec<VerifierKey>,
    credential_base: Vec<VerifierKey>,
    state: Mutex<TrustState>,
    tx: watch::Sender<Option<Arc<TrustBundle>>>,
}

impl TrustRuntime {
    pub(crate) fn open(config: &Config) -> Self {
        let base_verifier_keys = if config.trust_bundle_verifier_keys.is_empty() {
            config.issuer_public_keys.clone()
        } else {
            config.trust_bundle_verifier_keys.clone()
        };
        let root_state_path = config
            .trust_bundle_store
            .as_ref()
            .map(|path| issuer_root_state_path(path));
        let pinned_roots = config.issuer_root_keys.clone();
        let (root_keys, root_generation) =
            match root_state_path.as_deref().and_then(load_root_state) {
                Some((generation, persisted)) => (persisted, generation),
                None => (pinned_roots, 0),
            };
        let keyset_path = config.trust_keyset_store.clone().or_else(|| {
            config
                .trust_bundle_store
                .as_ref()
                .map(|path| path.with_extension("issuer-keys.json"))
        });
        let mut state = TrustState {
            root_keys: root_keys.clone(),
            root_generation,
            verifier_keys: base_verifier_keys.clone(),
            credential_keys: config.issuer_public_keys.clone(),
            ..TrustState::default()
        };
        // keyset 先加载（可能提供 trust-bundle 验签钥），再由 bundle 加载校验。
        if let Some(path) = &keyset_path {
            match fs::read_to_string(path) {
                Ok(text) => match serde_json::from_str::<IssuerKeySet>(&text) {
                    Ok(keyset) => {
                        if verify_keyset(&keyset, &state.root_keys) {
                            if let Err(error) =
                                adopt_keyset_roots(&mut state, &keyset, root_state_path.as_deref())
                            {
                                log::warn!("persist issuer root state failed: {error}");
                            }
                            state.keyset_generation = keyset.generation;
                            state.verifier_keys =
                                rebuild_verifier_keys(&base_verifier_keys, Some(&keyset));
                            state.credential_keys =
                                rebuild_credential_keys(&config.issuer_public_keys, Some(&keyset));
                            state.keyset = Some(keyset);
                        } else {
                            log::error!(
                                "issuer keyset at {} failed root verification; ignoring",
                                path.display()
                            );
                        }
                    }
                    Err(err) => log::error!(
                        "parse issuer keyset {} failed: {err}; ignoring",
                        path.display()
                    ),
                },
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => log::error!(
                    "read issuer keyset {} failed: {err}; ignoring",
                    path.display()
                ),
            }
        }
        if let Some(path) = &config.trust_bundle_store {
            state.revision = read_sidecar_revision(path).unwrap_or(0);
            match fs::read_to_string(path) {
                Ok(text) => match serde_json::from_str::<TrustBundle>(&text) {
                    Ok(bundle) => {
                        if bundle.revision < state.revision {
                            log::error!(
                                "trust bundle at {} revision {} is behind sidecar revision {}; ignoring",
                                path.display(),
                                bundle.revision,
                                state.revision
                            );
                        } else {
                            match verify_bundle_with_keysets(
                                &bundle,
                                &state.root_keys,
                                &state.verifier_keys,
                                now_unix(),
                            ) {
                                Ok(Some(keyset)) => {
                                    if keyset.generation < state.keyset_generation {
                                        log::error!(
                                            "trust bundle at {} carries stale issuer keyset generation {} (current {}); ignoring",
                                            path.display(),
                                            keyset.generation,
                                            state.keyset_generation
                                        );
                                    } else {
                                        if keyset.generation > state.keyset_generation
                                            || state.keyset.is_none()
                                        {
                                            if let Err(error) = adopt_keyset_roots(
                                                &mut state,
                                                &keyset,
                                                root_state_path.as_deref(),
                                            ) {
                                                log::warn!(
                                                    "persist issuer root state failed: {error}"
                                                );
                                            }
                                            if keyset.generation > state.keyset_generation
                                                && let Some(keyset_path) = &keyset_path
                                                && let Err(error) =
                                                    persist_keyset(keyset_path, &keyset)
                                            {
                                                log::warn!(
                                                    "persist issuer keyset from bundle at {} failed: {error}",
                                                    keyset_path.display()
                                                );
                                            }
                                            state.keyset_generation = keyset.generation;
                                            state.verifier_keys = rebuild_verifier_keys(
                                                &base_verifier_keys,
                                                Some(&keyset),
                                            );
                                            state.credential_keys = rebuild_credential_keys(
                                                &config.issuer_public_keys,
                                                Some(&keyset),
                                            );
                                            state.keyset = Some(keyset);
                                        }
                                        state.revision = bundle.revision;
                                        state.bundle = Some(Arc::new(bundle));
                                    }
                                }
                                Ok(None) => {
                                    state.revision = bundle.revision;
                                    state.bundle = Some(Arc::new(bundle));
                                }
                                Err(error) => log::error!(
                                    "trust bundle at {} failed verification ({error}); ignoring",
                                    path.display()
                                ),
                            }
                        }
                    }
                    Err(err) => log::error!(
                        "parse trust bundle {} failed: {err}; ignoring",
                        path.display()
                    ),
                },
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => log::error!(
                    "read trust bundle {} failed: {err}; ignoring",
                    path.display()
                ),
            }
        }
        let initial = state.bundle.clone();
        let (tx, _rx) = watch::channel(initial);
        Self {
            bundle_path: config.trust_bundle_store.clone(),
            keyset_path,
            root_state_path,
            base_verifier_keys,
            credential_base: config.issuer_public_keys.clone(),
            state: Mutex::new(state),
            tx,
        }
    }

    pub(crate) fn supported(&self) -> bool {
        self.bundle_path.is_some()
    }

    pub(crate) fn bundle(&self) -> Option<Arc<TrustBundle>> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .bundle
            .clone()
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<Option<Arc<TrustBundle>>> {
        self.tx.subscribe()
    }

    pub(crate) fn revision(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .revision
    }

    pub(crate) fn keyset_generation(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keyset_generation
    }

    pub(crate) fn supported_algorithms(&self) -> Vec<&'static str> {
        vec![
            SignatureAlgorithm::Ed25519.as_str(),
            SignatureAlgorithm::EcdsaP384Sha384.as_str(),
        ]
    }

    /// 是否具备验证「bundle 内嵌 keyset」的能力：已配置 bundle 接收且 pin 过 root 公钥。
    pub(crate) fn bundle_issuer_keys_supported(&self) -> bool {
        self.supported()
            && !self
                .state
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .root_keys
                .is_empty()
    }

    /// 是否支持从 root-signed keyset 自动采纳新的 root 集合（自动 root 轮换）。
    pub(crate) fn root_rotation_supported(&self) -> bool {
        self.bundle_issuer_keys_supported()
    }

    /// 当前生效的凭据验签公钥（宿主在 keyset 更新时同步给 credential store）。
    pub(crate) fn credential_keys(&self) -> Vec<VerifierKey> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .credential_keys
            .clone()
    }

    pub(crate) fn apply_bundle(&self, bundle: TrustBundle) -> Result<ApplyResult, TrustError> {
        if self.bundle_path.is_none() {
            return Err(TrustError::Store(
                "trust bundle store is not configured".to_string(),
            ));
        }
        let now = now_unix();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // 1) 先按 bundle 自带 keyset（由 pinned root 验）或旧态公钥验外层签名。
        let verified_keyset =
            verify_bundle_with_keysets(&bundle, &state.root_keys, &state.verifier_keys, now)
                .map_err(TrustError::Bundle)?;
        if bundle.revision < state.revision
            || (bundle.revision == state.revision && state.bundle.is_some())
        {
            let current = state.revision;
            return Ok(ApplyResult {
                revision: current,
                accepted: true,
                applied: false,
            });
        }
        // 2) bundle 内嵌的 keyset 已由 root 验过：拒绝代次回退，更高代次则更新公钥集。
        let mut new_keyset: Option<IssuerKeySet> = None;
        if let Some(keyset) = verified_keyset {
            if keyset.generation < state.keyset_generation {
                return Err(TrustError::KeysetGenerationStale);
            }
            if keyset.generation > state.keyset_generation || state.keyset.is_none() {
                new_keyset = Some(keyset);
            }
        }
        if let Some(keyset) = &new_keyset
            && let Err(error) =
                adopt_keyset_roots(&mut state, keyset, self.root_state_path.as_deref())
        {
            return Err(error);
        }
        // 3) 原子落盘 bundle + sidecar revision。
        let path = self.bundle_path.as_ref().expect("checked above");
        let text = serde_json::to_string_pretty(&bundle)
            .map_err(|err| TrustError::Store(format!("serialize trust bundle: {err}")))?;
        write_atomic(path, text.as_bytes(), 0o640)?;
        let sidecar = sidecar_path(path);
        write_atomic(&sidecar, bundle.revision.to_string().as_bytes(), 0o600)?;
        if let (Some(keyset), Some(keyset_path)) = (&new_keyset, &self.keyset_path) {
            persist_keyset(keyset_path, keyset)?;
        }
        if let Some(keyset) = new_keyset {
            state.keyset_generation = keyset.generation;
            state.verifier_keys = rebuild_verifier_keys(&self.base_verifier_keys, Some(&keyset));
            state.credential_keys = rebuild_credential_keys(&self.credential_base, Some(&keyset));
            state.keyset = Some(keyset);
        }
        state.revision = bundle.revision;
        let arc = Arc::new(bundle);
        state.bundle = Some(arc.clone());
        drop(state);
        let _ = self.tx.send(Some(arc));
        Ok(ApplyResult {
            revision: self.revision(),
            accepted: true,
            applied: true,
        })
    }

    pub(crate) fn apply_keyset(&self, keyset: IssuerKeySet) -> Result<ApplyResult, TrustError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !verify_keyset(&keyset, &state.root_keys) {
            return Err(TrustError::KeysetVerifyFailed);
        }
        if keyset.generation <= state.keyset_generation {
            return Ok(ApplyResult {
                revision: state.keyset_generation,
                accepted: true,
                applied: false,
            });
        }
        if let Some(path) = &self.keyset_path {
            persist_keyset(path, &keyset)?;
        }
        adopt_keyset_roots(&mut state, &keyset, self.root_state_path.as_deref())?;
        state.verifier_keys = rebuild_verifier_keys(&self.base_verifier_keys, Some(&keyset));
        state.credential_keys = rebuild_credential_keys(&self.credential_base, Some(&keyset));
        state.keyset_generation = keyset.generation;
        state.keyset = Some(keyset);
        Ok(ApplyResult {
            revision: state.keyset_generation,
            accepted: true,
            applied: true,
        })
    }
}

/// 用 keyset 重算 trust-bundle 验签钥集：keyset 里的 active/next 是权威集
/// （retired 被剔除）；keyset 存在但无可用 trust-bundle 钥时 **fail-closed**（不回退 base）。
fn rebuild_verifier_keys(base: &[VerifierKey], keyset: Option<&IssuerKeySet>) -> Vec<VerifierKey> {
    let Some(keyset) = keyset else {
        return base.to_vec();
    };
    let mut keys = Vec::new();
    for key in &keyset.keys {
        if !key
            .purpose
            .iter()
            .any(|purpose| *purpose == KeyPurpose::TrustBundle)
        {
            continue;
        }
        if key.status == KeyStatus::Retired {
            continue;
        }
        if let Ok(verifier) = wist_auth::signing::parse_verifier_key_line(&format!(
            "{}:{}",
            key.alg.as_str(),
            key.public_key
        )) && !keys.iter().any(|existing| existing == &verifier)
        {
            keys.push(verifier);
        }
    }
    keys
}

/// 凭据验签钥：keyset 里 credential 用途的钥（含 retired：旧凭据在 TTL 内仍要能验）。
/// keyset 没有 credential 钥时保留 base（接入时 `issuer-signing.pub` pin 的钥）。
fn rebuild_credential_keys(
    base: &[VerifierKey],
    keyset: Option<&IssuerKeySet>,
) -> Vec<VerifierKey> {
    let Some(keyset) = keyset else {
        return base.to_vec();
    };
    let mut keys = Vec::new();
    for key in &keyset.keys {
        if !key
            .purpose
            .iter()
            .any(|purpose| *purpose == KeyPurpose::Credential)
        {
            continue;
        }
        if let Ok(verifier) = wist_auth::signing::parse_verifier_key_line(&format!(
            "{}:{}",
            key.alg.as_str(),
            key.public_key
        )) && !keys.iter().any(|existing| existing == &verifier)
        {
            keys.push(verifier);
        }
    }
    if keys.is_empty() { base.to_vec() } else { keys }
}

fn sidecar_path(path: &Path) -> PathBuf {
    path.with_extension("revision")
}

fn persist_keyset(path: &Path, keyset: &IssuerKeySet) -> Result<(), TrustError> {
    let text = serde_json::to_string_pretty(keyset)
        .map_err(|err| TrustError::Store(format!("serialize issuer keyset: {err}")))?;
    write_atomic(path, text.as_bytes(), 0o640)
}

fn load_root_state(path: &Path) -> Option<(u64, Vec<VerifierKey>)> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(err) => {
            log::warn!("read issuer root state {} failed: {err}", path.display());
            return None;
        }
    };
    let state: IssuerRootState = match serde_json::from_str(&text) {
        Ok(state) => state,
        Err(err) => {
            log::warn!("parse issuer root state {} failed: {err}", path.display());
            return None;
        }
    };
    match state.verifier_keys() {
        Ok(keys) if !keys.is_empty() => {
            log::info!(
                "issuer root state loaded: path={} generation={} roots={}",
                path.display(),
                state.generation,
                keys.len()
            );
            Some((state.generation, keys))
        }
        Ok(_) => {
            log::warn!(
                "issuer root state {} has no roots; using pinned roots",
                path.display()
            );
            None
        }
        Err(err) => {
            log::warn!(
                "issuer root state {} is invalid ({err}); using pinned roots",
                path.display()
            );
            None
        }
    }
}

fn persist_root_state(
    path: &Path,
    generation: u64,
    roots: &[VerifierKey],
) -> Result<(), TrustError> {
    let state = IssuerRootState::from_verifier_keys(generation, roots);
    let text = serde_json::to_string_pretty(&state)
        .map_err(|err| TrustError::Store(format!("serialize issuer root state: {err}")))?;
    write_atomic(path, text.as_bytes(), 0o600)
}

fn adopt_keyset_roots(
    state: &mut TrustState,
    keyset: &IssuerKeySet,
    root_state_path: Option<&Path>,
) -> Result<(), TrustError> {
    let roots = keyset_root_keys(keyset)
        .map_err(|err| TrustError::Store(format!("invalid issuer roots in keyset: {err}")))?;
    if roots.is_empty() {
        return Ok(());
    }
    // 代次单调：不能拿旧 keyset（即使仍能被当前 root 验签）把 root 集合回滚到旧态。
    if keyset.generation < state.root_generation {
        log::warn!(
            "ignore stale issuer roots from keyset generation {} (root state generation {})",
            keyset.generation,
            state.root_generation
        );
        return Ok(());
    }
    if let Some(path) = root_state_path {
        persist_root_state(path, keyset.generation, &roots)?;
    }
    log::info!(
        "issuer roots adopted from keyset generation={} roots={}",
        keyset.generation,
        roots.len()
    );
    state.root_keys = roots;
    state.root_generation = keyset.generation;
    Ok(())
}

fn read_sidecar_revision(path: &Path) -> Option<u64> {
    let sidecar = sidecar_path(path);
    fs::read_to_string(sidecar)
        .ok()
        .and_then(|text| text.trim().parse::<u64>().ok())
}

fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), TrustError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|err| TrustError::Store(format!("mkdir {}: {err}", parent.display())))?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("trust-state");
    let tmp = parent.join(format!(".{name}.tmp.{}.{nanos}", std::process::id()));
    {
        use std::io::Write;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        let mut file = options
            .open(&tmp)
            .map_err(|err| TrustError::Store(format!("create {}: {err}", tmp.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))
                .map_err(|err| TrustError::Store(format!("chmod {}: {err}", tmp.display())))?;
        }
        file.write_all(bytes)
            .map_err(|err| TrustError::Store(format!("write {}: {err}", tmp.display())))?;
        file.sync_all()
            .map_err(|err| TrustError::Store(format!("fsync {}: {err}", tmp.display())))?;
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(TrustError::Store(format!(
            "rename {}: {err}",
            path.display()
        )));
    }
    Ok(())
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wist_auth::signing::{SignatureAlgorithm, VerifierKey, generate_signing_key};
    use wist_auth::trust_bundle::{
        BUNDLE_ISSUER, BUNDLE_VERSION, IssuerKeySet, IssuerPublicKey, IssuerRootKey, KeyPurpose,
        KeyStatus, SignatureEntry, sign_bundle, sign_keyset,
    };

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "wist-cred-peer-trust-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn apply_bundle_is_monotonic_and_survives_reopen() {
        let dir = temp_dir("bundle");
        let (private, public) = generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        let config = Config::new("wist-center", dir.join("credentials.json"))
            .trust_bundle_store(dir.join("trust-bundle.json"))
            .trust_bundle_verifier_key(VerifierKey::ed25519(public).unwrap());
        let runtime = TrustRuntime::open(&config);
        assert!(runtime.supported());

        let mut bundle = TrustBundle {
            bundle_version: BUNDLE_VERSION,
            revision: 5,
            generated_at: "2026-12-18T00:00:00+00:00".to_string(),
            issuer: BUNDLE_ISSUER.to_string(),
            anchors: Vec::new(),
            issuer_keys: None,
            signatures: Vec::new(),
        };
        let value = sign_bundle(&bundle, SignatureAlgorithm::Ed25519, "cred-1", &private).unwrap();
        bundle.signatures.push(SignatureEntry {
            alg: SignatureAlgorithm::Ed25519,
            kid: "cred-1".to_string(),
            value,
        });

        let first = runtime.apply_bundle(bundle.clone()).unwrap();
        assert!(first.applied);
        assert_eq!(runtime.revision(), 5);
        // 同 revision：幂等忽略，不重写/不 bump。
        let second = runtime.apply_bundle(bundle).unwrap();
        assert!(!second.applied);

        let reopened = TrustRuntime::open(&config);
        assert_eq!(reopened.revision(), 5);
        assert!(reopened.bundle().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn empty_bundle(
        revision: u64,
        alg: SignatureAlgorithm,
        kid: &str,
        pkcs8: &[u8],
    ) -> TrustBundle {
        let mut bundle = TrustBundle {
            bundle_version: BUNDLE_VERSION,
            revision,
            generated_at: "2026-12-18T00:00:00+00:00".to_string(),
            issuer: BUNDLE_ISSUER.to_string(),
            anchors: Vec::new(),
            issuer_keys: None,
            signatures: Vec::new(),
        };
        let value = sign_bundle(&bundle, alg, kid, pkcs8).unwrap();
        bundle.signatures.push(SignatureEntry {
            alg,
            kid: kid.to_string(),
            value,
        });
        bundle
    }

    fn keyset(
        generation: u64,
        keys: Vec<(String, SignatureAlgorithm, Vec<u8>, KeyPurpose, KeyStatus)>,
        root_pkcs8: &[u8],
    ) -> IssuerKeySet {
        let mut keyset = IssuerKeySet {
            generation,
            keys: keys
                .into_iter()
                .map(|(kid, alg, public, purpose, status)| IssuerPublicKey {
                    kid,
                    alg,
                    purpose: vec![purpose],
                    public_key: wist_auth::signing::encode_hex(&public),
                    status,
                    not_before: "2020-01-01T00:00:00+00:00".to_string(),
                    not_after: "2099-01-01T00:00:00+00:00".to_string(),
                })
                .collect(),
            roots: Vec::new(),
            signatures: Vec::new(),
        };
        let value =
            sign_keyset(&keyset, SignatureAlgorithm::Ed25519, "root-1", root_pkcs8).unwrap();
        keyset.signatures.push(SignatureEntry {
            alg: SignatureAlgorithm::Ed25519,
            kid: "root-1".to_string(),
            value,
        });
        keyset
    }

    #[test]
    fn keyset_requires_root_and_removes_retired_trust_keys() {
        let dir = temp_dir("keyset");
        let (root_private, root_public) =
            generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        let (old_private, old_public) = generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        let (new_private, new_public) =
            generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
        let config = Config::new("wist-center", dir.join("credentials.json"))
            .trust_bundle_store(dir.join("trust-bundle.json"))
            .trust_bundle_verifier_key(VerifierKey::ed25519(old_public.clone()).unwrap())
            .issuer_root_key(VerifierKey::ed25519(root_public).unwrap());
        let runtime = TrustRuntime::open(&config);

        // 旧钥签的 rev1 可用。
        let old_bundle = empty_bundle(1, SignatureAlgorithm::Ed25519, "old", &old_private);
        assert!(runtime.apply_bundle(old_bundle).unwrap().applied);

        // 错误 root 签名的 keyset 被拒。
        let (bad_root_private, _) = generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        let bad = keyset(
            5,
            vec![(
                "new".to_string(),
                SignatureAlgorithm::EcdsaP384Sha384,
                new_public.clone(),
                KeyPurpose::TrustBundle,
                KeyStatus::Active,
            )],
            &bad_root_private,
        );
        assert_eq!(
            runtime.apply_keyset(bad).unwrap_err().code(),
            "issuer_keys_verify_failed"
        );

        // gen1：old + new 都受信。
        let first = keyset(
            1,
            vec![
                (
                    "old".to_string(),
                    SignatureAlgorithm::Ed25519,
                    old_public.clone(),
                    KeyPurpose::TrustBundle,
                    KeyStatus::Active,
                ),
                (
                    "new".to_string(),
                    SignatureAlgorithm::EcdsaP384Sha384,
                    new_public.clone(),
                    KeyPurpose::TrustBundle,
                    KeyStatus::Next,
                ),
            ],
            &root_private,
        );
        assert!(runtime.apply_keyset(first).unwrap().applied);
        let new_bundle = empty_bundle(2, SignatureAlgorithm::EcdsaP384Sha384, "new", &new_private);
        assert!(runtime.apply_bundle(new_bundle).unwrap().applied);

        // gen2：old retired → new 受信、old 被剔除。
        let second = keyset(
            2,
            vec![
                (
                    "old".to_string(),
                    SignatureAlgorithm::Ed25519,
                    old_public,
                    KeyPurpose::TrustBundle,
                    KeyStatus::Retired,
                ),
                (
                    "new".to_string(),
                    SignatureAlgorithm::EcdsaP384Sha384,
                    new_public,
                    KeyPurpose::TrustBundle,
                    KeyStatus::Active,
                ),
            ],
            &root_private,
        );
        assert!(runtime.apply_keyset(second).unwrap().applied);
        let stale_key_bundle = empty_bundle(3, SignatureAlgorithm::Ed25519, "old", &old_private);
        assert_eq!(
            runtime.apply_bundle(stale_key_bundle).unwrap_err().code(),
            "trust_bundle_verify_failed"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn keyset_updates_credential_verifier_keys_keeping_retired_for_old_tokens() {
        let dir = temp_dir("credential-keys");
        let (root_private, root_public) =
            generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        let (old_private, old_public) = generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        let (new_private, new_public) =
            generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
        let config = Config::new("wist-center", dir.join("credentials.json"))
            .trust_bundle_store(dir.join("trust-bundle.json"))
            .issuer_root_key(VerifierKey::ed25519(root_public).unwrap())
            .issuer_verifier_key(VerifierKey::ed25519(old_public.clone()).unwrap());
        let runtime = TrustRuntime::open(&config);
        let base = runtime.credential_keys();
        assert_eq!(base.len(), 1);

        let first = keyset(
            1,
            vec![
                (
                    "old".to_string(),
                    SignatureAlgorithm::Ed25519,
                    old_public.clone(),
                    KeyPurpose::Credential,
                    KeyStatus::Active,
                ),
                (
                    "new".to_string(),
                    SignatureAlgorithm::EcdsaP384Sha384,
                    new_public.clone(),
                    KeyPurpose::Credential,
                    KeyStatus::Next,
                ),
            ],
            &root_private,
        );
        assert!(runtime.apply_keyset(first).unwrap().applied);
        assert_eq!(runtime.credential_keys().len(), 2);
        // 旧钥仍可以验旧凭据；新钥也可以验 P-384 签名。
        let old_verifier = VerifierKey::ed25519(old_public.clone()).unwrap();
        let new_verifier = VerifierKey::ecdsa_p384(new_public.clone()).unwrap();
        let keys = runtime.credential_keys();
        assert!(keys.contains(&old_verifier));
        assert!(keys.contains(&new_verifier));

        let second = keyset(
            2,
            vec![
                (
                    "old".to_string(),
                    SignatureAlgorithm::Ed25519,
                    old_public,
                    KeyPurpose::Credential,
                    KeyStatus::Retired,
                ),
                (
                    "new".to_string(),
                    SignatureAlgorithm::EcdsaP384Sha384,
                    new_public,
                    KeyPurpose::Credential,
                    KeyStatus::Active,
                ),
            ],
            &root_private,
        );
        assert!(runtime.apply_keyset(second).unwrap().applied);
        let keys = runtime.credential_keys();
        assert!(
            keys.contains(&old_verifier),
            "retired credential key must keep verifying existing tokens"
        );
        assert!(keys.contains(&new_verifier));
        let _ = (old_private, new_private);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn keyset_without_active_trust_keys_fails_closed() {
        let dir = temp_dir("keyset-fail-closed");
        let (root_private, root_public) =
            generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        let (old_private, old_public) = generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        let (cred_private, cred_public) =
            generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        let config = Config::new("wist-center", dir.join("credentials.json"))
            .trust_bundle_store(dir.join("trust-bundle.json"))
            .trust_bundle_verifier_key(VerifierKey::ed25519(old_public.clone()).unwrap())
            .issuer_root_key(VerifierKey::ed25519(root_public).unwrap());
        let runtime = TrustRuntime::open(&config);

        // keyset 里只有 credential 用途的钥：不能拿来验 trust bundle，也不回退到 base。
        let credential_only = keyset(
            1,
            vec![(
                "cred".to_string(),
                SignatureAlgorithm::Ed25519,
                cred_public,
                KeyPurpose::Credential,
                KeyStatus::Active,
            )],
            &root_private,
        );
        assert!(runtime.apply_keyset(credential_only).unwrap().applied);
        let bundle = empty_bundle(1, SignatureAlgorithm::Ed25519, "old", &old_private);
        assert_eq!(
            runtime.apply_bundle(bundle).unwrap_err().code(),
            "trust_bundle_verify_failed"
        );
        let _ = cred_private;
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn signed_bundle_with_keyset(
        revision: u64,
        alg: SignatureAlgorithm,
        kid: &str,
        pkcs8: &[u8],
        keyset: IssuerKeySet,
    ) -> TrustBundle {
        let mut bundle = TrustBundle {
            bundle_version: BUNDLE_VERSION,
            revision,
            generated_at: "2026-12-18T00:00:00+00:00".to_string(),
            issuer: BUNDLE_ISSUER.to_string(),
            anchors: Vec::new(),
            issuer_keys: Some(keyset),
            signatures: Vec::new(),
        };
        let value = sign_bundle(&bundle, alg, kid, pkcs8).unwrap();
        bundle.signatures.push(SignatureEntry {
            alg,
            kid: kid.to_string(),
            value,
        });
        bundle
    }

    #[test]
    fn bundle_with_root_signed_keyset_bootstraps_new_trust_key() {
        let dir = temp_dir("bundle-keyset");
        let (root_private, root_public) =
            generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        let (_old_private, old_public) = generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        let (new_private, new_public) =
            generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
        let config = Config::new("wist-center", dir.join("credentials.json"))
            .trust_bundle_store(dir.join("trust-bundle.json"))
            .trust_bundle_verifier_key(VerifierKey::ed25519(old_public).unwrap())
            .issuer_root_key(VerifierKey::ed25519(root_public).unwrap());
        let runtime = TrustRuntime::open(&config);
        assert!(runtime.bundle_issuer_keys_supported());

        // 本地只 pin 了旧 bundle 钥；新钥只出现在 root 签名的 keyset 里。
        let keyset = keyset(
            1,
            vec![(
                "new".to_string(),
                SignatureAlgorithm::EcdsaP384Sha384,
                new_public,
                KeyPurpose::TrustBundle,
                KeyStatus::Active,
            )],
            &root_private,
        );
        let bundle = signed_bundle_with_keyset(
            1,
            SignatureAlgorithm::EcdsaP384Sha384,
            "new",
            &new_private,
            keyset,
        );
        assert!(runtime.apply_bundle(bundle).unwrap().applied);
        assert_eq!(runtime.revision(), 1);
        assert_eq!(runtime.keyset_generation(), 1);

        // 重启：加载 keyset sidecar 后同一 bundle 仍可验证。
        let reopened = TrustRuntime::open(&config);
        assert_eq!(reopened.revision(), 1);
        assert_eq!(reopened.keyset_generation(), 1);
        assert!(reopened.bundle().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn keyset_with_roots(
        generation: u64,
        keys: Vec<(String, SignatureAlgorithm, Vec<u8>, KeyPurpose, KeyStatus)>,
        roots: &[(String, SignatureAlgorithm, Vec<u8>, Vec<u8>)],
    ) -> IssuerKeySet {
        let mut keyset = IssuerKeySet {
            generation,
            keys: keys
                .into_iter()
                .map(|(kid, alg, public, purpose, status)| IssuerPublicKey {
                    kid,
                    alg,
                    purpose: vec![purpose],
                    public_key: wist_auth::signing::encode_hex(&public),
                    status,
                    not_before: "2020-01-01T00:00:00+00:00".to_string(),
                    not_after: "2099-01-01T00:00:00+00:00".to_string(),
                })
                .collect(),
            roots: roots
                .iter()
                .map(|(kid, alg, public, _)| IssuerRootKey {
                    kid: kid.clone(),
                    alg: *alg,
                    public_key: wist_auth::signing::encode_hex(public),
                })
                .collect(),
            signatures: Vec::new(),
        };
        for (kid, alg, _public, pkcs8) in roots {
            let value = sign_keyset(&keyset, *alg, kid, pkcs8).unwrap();
            keyset.signatures.push(SignatureEntry {
                alg: *alg,
                kid: kid.clone(),
                value,
            });
        }
        keyset
    }

    #[test]
    fn keyset_root_metadata_rotates_trusted_roots_automatically() {
        let dir = temp_dir("auto-roots");
        let (root1_private, root1_public) =
            generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        let (root2_private, root2_public) =
            generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        let (online1_private, online1_public) =
            generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
        let (online2_private, online2_public) =
            generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
        let bundle_path = dir.join("trust-bundle.json");
        let config = Config::new("wist-center", dir.join("credentials.json"))
            .trust_bundle_store(&bundle_path)
            .trust_bundle_verifier_key(VerifierKey::ed25519(root1_public.clone()).unwrap())
            .issuer_root_key(VerifierKey::ed25519(root1_public.clone()).unwrap());
        let runtime = TrustRuntime::open(&config);
        assert!(runtime.root_rotation_supported());

        // 双 root 过渡：旧 root(1) 签名的 keyset 携带 [root1, root2]，验证方自动采纳。
        let roots1 = vec![
            (
                "root-1".to_string(),
                SignatureAlgorithm::Ed25519,
                root1_public.clone(),
                root1_private.clone(),
            ),
            (
                "root-2".to_string(),
                SignatureAlgorithm::Ed25519,
                root2_public.clone(),
                root2_private.clone(),
            ),
        ];
        let keyset1 = keyset_with_roots(
            1,
            vec![(
                "online-1".to_string(),
                SignatureAlgorithm::EcdsaP384Sha384,
                online1_public,
                KeyPurpose::TrustBundle,
                KeyStatus::Active,
            )],
            &roots1,
        );
        let bundle1 = signed_bundle_with_keyset(
            1,
            SignatureAlgorithm::EcdsaP384Sha384,
            "online-1",
            &online1_private,
            keyset1,
        );
        assert!(runtime.apply_bundle(bundle1).unwrap().applied);
        let state_path = issuer_root_state_path(&bundle_path);
        let state: IssuerRootState =
            serde_json::from_str(&fs::read_to_string(&state_path).expect("root state"))
                .expect("parse root state");
        assert_eq!(state.generation, 1);
        assert_eq!(state.roots.len(), 2);

        // 最终态：keyset 只由 root2 签名且 roots=[root2]；旧 root1 pinned 配置无需更新。
        let roots2 = vec![(
            "root-2".to_string(),
            SignatureAlgorithm::Ed25519,
            root2_public.clone(),
            root2_private.clone(),
        )];
        let keyset2 = keyset_with_roots(
            2,
            vec![(
                "online-2".to_string(),
                SignatureAlgorithm::EcdsaP384Sha384,
                online2_public.clone(),
                KeyPurpose::TrustBundle,
                KeyStatus::Active,
            )],
            &roots2,
        );
        let bundle2 = signed_bundle_with_keyset(
            2,
            SignatureAlgorithm::EcdsaP384Sha384,
            "online-2",
            &online2_private,
            keyset2,
        );
        assert!(runtime.apply_bundle(bundle2).unwrap().applied);
        let state: IssuerRootState =
            serde_json::from_str(&fs::read_to_string(&state_path).expect("root state"))
                .expect("parse root state");
        assert_eq!(state.generation, 2);
        assert_eq!(state.roots.len(), 1);

        // 旧 root1 签名的 keyset 重放被拒。
        let roots_old = vec![(
            "root-1".to_string(),
            SignatureAlgorithm::Ed25519,
            root1_public.clone(),
            root1_private,
        )];
        let keyset3 = keyset_with_roots(
            3,
            vec![(
                "online-2".to_string(),
                SignatureAlgorithm::EcdsaP384Sha384,
                online2_public,
                KeyPurpose::TrustBundle,
                KeyStatus::Active,
            )],
            &roots_old,
        );
        let bundle3 = signed_bundle_with_keyset(
            3,
            SignatureAlgorithm::EcdsaP384Sha384,
            "online-2",
            &online2_private,
            keyset3,
        );
        assert_eq!(
            runtime.apply_bundle(bundle3).unwrap_err().code(),
            "trust_bundle_keyset_verify_failed"
        );

        // 重启：配置仍只 pin root1，但持久化 root state 已切换到 root2，bundle 可加载。
        drop(runtime);
        let reopened = TrustRuntime::open(&config);
        assert_eq!(reopened.revision(), 2);
        assert!(reopened.bundle_issuer_keys_supported());
        assert!(reopened.bundle().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_keyset_cannot_rollback_persisted_root_state() {
        let dir = temp_dir("stale-roots");
        let (root1_private, root1_public) =
            generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        let (root2_private, root2_public) =
            generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        let (online_private, online_public) =
            generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
        let bundle_path = dir.join("trust-bundle.json");
        let config = Config::new("wist-center", dir.join("credentials.json"))
            .trust_bundle_store(&bundle_path)
            .trust_bundle_verifier_key(VerifierKey::ed25519(root1_public.clone()).unwrap())
            .issuer_root_key(VerifierKey::ed25519(root1_public.clone()).unwrap());
        let state_path = issuer_root_state_path(&bundle_path);
        let root2_verifier = VerifierKey::ed25519(root2_public.clone()).unwrap();
        let state = IssuerRootState::from_verifier_keys(3, std::slice::from_ref(&root2_verifier));
        fs::write(&state_path, serde_json::to_string_pretty(&state).unwrap()).unwrap();

        // keyset sidecar 是旧代次（gen2，仍被 root2 签名），携带旧的 [root1, root2] roots。
        let roots = vec![
            (
                "root-1".to_string(),
                SignatureAlgorithm::Ed25519,
                root1_public,
                root1_private,
            ),
            (
                "root-2".to_string(),
                SignatureAlgorithm::Ed25519,
                root2_public,
                root2_private,
            ),
        ];
        let stale = keyset_with_roots(
            2,
            vec![(
                "online-1".to_string(),
                SignatureAlgorithm::EcdsaP384Sha384,
                online_public,
                KeyPurpose::TrustBundle,
                KeyStatus::Active,
            )],
            &roots,
        );
        let keyset_path = bundle_path.with_extension("issuer-keys.json");
        fs::write(&keyset_path, serde_json::to_string_pretty(&stale).unwrap()).unwrap();

        // 启动加载旧 keyset 时不能回滚 root state（必须保持 gen3 且只剩 root2）。
        let runtime = TrustRuntime::open(&config);
        let persisted: IssuerRootState =
            serde_json::from_str(&fs::read_to_string(&state_path).expect("root state"))
                .expect("parse root state");
        assert_eq!(persisted.generation, 3);
        assert_eq!(persisted.roots.len(), 1);
        assert_eq!(
            persisted.roots[0],
            wist_auth::trust_bundle::verifier_key_line(&root2_verifier)
        );

        // 热加载路径：无 keyset sidecar 的实例（keyset_generation=0）收到旧 keyset bundle，
        // 即使 keyset 能被当前 root2 验过，也不能采纳旧 roots 回滚 root state。
        drop(runtime);
        fs::remove_file(&keyset_path).unwrap();
        let fresh = TrustRuntime::open(&config);
        assert_eq!(fresh.keyset_generation(), 0);
        let bundle = signed_bundle_with_keyset(
            1,
            SignatureAlgorithm::EcdsaP384Sha384,
            "online-1",
            &online_private,
            stale,
        );
        assert!(fresh.apply_bundle(bundle).unwrap().applied);
        let persisted: IssuerRootState =
            serde_json::from_str(&fs::read_to_string(&state_path).expect("root state"))
                .expect("parse root state");
        assert_eq!(persisted.generation, 3);
        assert_eq!(persisted.roots.len(), 1);
        assert_eq!(
            persisted.roots[0],
            wist_auth::trust_bundle::verifier_key_line(&root2_verifier)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundle_with_keyset_signed_by_second_pinned_root_is_accepted() {
        let dir = temp_dir("multi-root");
        let (_root1_private, root1_public) =
            generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        let (root2_private, root2_public) =
            generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        let (new_private, new_public) =
            generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
        let config = Config::new("wist-center", dir.join("credentials.json"))
            .trust_bundle_store(dir.join("trust-bundle.json"))
            .trust_bundle_verifier_key(VerifierKey::ed25519(root1_public.clone()).unwrap())
            .issuer_root_key(VerifierKey::ed25519(root1_public.clone()).unwrap())
            .issuer_root_key(VerifierKey::ed25519(root2_public).unwrap());
        let runtime = TrustRuntime::open(&config);
        assert!(runtime.bundle_issuer_keys_supported());

        // keyset 由第二把 pinned root 签名：应当接受（双 root pin 过渡）。
        let keyset = keyset(
            1,
            vec![(
                "new".to_string(),
                SignatureAlgorithm::EcdsaP384Sha384,
                new_public,
                KeyPurpose::TrustBundle,
                KeyStatus::Active,
            )],
            &root2_private,
        );
        let bundle = signed_bundle_with_keyset(
            1,
            SignatureAlgorithm::EcdsaP384Sha384,
            "new",
            &new_private,
            keyset,
        );
        assert!(runtime.apply_bundle(bundle.clone()).unwrap().applied);

        // 只 pin 第一把 root 的实例拒绝同一份 keyset（没有信任第二把 root）。
        let only_root1 = Config::new("wist-center", dir.join("credentials2.json"))
            .trust_bundle_store(dir.join("trust-bundle2.json"))
            .trust_bundle_verifier_key(VerifierKey::ed25519(root1_public.clone()).unwrap())
            .issuer_root_key(VerifierKey::ed25519(root1_public).unwrap());
        let only_root1_runtime = TrustRuntime::open(&only_root1);
        assert_eq!(
            only_root1_runtime.apply_bundle(bundle).unwrap_err().code(),
            "trust_bundle_keyset_verify_failed"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundle_with_embedded_keyset_rejects_bad_root_kid_and_generation() {
        let dir = temp_dir("bundle-keyset-reject");
        let (root_private, root_public) =
            generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        let (other_root_private, _) = generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        let (_old_private, old_public) = generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        let (new_private, new_public) =
            generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
        let config = Config::new("wist-center", dir.join("credentials.json"))
            .trust_bundle_store(dir.join("trust-bundle.json"))
            .trust_bundle_verifier_key(VerifierKey::ed25519(old_public.clone()).unwrap())
            .issuer_root_key(VerifierKey::ed25519(root_public).unwrap());
        let runtime = TrustRuntime::open(&config);

        // 错误 root 签名的 keyset：明确报 keyset 验签失败。
        let bad_root_keyset = keyset(
            1,
            vec![(
                "new".to_string(),
                SignatureAlgorithm::EcdsaP384Sha384,
                new_public.clone(),
                KeyPurpose::TrustBundle,
                KeyStatus::Active,
            )],
            &other_root_private,
        );
        let bad_root_bundle = signed_bundle_with_keyset(
            1,
            SignatureAlgorithm::EcdsaP384Sha384,
            "new",
            &new_private,
            bad_root_keyset,
        );
        assert_eq!(
            runtime.apply_bundle(bad_root_bundle).unwrap_err().code(),
            "trust_bundle_keyset_verify_failed"
        );

        // 签名 kid 与 keyset 里的 key 不匹配：不能验过。
        let good_keyset = keyset(
            1,
            vec![(
                "new".to_string(),
                SignatureAlgorithm::EcdsaP384Sha384,
                new_public.clone(),
                KeyPurpose::TrustBundle,
                KeyStatus::Active,
            )],
            &root_private,
        );
        let bad_kid = signed_bundle_with_keyset(
            1,
            SignatureAlgorithm::EcdsaP384Sha384,
            "other-kid",
            &new_private,
            good_keyset,
        );
        assert_eq!(
            runtime.apply_bundle(bad_kid).unwrap_err().code(),
            "trust_bundle_verify_failed"
        );

        // 先接受 gen2，再收到 gen1 keyset：代次回退被拒。
        let gen2_keyset = keyset(
            2,
            vec![(
                "new".to_string(),
                SignatureAlgorithm::EcdsaP384Sha384,
                new_public.clone(),
                KeyPurpose::TrustBundle,
                KeyStatus::Active,
            )],
            &root_private,
        );
        let gen2_bundle = signed_bundle_with_keyset(
            1,
            SignatureAlgorithm::EcdsaP384Sha384,
            "new",
            &new_private,
            gen2_keyset,
        );
        assert!(runtime.apply_bundle(gen2_bundle).unwrap().applied);
        assert_eq!(runtime.keyset_generation(), 2);
        let gen1_keyset = keyset(
            1,
            vec![(
                "new".to_string(),
                SignatureAlgorithm::EcdsaP384Sha384,
                new_public.clone(),
                KeyPurpose::TrustBundle,
                KeyStatus::Active,
            )],
            &root_private,
        );
        let gen1_bundle = signed_bundle_with_keyset(
            2,
            SignatureAlgorithm::EcdsaP384Sha384,
            "new",
            &new_private,
            gen1_keyset,
        );
        assert_eq!(
            runtime.apply_bundle(gen1_bundle).unwrap_err().code(),
            "issuer_keys_generation_stale"
        );
        assert_eq!(runtime.revision(), 1);

        // 未 pin root：带 keyset 明确失败；不带 keyset 的旧 bundle 仍走回退路径。
        let no_root_config = Config::new("wist-center", dir.join("credentials-noroot.json"))
            .trust_bundle_store(dir.join("trust-bundle-noroot.json"))
            .trust_bundle_verifier_key(VerifierKey::ed25519(old_public).unwrap());
        let no_root_runtime = TrustRuntime::open(&no_root_config);
        assert!(!no_root_runtime.bundle_issuer_keys_supported());
        let with_keyset = signed_bundle_with_keyset(
            1,
            SignatureAlgorithm::EcdsaP384Sha384,
            "new",
            &new_private,
            keyset(
                1,
                vec![(
                    "new".to_string(),
                    SignatureAlgorithm::EcdsaP384Sha384,
                    new_public,
                    KeyPurpose::TrustBundle,
                    KeyStatus::Active,
                )],
                &root_private,
            ),
        );
        assert_eq!(
            no_root_runtime
                .apply_bundle(with_keyset)
                .unwrap_err()
                .code(),
            "trust_bundle_keyset_verify_failed"
        );
        let legacy = empty_bundle(1, SignatureAlgorithm::Ed25519, "old", &_old_private);
        assert!(no_root_runtime.apply_bundle(legacy).unwrap().applied);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_corrupted_bundle_file_can_be_recovered_at_the_same_revision() {
        let dir = temp_dir("recover");
        let (private, public) = generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        let bundle_path = dir.join("trust-bundle.json");
        let config = Config::new("wist-center", dir.join("credentials.json"))
            .trust_bundle_store(bundle_path.clone())
            .trust_bundle_verifier_key(VerifierKey::ed25519(public).unwrap());
        let runtime = TrustRuntime::open(&config);
        let bundle = empty_bundle(5, SignatureAlgorithm::Ed25519, "cred-1", &private);
        assert!(runtime.apply_bundle(bundle.clone()).unwrap().applied);

        // 磁盘 bundle 损坏（sidecar 仍为 5）：重启后不能永久拒绝同 revision 的合法重推。
        std::fs::write(&bundle_path, b"not json").unwrap();
        let reopened = TrustRuntime::open(&config);
        assert_eq!(reopened.revision(), 5);
        assert!(reopened.bundle().is_none());
        let recovered = reopened.apply_bundle(bundle).unwrap();
        assert!(recovered.applied);
        assert!(reopened.bundle().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
