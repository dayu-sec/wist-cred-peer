//! 安全资源的订阅侧状态：接收密文信封、在内存里解密、密文落盘。
//!
//! 三条铁律：
//!
//! 1. **明文只在内存**：`store_path` 落盘的只有信封（密文 + 每个订阅者的 `wrapped_cek`），
//!    重启时用本机私钥重新解出明文；明文不写任何文件。
//! 2. **版本单调**：同一条目只接受更高的 `revision`；重复推送同版本同内容幂等，
//!    退回旧版本 / 同版本改内容一律拒绝。
//! 3. **私钥是本机身份**：`key_path` 是 X25519 私钥（hex，0600），store 为空且密钥文件
//!    不存在时自动生成；store 非空而密钥文件缺失则**拒绝启动**，避免静默换钥把旧密文
//!    变成解不开的条目。`kid` 由公钥推导（[`wist_auth::envelope::key_id`]），双方不需要
//!    另行分配。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use serde::{Deserialize, Serialize};
use wist_auth::envelope::{self, Envelope, SecretKey, X25519_KEY_LEN};
use zeroize::Zeroizing;

use crate::config::SecretConfig;
use crate::error::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretError {
    Malformed(String),
    Stale { current: u64, incoming: u64 },
    Decrypt(String),
    Store(String),
}

impl SecretError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "secret_malformed",
            Self::Stale { .. } => "secret_revision_stale",
            Self::Decrypt(_) => "secret_decrypt_failed",
            Self::Store(_) => "secret_store_unavailable",
        }
    }

    pub fn status(&self) -> u16 {
        match self {
            Self::Malformed(_) => 400,
            Self::Stale { .. } => 409,
            Self::Decrypt(_) => 400,
            Self::Store(_) => 500,
        }
    }
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(message) => write!(f, "{message}"),
            Self::Stale { current, incoming } => {
                write!(f, "revision {incoming} is not newer than {current}")
            }
            Self::Decrypt(message) => write!(f, "{message}"),
            Self::Store(message) => write!(f, "{message}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyOutcome {
    Applied,
    Unchanged,
}

/// 宿主可读的条目摘要（不含明文）。
///
/// `unreadable = true` 表示密文还在、但用本机当前私钥解不开（例如换过钥）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretSummary {
    pub key: String,
    pub revision: u64,
    pub cek_id: String,
    pub unreadable: bool,
}

/// 宿主可读的明文条目。
pub struct SecretValue {
    pub key: String,
    pub revision: u64,
    pub cek_id: String,
    pub value: Zeroizing<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedSecret {
    collection: String,
    key: String,
    revision: u64,
    cek_id: String,
    envelope: Envelope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Tombstone {
    collection: String,
    key: String,
    revision: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedFile {
    #[serde(default)]
    items: Vec<PersistedSecret>,
    #[serde(default)]
    tombstones: Vec<Tombstone>,
}

struct Entry {
    revision: u64,
    cek_id: String,
    envelope: Envelope,
    value: Zeroizing<Vec<u8>>,
}

#[derive(Default)]
struct State {
    items: BTreeMap<(String, String), Entry>,
    /// 本机解不开的历史信封（例如换过私钥）：保留密文，不参与内存查询。
    unreadable: BTreeMap<(String, String), PersistedSecret>,
    tombstones: BTreeMap<(String, String), u64>,
}

/// 订阅者侧的秘密存储（进程内单例，由 [`crate::Peer`] 持有）。
pub struct SecretStore {
    store_path: PathBuf,
    key: SecretKey,
    kid: String,
    state: RwLock<State>,
}

impl SecretStore {
    pub fn open(config: &SecretConfig) -> Result<Self> {
        if config.store_path.as_os_str().is_empty() {
            return Err(Error::Config("secrets.store_path must not be empty".into()));
        }
        if config.key_path.as_os_str().is_empty() {
            return Err(Error::Config("secrets.key_path must not be empty".into()));
        }
        let persisted = match fs::read_to_string(&config.store_path) {
            Ok(text) => serde_json::from_str::<PersistedFile>(&text).map_err(|err| {
                Error::Store(format!(
                    "parse secret store {}: {err}",
                    config.store_path.display()
                ))
            })?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => PersistedFile::default(),
            Err(err) => {
                return Err(Error::Store(format!(
                    "read secret store {}: {err}",
                    config.store_path.display()
                )));
            }
        };
        let key = load_or_create_key(&config.key_path, &config.store_path, persisted.items.len())?;
        let kid = envelope::key_id(&key.public_key());

        let mut state = State::default();
        for tombstone in persisted.tombstones {
            state
                .tombstones
                .insert((tombstone.collection, tombstone.key), tombstone.revision);
        }
        for item in persisted.items {
            let id = (item.collection.clone(), item.key.clone());
            if let Some(tomb_rev) = state.tombstones.get(&id)
                && item.revision <= *tomb_rev
            {
                continue;
            }
            let aad = envelope::secret_aad(&item.collection, &item.key, &item.cek_id);
            match envelope::decrypt(&item.envelope, &aad, &kid, &key) {
                Ok(plain) => {
                    state.items.insert(
                        id,
                        Entry {
                            revision: item.revision,
                            cek_id: item.cek_id.clone(),
                            envelope: item.envelope.clone(),
                            value: Zeroizing::new(plain),
                        },
                    );
                }
                Err(error) => {
                    log::warn!(
                        "secret {}/{} (revision {}) could not be decrypted on load: {error}",
                        item.collection,
                        item.key,
                        item.revision
                    );
                    state.unreadable.insert(id, item);
                }
            }
        }

        Ok(Self {
            store_path: config.store_path.clone(),
            key,
            kid,
            state: RwLock::new(state),
        })
    }

    pub fn public_key(&self) -> [u8; X25519_KEY_LEN] {
        self.key.public_key()
    }

    pub fn public_key_hex(&self) -> String {
        encode_hex(&self.public_key())
    }

    /// 本机密钥标识（与发送方按公钥推导的值一致）。
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// 内存里的条目数（给健康检查）。
    pub fn item_count(&self) -> usize {
        self.read_state().items.len()
    }

    /// 密文还在、但当前私钥解不开的条目数（给健康检查）。
    pub fn unreadable_count(&self) -> usize {
        self.read_state().unreadable.len()
    }

    /// 某条目是否处于「密文在、解不开」状态。
    pub fn is_unreadable(&self, collection: &str, key: &str) -> bool {
        self.read_state()
            .unreadable
            .contains_key(&(collection.to_string(), key.to_string()))
    }

    /// 接收（或更新）一条资源条目：解密进内存、密文落盘。
    pub fn apply(
        &self,
        collection: &str,
        key: &str,
        revision: u64,
        cek_id: &str,
        envelope: &Envelope,
    ) -> std::result::Result<ApplyOutcome, SecretError> {
        validate_names(collection, key)?;
        if revision == 0 {
            return Err(SecretError::Malformed("revision must be >= 1".into()));
        }
        if cek_id.trim().is_empty() {
            return Err(SecretError::Malformed("cek_id must not be empty".into()));
        }
        envelope.validate().map_err(SecretError::Malformed)?;

        let id = (collection.to_string(), key.to_string());
        let mut state = self.write_state();
        let current = current_revision(&state, &id);
        if revision < current {
            return Err(SecretError::Stale {
                current,
                incoming: revision,
            });
        }
        if revision == current {
            if let Some(existing) = state.items.get(&id) {
                if existing.cek_id == cek_id && existing.envelope == *envelope {
                    return Ok(ApplyOutcome::Unchanged);
                }
            } else if state.tombstones.get(&id) == Some(&revision) {
                return Ok(ApplyOutcome::Unchanged);
            }
            return Err(SecretError::Stale {
                current,
                incoming: revision,
            });
        }

        let aad = envelope::secret_aad(collection, key, cek_id);
        let plain = envelope::decrypt(envelope, &aad, &self.kid, &self.key)
            .map_err(SecretError::Decrypt)?;
        let new_entry = Entry {
            revision,
            cek_id: cek_id.to_string(),
            envelope: envelope.clone(),
            value: Zeroizing::new(plain),
        };

        // 先落盘，再切换内存：落盘失败时内存保持旧状态。
        let mut next = State {
            items: BTreeMap::new(),
            unreadable: BTreeMap::new(),
            tombstones: state.tombstones.clone(),
        };
        next.items.insert(
            id.clone(),
            Entry {
                revision: new_entry.revision,
                cek_id: new_entry.cek_id.clone(),
                envelope: new_entry.envelope.clone(),
                value: Zeroizing::new(new_entry.value.to_vec()),
            },
        );
        for (k, v) in &state.items {
            if k != &id {
                next.items.insert(
                    k.clone(),
                    Entry {
                        revision: v.revision,
                        cek_id: v.cek_id.clone(),
                        envelope: v.envelope.clone(),
                        value: Zeroizing::new(v.value.to_vec()),
                    },
                );
            }
        }
        for (k, v) in &state.unreadable {
            if k != &id {
                next.unreadable.insert(k.clone(), v.clone());
            }
        }
        self.persist(&next).map_err(SecretError::Store)?;

        state.unreadable.remove(&id);
        state.items.insert(id, new_entry);
        Ok(ApplyOutcome::Applied)
    }

    /// 删除一条资源条目（推墓碑，清掉内存明文）。
    pub fn delete(
        &self,
        collection: &str,
        key: &str,
        revision: u64,
    ) -> std::result::Result<ApplyOutcome, SecretError> {
        validate_names(collection, key)?;
        if revision == 0 {
            return Err(SecretError::Malformed("revision must be >= 1".into()));
        }
        let id = (collection.to_string(), key.to_string());
        let mut state = self.write_state();
        let current = current_revision(&state, &id);
        if revision < current {
            return Err(SecretError::Stale {
                current,
                incoming: revision,
            });
        }
        if revision == current {
            if state.tombstones.get(&id) == Some(&revision) {
                return Ok(ApplyOutcome::Unchanged);
            }
            return Err(SecretError::Stale {
                current,
                incoming: revision,
            });
        }

        let mut next = State {
            items: state
                .items
                .iter()
                .filter(|(k, _)| *k != &id)
                .map(|(k, v)| {
                    (
                        k.clone(),
                        Entry {
                            revision: v.revision,
                            cek_id: v.cek_id.clone(),
                            envelope: v.envelope.clone(),
                            value: Zeroizing::new(v.value.to_vec()),
                        },
                    )
                })
                .collect(),
            unreadable: state
                .unreadable
                .iter()
                .filter(|(k, _)| *k != &id)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            tombstones: state.tombstones.clone(),
        };
        next.tombstones.insert(id.clone(), revision);
        self.persist(&next).map_err(SecretError::Store)?;

        state.items.remove(&id);
        state.unreadable.remove(&id);
        state.tombstones.insert(id, revision);
        Ok(ApplyOutcome::Applied)
    }

    /// 宿主读取明文（内存）。
    pub fn get(&self, collection: &str, key: &str) -> Option<SecretValue> {
        let state = self.read_state();
        let entry = state
            .items
            .get(&(collection.to_string(), key.to_string()))?;
        Some(SecretValue {
            key: key.to_string(),
            revision: entry.revision,
            cek_id: entry.cek_id.clone(),
            value: Zeroizing::new(entry.value.to_vec()),
        })
    }

    /// 列出某个集合下的条目摘要（不含明文），包括解不开的条目（带标记）。
    pub fn list(&self, collection: &str) -> Vec<SecretSummary> {
        let state = self.read_state();
        let mut summaries: BTreeMap<String, SecretSummary> = BTreeMap::new();
        for ((item_collection, key), entry) in &state.items {
            if item_collection != collection {
                continue;
            }
            summaries.insert(
                key.clone(),
                SecretSummary {
                    key: key.clone(),
                    revision: entry.revision,
                    cek_id: entry.cek_id.clone(),
                    unreadable: false,
                },
            );
        }
        for ((item_collection, key), entry) in &state.unreadable {
            if item_collection != collection {
                continue;
            }
            summaries
                .entry(key.clone())
                .or_insert_with(|| SecretSummary {
                    key: key.clone(),
                    revision: entry.revision,
                    cek_id: entry.cek_id.clone(),
                    unreadable: true,
                });
        }
        summaries.into_values().collect()
    }

    /// 所有有内容的集合名（含只有解不开条目的集合，排序去重）。
    pub fn collections(&self) -> Vec<String> {
        let state = self.read_state();
        let collections: BTreeSet<String> = state
            .items
            .keys()
            .chain(state.unreadable.keys())
            .map(|(collection, _)| collection.clone())
            .collect();
        collections.into_iter().collect()
    }

    fn read_state(&self) -> std::sync::RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(|err| err.into_inner())
    }

    fn write_state(&self) -> std::sync::RwLockWriteGuard<'_, State> {
        self.state.write().unwrap_or_else(|err| err.into_inner())
    }

    fn persist(&self, state: &State) -> std::result::Result<(), String> {
        let mut items: Vec<PersistedSecret> = state
            .items
            .iter()
            .map(|((collection, key), entry)| PersistedSecret {
                collection: collection.clone(),
                key: key.clone(),
                revision: entry.revision,
                cek_id: entry.cek_id.clone(),
                envelope: entry.envelope.clone(),
            })
            .collect();
        items.extend(state.unreadable.values().cloned());
        items.sort_by(|left, right| {
            (&left.collection, &left.key).cmp(&(&right.collection, &right.key))
        });
        let mut tombstones: Vec<Tombstone> = state
            .tombs_iter()
            .map(|((collection, key), revision)| Tombstone {
                collection: collection.clone(),
                key: key.clone(),
                revision: *revision,
            })
            .collect();
        tombstones.sort_by(|left, right| {
            (&left.collection, &left.key).cmp(&(&right.collection, &right.key))
        });
        let file = PersistedFile { items, tombstones };
        write_private_json(&self.store_path, &file)
    }
}

impl State {
    fn tombs_iter(&self) -> impl Iterator<Item = (&(String, String), &u64)> {
        self.tombstones.iter()
    }
}

fn current_revision(state: &State, id: &(String, String)) -> u64 {
    let item_rev = state.items.get(id).map(|entry| entry.revision).unwrap_or(0);
    let tomb_rev = state
        .unreadable
        .get(id)
        .map(|entry| entry.revision)
        .unwrap_or(0);
    let tombstone_rev = state.tombstones.get(id).copied().unwrap_or(0);
    item_rev.max(tomb_rev).max(tombstone_rev)
}

fn validate_names(collection: &str, key: &str) -> std::result::Result<(), SecretError> {
    envelope::validate_secret_name(collection)
        .map_err(|err| SecretError::Malformed(format!("collection {err}")))?;
    envelope::validate_secret_name(key)
        .map_err(|err| SecretError::Malformed(format!("key {err}")))?;
    Ok(())
}

fn load_or_create_key(path: &Path, store_path: &Path, stored_items: usize) -> Result<SecretKey> {
    match fs::read_to_string(path) {
        Ok(text) => {
            let bytes = decode_hex_exact(text.trim(), X25519_KEY_LEN).ok_or_else(|| {
                Error::Store(format!(
                    "secret key {} must be 64 hex characters",
                    path.display()
                ))
            })?;
            let mut raw = [0u8; X25519_KEY_LEN];
            raw.copy_from_slice(&bytes);
            Ok(SecretKey::from_bytes(raw))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if stored_items > 0 {
                return Err(Error::Config(format!(
                    "secret key {} is missing while secret store {} still holds {stored_items} item(s); \
                     refusing to generate a new key (restore the key file or clear the store)",
                    path.display(),
                    store_path.display()
                )));
            }
            let key = SecretKey::generate().map_err(Error::Store)?;
            if let Some(parent) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
                fs::create_dir_all(parent).map_err(|err| {
                    Error::Store(format!("create secret key dir {}: {err}", parent.display()))
                })?;
            }
            let text = format!("{}\n", encode_hex(&key.to_bytes()));
            write_private_file(path, text.as_bytes()).map_err(|err| {
                Error::Store(format!("write secret key {}: {err}", path.display()))
            })?;
            Ok(key)
        }
        Err(err) => Err(Error::Store(format!(
            "read secret key {}: {err}",
            path.display()
        ))),
    }
}

fn write_private_json<T: Serialize>(path: &Path, value: &T) -> std::result::Result<(), String> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|err| format!("serialize secret store: {err}"))?;
    if let Some(parent) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|err| format!("create secret store dir {}: {err}", parent.display()))?;
    }
    write_private_file(path, text.as_bytes())
        .map_err(|err| format!("write {}: {err}", path.display()))
}

fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    set_private_perms(&tmp)?;
    fs::rename(&tmp, path)
}

#[cfg(unix)]
fn set_private_perms(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_private_perms(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn decode_hex_exact(text: &str, length: usize) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() != length * 2 {
        return None;
    }
    let mut out = Vec::with_capacity(length);
    for pair in bytes.chunks(2) {
        let hi = hex_value(pair[0])?;
        let lo = hex_value(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};
    use wist_auth::envelope::{RecipientKey, encrypt};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "wist-cred-peer-secrets-{tag}-{}-{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn config(dir: &TempDir) -> SecretConfig {
        SecretConfig {
            store_path: dir.0.join("secrets.json"),
            key_path: dir.0.join("secret.key"),
            schema_path: None,
        }
    }

    fn envelope_for(
        store: &SecretStore,
        collection: &str,
        key: &str,
        cek_id: &str,
        value: &[u8],
    ) -> Envelope {
        let recipient = RecipientKey::new(store.kid(), store.public_key());
        encrypt(
            value,
            &envelope::secret_aad(collection, key, cek_id),
            &[recipient],
        )
        .expect("encrypt")
    }

    #[test]
    fn applies_decrypts_and_survives_restart() {
        let dir = TempDir::new("roundtrip");
        let cfg = config(&dir);
        let store = SecretStore::open(&cfg).expect("open");
        let envelope = envelope_for(&store, "gateways", "X4", "cek-1", b"wmg_abc");
        assert_eq!(
            store
                .apply("gateways", "X4", 1, "cek-1", &envelope)
                .unwrap(),
            ApplyOutcome::Applied
        );
        let value = store.get("gateways", "X4").expect("value");
        assert_eq!(&*value.value, b"wmg_abc");

        drop(store);
        let reopened = SecretStore::open(&cfg).expect("reopen");
        let value = reopened.get("gateways", "X4").expect("value after restart");
        assert_eq!(&*value.value, b"wmg_abc");
        assert_eq!(value.revision, 1);
    }

    #[test]
    fn stale_revision_is_rejected_and_duplicate_is_idempotent() {
        let dir = TempDir::new("stale");
        let store = SecretStore::open(&config(&dir)).expect("open");
        let first = envelope_for(&store, "gateways", "X4", "cek-1", b"v1");
        let second = envelope_for(&store, "gateways", "X4", "cek-2", b"v2");
        store.apply("gateways", "X4", 2, "cek-2", &second).unwrap();
        assert_eq!(
            store.apply("gateways", "X4", 2, "cek-2", &second).unwrap(),
            ApplyOutcome::Unchanged
        );
        let err = store
            .apply("gateways", "X4", 1, "cek-1", &first)
            .unwrap_err();
        assert_eq!(err.code(), "secret_revision_stale");
        assert_eq!(&*store.get("gateways", "X4").unwrap().value, b"v2");
    }

    #[test]
    fn delete_push_tombstone_blocks_replay() {
        let dir = TempDir::new("delete");
        let store = SecretStore::open(&config(&dir)).expect("open");
        let envelope = envelope_for(&store, "gateways", "X4", "cek-1", b"v1");
        store
            .apply("gateways", "X4", 1, "cek-1", &envelope)
            .unwrap();
        store.delete("gateways", "X4", 2).unwrap();
        assert!(store.get("gateways", "X4").is_none());
        let err = store
            .apply("gateways", "X4", 1, "cek-1", &envelope)
            .unwrap_err();
        assert_eq!(err.code(), "secret_revision_stale");
    }

    #[test]
    fn missing_key_file_with_existing_store_is_rejected() {
        let dir = TempDir::new("missing-key");
        let cfg = config(&dir);
        let store = SecretStore::open(&cfg).expect("open");
        let envelope = envelope_for(&store, "gateways", "X4", "cek-1", b"v1");
        store
            .apply("gateways", "X4", 1, "cek-1", &envelope)
            .unwrap();
        drop(store);

        fs::remove_file(&cfg.key_path).unwrap();
        let error = SecretStore::open(&cfg).err().expect("must refuse");
        let message = error.to_string();
        assert!(
            message.contains("refusing to generate a new key"),
            "{message}"
        );
        assert!(message.contains("1 item(s)"), "{message}");
        assert!(!cfg.key_path.exists(), "must not write a replacement key");
    }

    #[test]
    fn missing_key_file_with_empty_store_generates_new_key() {
        let dir = TempDir::new("fresh-key");
        let cfg = config(&dir);
        let store = SecretStore::open(&cfg).expect("open");
        assert!(cfg.key_path.exists());
        let envelope = envelope_for(&store, "gateways", "X4", "cek-1", b"v1");
        store
            .apply("gateways", "X4", 1, "cek-1", &envelope)
            .unwrap();
        store.delete("gateways", "X4", 2).unwrap();
        drop(store);

        // 只剩墓碑、没有条目：允许重新生成密钥（墓碑不需要解密密钥）。
        fs::remove_file(&cfg.key_path).unwrap();
        let reopened = SecretStore::open(&cfg).expect("tombstone-only store may generate a key");
        assert!(cfg.key_path.exists());
        let err = reopened
            .apply("gateways", "X4", 1, "cek-1", &envelope)
            .unwrap_err();
        assert_eq!(err.code(), "secret_revision_stale");
    }

    #[test]
    fn different_key_marks_items_unreadable_and_reports_them() {
        let dir = TempDir::new("rekeyed");
        let cfg = config(&dir);
        let store = SecretStore::open(&cfg).expect("open");
        let envelope = envelope_for(&store, "gateways", "X4", "cek-1", b"v1");
        store
            .apply("gateways", "X4", 1, "cek-1", &envelope)
            .unwrap();
        drop(store);

        // 换了一把钥匙（文件在，但不是原来那把）：旧密文只能进 unreadable。
        let rotated_cfg = SecretConfig {
            store_path: cfg.store_path.clone(),
            key_path: dir.0.join("secret-b.key"),
            schema_path: None,
        };
        drop(
            SecretStore::open(&SecretConfig {
                store_path: dir.0.join("unused.json"),
                key_path: rotated_cfg.key_path.clone(),
                schema_path: None,
            })
            .expect("generate rotated key"),
        );
        let rotated = SecretStore::open(&rotated_cfg).expect("open with rotated key");
        assert_eq!(rotated.item_count(), 0);
        assert_eq!(rotated.unreadable_count(), 1);
        assert!(rotated.is_unreadable("gateways", "X4"));
        assert!(rotated.get("gateways", "X4").is_none());

        let summaries = rotated.list("gateways");
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].key, "X4");
        assert_eq!(summaries[0].revision, 1);
        assert!(summaries[0].unreadable);
        assert_eq!(rotated.collections(), vec!["gateways".to_string()]);

        // 更高的 revision 用新钥重新封装后被接受，能覆盖旧的 unreadable（重封后恢复可读）。
        let recovered = envelope_for(&rotated, "gateways", "X4", "cek-2", b"v2");
        assert_eq!(
            rotated
                .apply("gateways", "X4", 2, "cek-2", &recovered)
                .unwrap(),
            ApplyOutcome::Applied
        );
        assert_eq!(rotated.unreadable_count(), 0);
        assert_eq!(rotated.item_count(), 1);
        assert_eq!(&*rotated.get("gateways", "X4").unwrap().value, b"v2");
        assert!(!rotated.list("gateways")[0].unreadable);

        drop(rotated);
        let reopened = SecretStore::open(&rotated_cfg).expect("reopen");
        assert_eq!(reopened.unreadable_count(), 0);
        assert_eq!(&*reopened.get("gateways", "X4").unwrap().value, b"v2");
    }

    #[test]
    fn wrong_aad_or_recipient_key_cannot_be_applied() {
        let dir = TempDir::new("wrong");
        let store = SecretStore::open(&config(&dir)).expect("open");
        let recipient = RecipientKey::new(store.kid(), store.public_key());
        let wrong_aad = encrypt(b"x", "some-other-aad", &[recipient]).unwrap();
        let err = store
            .apply("gateways", "X4", 1, "cek-1", &wrong_aad)
            .unwrap_err();
        assert_eq!(err.code(), "secret_decrypt_failed");
    }
}
