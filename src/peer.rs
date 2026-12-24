//! 验证方的**自身状态**：摘要表 + 裁剪策略 + 「这个调用方是不是 cred」。

use std::sync::Arc;

use wist_auth::credential::{CredentialError, CredentialStore, StoreParams, VerifiedCredential};
use wist_auth::trust_bundle::TrustBundle;
use wist_pki::PeerIdentity;

use crate::anchors::ServedTrustAnchors;
use crate::config::Config;
use crate::error::{Error, Result};
use crate::secrets::SecretStore;
use crate::trust::{ApplyResult, TrustError, TrustRuntime};

/// 一个验证方（X）的运行时。
///
/// 它是**进程内的单例**：`Peer::open` 之后用 `Arc<Peer>` 共享，摘要表自带读写锁，
/// 多个请求并发登记/校验是安全的。
pub struct Peer {
    config: Arc<Config>,
    store: CredentialStore,
    /// trust bundle / issuer keyset 状态（watch 通知宿主热加载）。
    trust: Arc<TrustRuntime>,
    /// 安全资源订阅状态（密文落盘 + 明文内存）。`None` = 本服务不接收资源。
    secrets: Option<Arc<SecretStore>>,
    /// 初始化闸门：**跟着进程（Peer）走**，不跟着 router 走 ——
    /// 同一个 Peer 可能被构建出多个 router（测试、多端口挂载），而"只允许初始化一次"
    /// 是进程级不变量。
    init_gate: tokio::sync::Mutex<()>,
}

impl Peer {
    /// 打开（或新建）摘要表。
    ///
    /// 落盘文件只存 `sha256` 摘要；重启后照常可用，不需要 cred 重推。
    pub fn open(config: Config) -> Result<Arc<Self>> {
        if config.audience.trim().is_empty() {
            return Err(Error::Config("audience must not be empty".into()));
        }
        if config.base_path.trim().is_empty() || !config.base_path.starts_with('/') {
            return Err(Error::Config(
                "base_path must be an absolute path such as /api/v1/internal/credentials".into(),
            ));
        }
        if config.allowed_issuers.is_empty() {
            // 不拦启动：本地调试可能先起服务再补配置。但推不进来，日志里会看到 403。
        }
        if config.require_signature && config.issuer_public_keys.is_empty() {
            return Err(Error::Config(
                "require_signature = true needs at least one issuer_public_key".into(),
            ));
        }
        if config.clock_skew_seconds < 0 {
            return Err(Error::Config(
                "clock_skew_seconds must not be negative".into(),
            ));
        }
        // 自注册的三件前提必须是**配置期**成立的：
        // 否则要么什么人都能初始化（空 setup code），要么初始化必然失败（缺落点/缺地址）。
        if let Some(init) = &config.init {
            if init.setup_code.trim().is_empty() {
                return Err(Error::Config(
                    "init.setup_code must not be empty: an empty code lets anyone point this \
                     service at their own cred center"
                        .into(),
                ));
            }
            if config.identity.is_none() {
                return Err(Error::Config(
                    "init is enabled but identity paths are missing (nothing to write the \
                     registration materials to)"
                        .into(),
                ));
            }
            if config
                .publish_endpoint
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
            {
                return Err(Error::Config(
                    "init is enabled but publish_endpoint is missing: the peer must report the \
                     address cred will dial, and that value comes from the deployment config"
                        .into(),
                ));
            }
            // 空地址上面已经拒了；这里拒「渲染了但没主机名」的占位符（`https://:18802/…`）。
            // 这种地址在初始化页上不会自己暴露：能签出一张签给 `""` 的证书、
            // 也能“注册成功”，到 cred 拨号时才发现握手不过。
            if let Some(endpoint) = config.publish_endpoint.as_deref()
                && crate::init::host_of(endpoint.trim()).is_none()
            {
                return Err(Error::Config(format!(
                    "publish_endpoint {:?} has no usable host: cred dials this address and the \
                     certificate SAN is taken from it, so a placeholder is not acceptable",
                    endpoint.trim()
                )));
            }
            if init.insecure_tls && init.ca_file.is_some() {
                return Err(Error::Config(
                    "init.ca_file and init.insecure_tls are mutually exclusive: pick a trust anchor \
                     or knowingly skip verification, not both"
                        .into(),
                ));
            }
            if let Some(ca_file) = &init.ca_file
                && !ca_file.is_file()
            {
                return Err(Error::Config(format!(
                    "init.ca_file {} does not exist",
                    ca_file.display()
                )));
            }
            if let Some(expected) = &init.expected_cred_cert_sha256 {
                let value = expected.trim();
                if value.len() != 64 || !value.chars().all(|ch| ch.is_ascii_hexdigit()) {
                    return Err(Error::Config(
                        "init.expected_cred_cert_sha256 must be a 64-character hex SHA-256".into(),
                    ));
                }
            }
        }
        // 上限 <= 0 会让凭据一登记就过期；这是配置错，不是运行时问题。
        if let Some((role, seconds)) = config
            .max_ttl_by_role
            .iter()
            .find(|(_, seconds)| **seconds <= 0)
        {
            return Err(Error::Config(format!(
                "max_ttl for role {role:?} must be > 0, got {seconds}"
            )));
        }

        let params = StoreParams {
            known_roles: config.known_roles.clone(),
            max_ttl_by_role: config.max_ttl_by_role.clone(),
            visible_resources: config.visible_resources.clone(),
            clock_skew_seconds: config.clock_skew_seconds,
            require_signature: config.require_signature,
            issuer_public_keys: config.issuer_public_keys.clone(),
        };
        let store = CredentialStore::open(config.store_path.clone(), params)
            .map_err(|err| Error::Store(err.to_string()))?;

        let trust = Arc::new(TrustRuntime::open(&config));
        store.update_issuer_public_keys(trust.credential_keys());
        let secrets = match &config.secrets {
            Some(secret_config) => Some(Arc::new(SecretStore::open(secret_config)?)),
            None => None,
        };
        Ok(Arc::new(Self {
            config: Arc::new(config),
            init_gate: tokio::sync::Mutex::new(()),
            store,
            trust,
            secrets,
        }))
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// 当前登记了几条（给健康检查 / 运维看）。
    pub fn registered(&self) -> usize {
        self.store.entries().len()
    }

    /// 启动加载时因签名不合格被丢弃的条数（运维应当关注：非 0 意味着磁盘被改过）。
    pub fn rejected_on_load(&self) -> usize {
        self.store.rejected_on_load()
    }

    /// 当前 trust bundle（无则 None）。
    pub fn trust_bundle(&self) -> Option<Arc<TrustBundle>> {
        self.trust.bundle()
    }

    /// 订阅 trust bundle 更新（宿主用来热加载；首值即为当前状态）。
    pub fn subscribe_trust_bundle(&self) -> tokio::sync::watch::Receiver<Option<Arc<TrustBundle>>> {
        self.trust.subscribe()
    }

    pub fn trust_bundle_supported(&self) -> bool {
        self.trust.supported()
    }

    /// 是否能验证 bundle 内嵌的 root 签名 keyset（需要接入时 pin 过 root 公钥）。
    pub fn bundle_issuer_keys_supported(&self) -> bool {
        self.trust.bundle_issuer_keys_supported()
    }

    /// 是否支持从 root-signed keyset 自动采纳新的 root 集合（自动 root 轮换）。
    pub fn root_rotation_supported(&self) -> bool {
        self.trust.root_rotation_supported()
    }

    pub fn trust_bundle_revision(&self) -> u64 {
        self.trust.revision()
    }

    pub fn issuer_keys_generation(&self) -> u64 {
        self.trust.keyset_generation()
    }

    pub fn supported_signature_algorithms(&self) -> Vec<&'static str> {
        self.trust.supported_algorithms()
    }

    /// 本服务向 cred 暴露的信任锚（每次请求按配置读文件，文件轮换无需重启）。
    pub fn served_trust_anchors(&self) -> std::result::Result<ServedTrustAnchors, String> {
        crate::anchors::served(&self.config)
    }

    pub(crate) fn apply_trust_bundle(
        &self,
        bundle: TrustBundle,
    ) -> std::result::Result<ApplyResult, TrustError> {
        let result = self.trust.apply_bundle(bundle);
        if result.is_ok() {
            self.store
                .update_issuer_public_keys(self.trust.credential_keys());
        }
        result
    }

    pub(crate) fn apply_issuer_keys(
        &self,
        keyset: wist_auth::trust_bundle::IssuerKeySet,
    ) -> std::result::Result<ApplyResult, TrustError> {
        let result = self.trust.apply_keyset(keyset);
        if result.is_ok() {
            self.store
                .update_issuer_public_keys(self.trust.credential_keys());
        }
        result
    }

    /// 订阅者侧的秘密存储（未启用时为 `None`）。
    pub fn secret_store(&self) -> Option<&Arc<SecretStore>> {
        self.secrets.as_ref()
    }

    pub fn secrets_enabled(&self) -> bool {
        self.secrets.is_some()
    }

    /// 是否提供了主订阅者维护的集合定义表（`GET /api/v1/internal/secret-schema`）。
    pub fn secret_schema_enabled(&self) -> bool {
        self.config
            .secrets
            .as_ref()
            .and_then(|secrets| secrets.schema_path.as_ref())
            .is_some()
    }

    /// 本机订阅者公钥（hex），发给 cred 登记用。
    pub fn secret_public_key_hex(&self) -> Option<String> {
        self.secrets.as_ref().map(|store| store.public_key_hex())
    }

    /// 本机密钥标识（与 cred 按公钥推导的值一致）。
    pub fn secret_kid(&self) -> Option<&str> {
        self.secrets.as_ref().map(|store| store.kid())
    }

    /// 宿主读取内存里的明文资源。
    pub fn secret_value(&self, collection: &str, key: &str) -> Option<crate::secrets::SecretValue> {
        self.secrets.as_ref()?.get(collection, key)
    }

    /// 宿主读取资源的本地路由（**只应挂在本服务自己的内网/进程内监听上**）。
    ///
    /// 端点：`GET /api/v1/secrets`、`GET /api/v1/secrets/{collection}`、
    /// `GET /api/v1/secrets/{collection}/{key}`。
    pub fn secret_router(self: &Arc<Self>) -> axum::Router {
        crate::secret_api::router(self.clone())
    }

    /// axum 路由：`POST {base}`、`POST {base}/{id}/revoke`、`GET /healthz`。
    ///
    /// 挂进已有服务时，记得在请求上注入 `Extension<PeerIdentity>`。
    pub fn router(self: &Arc<Self>) -> axum::Router {
        crate::api::router(self.clone(), false)
    }

    /// 多一个 `POST /verify`（`{token}` → 判定结果）。**只给示例/联调用**：
    /// 生产里 token 不应该交给对端服务做「额外」校验。
    pub fn router_with_verify(self: &Arc<Self>) -> axum::Router {
        crate::api::router(self.clone(), true)
    }

    pub(crate) fn store(&self) -> &CredentialStore {
        &self.store
    }

    /// 初始化闸门（见字段注释）。
    pub(crate) fn init_gate(&self) -> &tokio::sync::Mutex<()> {
        &self.init_gate
    }

    /// 本地校验一条 token。`audience` 用本服务的名字，不需要调用方再传。
    pub fn verify(&self, token: &str) -> std::result::Result<VerifiedCredential, CredentialError> {
        self.store.verify(token, &self.config.audience)
    }

    /// 应用层信任：握手期已由 CA-I 验过链，这里只做**身份白名单**。
    ///
    /// 返回 `Err(code)` 时调用方直接映射成 401/403。
    pub(crate) fn authorize(
        &self,
        identity: Option<&PeerIdentity>,
    ) -> std::result::Result<(), AuthDenial> {
        let Some(identity) = identity else {
            return Err(AuthDenial {
                status: 401,
                code: "client_certificate_required",
                message: "this endpoint requires mutual TLS: present a client certificate",
            });
        };
        if !self
            .config
            .allowed_issuers
            .iter()
            .any(|allowed| allowed == &identity.id)
        {
            return Err(AuthDenial {
                status: 403,
                code: "issuer_not_allowed",
                message: "the client certificate is not an allowed credential issuer",
            });
        }
        Ok(())
    }
}

/// 拒绝原因（对外只给稳定的 code，不泄露白名单内容）。
pub(crate) struct AuthDenial {
    pub status: u16,
    pub code: &'static str,
    pub message: &'static str,
}
