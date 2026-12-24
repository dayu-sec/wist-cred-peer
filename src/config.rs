//! 接入配置：本服务叫什么、信任哪个签发方、能验什么。

use std::collections::BTreeMap;
use std::path::PathBuf;

use wist_auth::trust_bundle::AnchorKind;

use crate::DEFAULT_BASE_PATH;

/// 一个要暴露给 cred 拉取的信任锚文件（证书公钥）。
///
/// 文件路径由部署配置显式给出（不在公共脚本里硬编码），按请求读取：
/// 轮换时替换文件即可，无需重启。
#[derive(Debug, Clone)]
pub struct TrustAnchorFile {
    pub file: PathBuf,
    /// 不写时按证书 `basicConstraints` 自动判定（CA=true → ca，否则 leaf）。
    pub kind: Option<AnchorKind>,
    /// 这个锚适用的主机名；空 = 由 cred 回落为 `[peer.host]`。
    pub hosts: Vec<String>,
    /// 可选的自定义锚 id；不写时留给 cred 按 `peer-<service>-<sha12>` 生成。
    pub id: Option<String>,
}

impl TrustAnchorFile {
    pub fn new(file: impl Into<PathBuf>) -> Self {
        Self {
            file: file.into(),
            kind: None,
            hosts: Vec::new(),
            id: None,
        }
    }

    pub fn kind(mut self, kind: AnchorKind) -> Self {
        self.kind = Some(kind);
        self
    }

    pub fn hosts<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.hosts = hosts.into_iter().map(Into::into).collect();
        self
    }

    pub fn id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }
}

/// 安全资源（订阅者秘密）落盘与私钥配置。
///
/// 启用后在 `Peer` 的路由里多出一组内部接收端点（cred 推送密文信封），
/// 同时宿主可以通过 `Peer::secret_router()` / `Peer::secret_value()` 读内存里的明文。
///
/// **密文可以落盘，明文只在内存**：`store_path` 存的是信封（密文），
/// `key_path` 是订阅者自己的 X25519 私钥（0600，自动生成）。
#[derive(Debug, Clone)]
pub struct SecretConfig {
    /// 密文信封缓存（JSON，0600）。重启后用它 + 私钥在内存里重新解出明文。
    pub store_path: PathBuf,
    /// 订阅者 X25519 私钥（hex，0600）；文件不存在时自动生成并写入。
    pub key_path: PathBuf,
    /// 可选：主订阅者维护的集合定义表文件（JSON）。
    ///
    /// 配了才挂 `GET /api/v1/internal/secret-schema`；按请求读文件，
    /// 定义表只是元数据（集合 key / 展示名 / 已知条目 key），不含任何秘密值。
    pub schema_path: Option<PathBuf>,
}

/// 一个验证方（X）的接入配置。
///
/// 全部是**本服务自己的决定**，不是 cred 传过来的：cred 只能提议，这里是上限。
#[derive(Debug, Clone)]
pub struct Config {
    /// 本服务的名字，也就是 cred 侧的认证系统名；凭据的 `audience` 必须等于它。
    pub audience: String,
    /// 摘要表落盘位置（只存 sha256）。父目录不存在会自动建。
    pub store_path: PathBuf,
    /// 接收路径前缀。默认 [`DEFAULT_BASE_PATH`]，与 cred 的 `[push]` 地址尾部一致。
    pub base_path: String,
    /// 允许的签发方身份（客户端证书的 `id`，通常就是 `wist-cred`）。**空 = 拒绝一切**。
    pub allowed_issuers: Vec<String>,
    /// 本服务认识的角色。不在其中的角色会被丢掉；**空 = 全部丢掉**（fail-closed）。
    pub known_roles: Vec<String>,
    /// 角色 → 有效期上限（秒）。命中多条取最小。
    pub max_ttl_by_role: BTreeMap<String, i64>,
    /// 本服务可见的资源。`None` = 不裁剪（留给业务层判）；`Some` = 取交集。
    pub visible_resources: Option<BTreeMap<String, Vec<String>>>,
    /// 时钟偏移（秒），默认 60。
    pub clock_skew_seconds: i64,
    /// 是否要求每条授权记录都带签发方签名。
    ///
    /// - `register`：缺签名 / 验不过 → 拒收；
    /// - 从磁盘加载：验不过的记录直接丢弃。
    pub require_signature: bool,
    /// 信任的签发方公钥（带算法）。空 = 一把都不信（fail-closed）。
    pub issuer_public_keys: Vec<wist_auth::signing::VerifierKey>,
    /// trust bundle 落盘位置；`None` = 不挂 trust-bundle/keyset 路由（老行为 404）。
    pub trust_bundle_store: Option<PathBuf>,
    /// trust bundle 验签公钥（独立于 credential 钥；为空时回退 `issuer_public_keys`）。
    pub trust_bundle_verifier_keys: Vec<wist_auth::signing::VerifierKey>,
    /// 接入时 pin 的 issuer root 公钥：验 keyset（`issuer_keys`/`issuer-keys`）。
    pub issuer_root_keys: Vec<wist_auth::signing::VerifierKey>,
    /// issuer keyset 落盘位置（可选）。
    pub trust_keyset_store: Option<PathBuf>,
    /// 本服务在 cred 眼里的收数地址（部署事实）。
    ///
    /// 由**部署配置**渲染（如栈里的 `CREDENTIALS_BIND_IP/HOST_PORT`），不由命令行参数给。
    pub publish_endpoint: Option<String>,
    /// 未初始化时接受的注册配置；`None` = 本服务不支持自注册（不挂 `/__init`）。
    pub init: Option<InitConfig>,
    /// 注册产物落点。`None` = 不参与初始化流程。
    pub identity: Option<IdentityFiles>,
    /// 向 cred 暴露的信任锚文件（cred 主动拉取；空 = 拉取时返回空列表）。
    pub trust_anchors: Vec<TrustAnchorFile>,
    /// 是否启用安全资源订阅（`None` = 不接收、不提供）。
    pub secrets: Option<SecretConfig>,
}

/// 自注册（初始化页）的配置。
#[derive(Debug, Clone)]
pub struct InitConfig {
    /// 初始化页必须提交的这个值：保护**对端** —— 否则任何人都能把服务指向自己的 cred 中心。
    pub setup_code: String,
    /// cred 的注册入口（`https://…:4444`）。预置后页面不再让操作者输入。
    pub cred_url: Option<String>,
    /// 信任锚：入口的自签 CA（PEM）。配了就不再靠人眼看指纹。
    pub ca_file: Option<PathBuf>,
    /// 接受自签入口的证书。**与 `ca_file` 互斥**；只用于首次注册，
    /// 且必须显式确认（页面勾选）或配合 `expected_cred_cert_sha256` 固定指纹。
    pub insecure_tls: bool,
    /// 预期 cred 入口叶子证书的 SHA-256（64 hex）。配置后在注册阶段先校验
    /// 实际观察到的入口证书指纹，不一致直接中止且不落任何材料。
    pub expected_cred_cert_sha256: Option<String>,
}

/// 注册产物：服务器证书、私钥、客户端信任锚。
#[derive(Debug, Clone)]
pub struct IdentityFiles {
    pub cert: PathBuf,
    pub key: PathBuf,
    pub client_ca: PathBuf,
}

impl Config {
    /// 最小可用配置：一个名字 + 一个落盘位置。
    ///
    /// `allowed_issuers` 留空 —— 也就是说**默认什么都收不了**，必须显式放行签发方。
    pub fn new(audience: impl Into<String>, store_path: impl Into<PathBuf>) -> Self {
        Self {
            audience: audience.into(),
            store_path: store_path.into(),
            base_path: DEFAULT_BASE_PATH.to_string(),
            allowed_issuers: Vec::new(),
            known_roles: Vec::new(),
            max_ttl_by_role: BTreeMap::new(),
            visible_resources: None,
            clock_skew_seconds: 60,
            require_signature: false,
            issuer_public_keys: Vec::new(),
            trust_bundle_store: None,
            trust_bundle_verifier_keys: Vec::new(),
            issuer_root_keys: Vec::new(),
            trust_keyset_store: None,
            publish_endpoint: None,
            init: None,
            identity: None,
            trust_anchors: Vec::new(),
            secrets: None,
        }
    }

    /// 启用安全资源订阅：密文缓存 + 订阅者私钥落点。
    ///
    /// 配对调用：`store_path`（密文信封）与 `key_path`（X25519 私钥，0600）。
    pub fn secret_store(
        mut self,
        store_path: impl Into<PathBuf>,
        key_path: impl Into<PathBuf>,
    ) -> Self {
        self.secrets = Some(SecretConfig {
            store_path: store_path.into(),
            key_path: key_path.into(),
            schema_path: None,
        });
        self
    }

    /// 声明由本服务维护的集合定义表文件（调用前先启用 [`Config::secret_store`]）。
    ///
    /// 配了之后 cred 可以 `GET /api/v1/internal/secret-schema` 拉取期望的集合与条目 key。
    pub fn secret_schema(mut self, path: impl Into<PathBuf>) -> Self {
        if let Some(secrets) = self.secrets.as_mut() {
            secrets.schema_path = Some(path.into());
        }
        self
    }

    /// 增加一个由 cred 主动拉取的信任锚文件。
    pub fn trust_anchor(mut self, anchor: TrustAnchorFile) -> Self {
        self.trust_anchors.push(anchor);
        self
    }

    /// 简便写法：只给证书文件（kind 自动判定，hosts 由 cred 回落 peer.host）。
    pub fn trust_anchor_file(mut self, file: impl Into<PathBuf>) -> Self {
        self.trust_anchors.push(TrustAnchorFile::new(file));
        self
    }

    /// 本机在 cred 眼里的收数地址（部署配置渲染）。
    pub fn publish_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.publish_endpoint = Some(endpoint.into());
        self
    }

    /// 启用自注册：未初始化时暴露 `/__init`。
    pub fn init(mut self, init: InitConfig) -> Self {
        self.init = Some(init);
        self
    }

    /// 注册产物的落点（证书 / 私钥 / 客户端信任锚）。
    pub fn identity(mut self, files: IdentityFiles) -> Self {
        self.identity = Some(files);
        self
    }

    /// 放行签发方（客户端证书的身份）。不调用它就谁也推不进来。
    pub fn allow_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.allowed_issuers.push(issuer.into());
        self
    }

    /// 声明本服务能验的角色；同时把它们登记进 `known_roles`。
    pub fn known_roles<I, S>(mut self, roles: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.known_roles = roles.into_iter().map(Into::into).collect();
        self
    }

    /// 给某个角色加有效期上限（秒）。
    pub fn max_ttl(mut self, role: impl Into<String>, seconds: i64) -> Self {
        self.max_ttl_by_role.insert(role.into(), seconds);
        self
    }

    /// 改接收路径前缀（默认 `/api/v1/internal/credentials`）。
    pub fn base_path(mut self, path: impl Into<String>) -> Self {
        self.base_path = path.into();
        self
    }

    /// 要求每条授权记录带签发方签名。开了就必须至少放行一把公钥。
    pub fn require_signature(mut self, require: bool) -> Self {
        self.require_signature = require;
        self
    }

    /// 信任一把签发方 Ed25519 公钥（裸 32 字节，兼容旧 API）。
    pub fn issuer_public_key(mut self, key: impl Into<Vec<u8>>) -> Self {
        if let Ok(key) = wist_auth::signing::VerifierKey::ed25519(key.into()) {
            self.issuer_public_keys.push(key);
        }
        self
    }

    /// 信任一把签发方公钥（带算法；P-384/Ed25519 用）。
    pub fn issuer_verifier_key(mut self, key: wist_auth::signing::VerifierKey) -> Self {
        self.issuer_public_keys.push(key);
        self
    }

    /// 从文本加一把签发方公钥：支持旧裸 64-hex（ed25519）与 `ecdsa-p384-sha384:<194-hex>`。
    pub fn issuer_public_key_hex(mut self, text: &str) -> crate::Result<Self> {
        let key =
            wist_auth::signing::parse_verifier_key_line(text).map_err(crate::Error::Config)?;
        self.issuer_public_keys.push(key);
        Ok(self)
    }

    /// 配置 trust bundle 落盘位置（同时开启 trust-bundle / keyset 接收路由）。
    pub fn trust_bundle_store(mut self, path: impl Into<PathBuf>) -> Self {
        self.trust_bundle_store = Some(path.into());
        self
    }

    pub fn trust_keyset_store(mut self, path: impl Into<PathBuf>) -> Self {
        self.trust_keyset_store = Some(path.into());
        self
    }

    pub fn trust_bundle_verifier_key(mut self, key: wist_auth::signing::VerifierKey) -> Self {
        self.trust_bundle_verifier_keys.push(key);
        self
    }

    pub fn issuer_root_key(mut self, key: wist_auth::signing::VerifierKey) -> Self {
        self.issuer_root_keys.push(key);
        self
    }

    /// 从公钥文件文本（多行、可注释）加载 trust-bundle 验签公钥。
    pub fn trust_bundle_verifier_keys_text(mut self, text: &str) -> crate::Result<Self> {
        let keys = wist_auth::signing::parse_verifier_keys(text).map_err(crate::Error::Config)?;
        self.trust_bundle_verifier_keys.extend(keys);
        Ok(self)
    }

    /// 从公钥文件文本（多行、可注释）加载 issuer root 公钥。
    pub fn issuer_root_keys_text(mut self, text: &str) -> crate::Result<Self> {
        let keys = wist_auth::signing::parse_verifier_keys(text).map_err(crate::Error::Config)?;
        self.issuer_root_keys.extend(keys);
        Ok(self)
    }
}
