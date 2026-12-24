//! 主订阅者（如 `wist-center`）维护的**安全资源集合定义表**（只读、按请求读文件）。
//!
//! 定义表只描述“期望有哪些集合 / 条目 key”，不携带任何秘密值：
//!
//! - 集合 `key`：稳定机器标识（cred 的集合名），创建集合时由它带入；
//! - `display_name`：给人看的名字；
//! - `items`：已知条目 key（例如网关 ID）。
//!
//! cred 通过 `GET /api/v1/internal/secret-schema` 拉取；`revision` 是集合内容的摘要，
//! 用于变化检测（`generated_at` 变化不会改变 revision）。

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use wist_auth::envelope::validate_secret_name;

use crate::config::Config;

pub const SECRET_SCHEMA_VERSION: u32 = 1;

const MAX_COLLECTIONS: usize = 64;
const MAX_ITEMS_PER_COLLECTION: usize = 2048;
const MAX_DISPLAY_NAME_CHARS: usize = 128;

fn default_version() -> u32 {
    SECRET_SCHEMA_VERSION
}

/// 定义表文件与响应里的 schema 主体。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SecretSchema {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub generated_at: i64,
    #[serde(default)]
    pub collections: Vec<SecretSchemaCollection>,
}

/// 一个期望存在的集合。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SecretSchemaCollection {
    /// 稳定机器标识（cred 集合名，也用于 URL path）。
    pub key: String,
    /// 人读展示名；纯展示用途，不参与寻址。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// 期望存在的条目 key（去重后保存）。
    #[serde(default)]
    pub items: Vec<String>,
}

/// `GET /api/v1/internal/secret-schema` 的响应体。
#[derive(Debug, Clone, Serialize)]
pub struct ServedSecretSchema {
    /// 集合内容的摘要（不包含 `generated_at`）。
    pub revision: String,
    pub schema: SecretSchema,
}

impl SecretSchema {
    /// 校验并规范化：限制规模、去重条目、清理展示名。
    pub fn normalize(self) -> Result<Self, String> {
        if self.version != SECRET_SCHEMA_VERSION {
            return Err(format!(
                "unsupported secret schema version {} (expected {SECRET_SCHEMA_VERSION})",
                self.version
            ));
        }
        if self.collections.len() > MAX_COLLECTIONS {
            return Err(format!(
                "secret schema declares {} collections (limit {MAX_COLLECTIONS})",
                self.collections.len()
            ));
        }
        let mut seen_collections = BTreeSet::new();
        let mut collections = Vec::with_capacity(self.collections.len());
        for collection in self.collections {
            validate_secret_name(&collection.key).map_err(|error| format!("collection {error}"))?;
            if !seen_collections.insert(collection.key.clone()) {
                return Err(format!(
                    "duplicate collection key {:?} in secret schema",
                    collection.key
                ));
            }
            if collection.items.len() > MAX_ITEMS_PER_COLLECTION {
                return Err(format!(
                    "collection {:?} declares {} items (limit {MAX_ITEMS_PER_COLLECTION})",
                    collection.key,
                    collection.items.len()
                ));
            }
            let display_name = collection
                .display_name
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty());
            if let Some(name) = &display_name
                && name.chars().count() > MAX_DISPLAY_NAME_CHARS
            {
                return Err(format!(
                    "collection {:?} display_name exceeds {MAX_DISPLAY_NAME_CHARS} characters",
                    collection.key
                ));
            }
            let mut seen_items = BTreeSet::new();
            let mut items = Vec::with_capacity(collection.items.len());
            for item in collection.items {
                validate_secret_name(&item)
                    .map_err(|error| format!("collection {:?}: item {error}", collection.key))?;
                if seen_items.insert(item.clone()) {
                    items.push(item);
                }
            }
            collections.push(SecretSchemaCollection {
                key: collection.key,
                display_name,
                items,
            });
        }
        Ok(Self {
            version: self.version,
            generated_at: self.generated_at,
            collections,
        })
    }
}

/// 读取配置中的定义表文件；未配置时返回错误（调用方先判 `schema_enabled`）。
pub fn served(config: &Config) -> Result<ServedSecretSchema, String> {
    let Some(path) = config
        .secrets
        .as_ref()
        .and_then(|secrets| secrets.schema_path.as_ref())
    else {
        return Err("secret schema is not configured".to_string());
    };
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("read secret schema {}: {error}", path.display()))?;
    let schema: SecretSchema = serde_json::from_str(&text)
        .map_err(|error| format!("parse secret schema {}: {error}", path.display()))?;
    let schema = schema
        .normalize()
        .map_err(|error| format!("invalid secret schema {}: {error}", path.display()))?;
    let bytes = serde_json::to_vec(&schema.collections)
        .map_err(|error| format!("serialize secret schema: {error}"))?;
    let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
    let revision = digest
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(ServedSecretSchema { revision, schema })
}

/// `/healthz` 用的三元组：`(supported, revision, error)`。
pub fn health(config: &Config) -> (bool, Option<String>, Option<String>) {
    let enabled = config
        .secrets
        .as_ref()
        .and_then(|secrets| secrets.schema_path.as_ref())
        .is_some();
    if !enabled {
        return (false, None, None);
    }
    match served(config) {
        Ok(served) => (true, Some(served.revision), None),
        Err(error) => (true, None, Some(error)),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    static NEXT_ID: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "wist-cred-peer-schema-{tag}-{}-{id}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn config(dir: &TempDir, schema_path: Option<PathBuf>) -> Config {
        let mut cfg = Config::new("wist-center", dir.0.join("credentials.json"))
            .allow_issuer("wist-cred")
            .secret_store(dir.0.join("secrets.json"), dir.0.join("secret.key"));
        if let Some(path) = schema_path {
            cfg = cfg.secret_schema(path);
        }
        cfg
    }

    #[test]
    fn normalize_trims_display_name_and_dedupes_items() {
        let schema = SecretSchema {
            version: 1,
            generated_at: 0,
            collections: vec![SecretSchemaCollection {
                key: "gateway-maintenance".to_string(),
                display_name: Some(" 网关维护码 ".to_string()),
                items: vec![
                    "gw-002".to_string(),
                    "gw-001".to_string(),
                    "gw-002".to_string(),
                ],
            }],
        }
        .normalize()
        .expect("normalize");
        assert_eq!(
            schema.collections[0].display_name.as_deref(),
            Some("网关维护码")
        );
        assert_eq!(schema.collections[0].items, vec!["gw-002", "gw-001"]);
    }

    #[test]
    fn normalize_rejects_bad_keys_duplicates_and_unsupported_version() {
        let bad_key = SecretSchema {
            version: 1,
            generated_at: 0,
            collections: vec![SecretSchemaCollection {
                key: "has space".to_string(),
                display_name: None,
                items: vec![],
            }],
        };
        assert!(bad_key.normalize().unwrap_err().contains("collection"));

        let duplicate = SecretSchema {
            version: 1,
            generated_at: 0,
            collections: vec![
                SecretSchemaCollection {
                    key: "a".to_string(),
                    display_name: None,
                    items: vec![],
                },
                SecretSchemaCollection {
                    key: "a".to_string(),
                    display_name: None,
                    items: vec![],
                },
            ],
        };
        assert!(duplicate.normalize().unwrap_err().contains("duplicate"));

        let version = SecretSchema {
            version: 99,
            generated_at: 0,
            collections: vec![],
        };
        assert!(version.normalize().unwrap_err().contains("version"));
    }

    #[test]
    fn normalize_rejects_invalid_items_and_oversized_display_names() {
        let bad_item = SecretSchema {
            version: 1,
            generated_at: 0,
            collections: vec![SecretSchemaCollection {
                key: "gateway-maintenance".to_string(),
                display_name: None,
                items: vec!["bad key".to_string()],
            }],
        };
        let error = bad_item.normalize().unwrap_err();
        assert!(error.contains("item"), "{error}");

        let long_name = SecretSchema {
            version: 1,
            generated_at: 0,
            collections: vec![SecretSchemaCollection {
                key: "gateway-maintenance".to_string(),
                display_name: Some("x".repeat(MAX_DISPLAY_NAME_CHARS + 1)),
                items: vec![],
            }],
        };
        let error = long_name.normalize().unwrap_err();
        assert!(error.contains("display_name"), "{error}");
    }

    #[test]
    fn missing_version_defaults_to_current_contract() {
        let schema: SecretSchema =
            serde_json::from_str(r#"{"collections":[{"key":"gateway-maintenance","items":[]}]}"#)
                .expect("parse without version");
        assert_eq!(schema.version, SECRET_SCHEMA_VERSION);
        assert!(schema.normalize().is_ok());
    }

    #[test]
    fn valid_schema_health_reports_supported_and_revision() {
        let dir = TempDir::new("health");
        let path = dir.0.join("secret-schema.json");
        std::fs::write(
            &path,
            r#"{"version":1,"collections":[{"key":"gateway-maintenance","items":["gw-001"]}]}"#,
        )
        .expect("write");
        let cfg = config(&dir, Some(path));
        let (supported, revision, error) = health(&cfg);
        assert!(supported);
        assert_eq!(revision.as_deref().map(str::len), Some(64));
        assert!(error.is_none());
    }

    #[test]
    fn served_revision_ignores_generated_at_and_changes_with_items() {
        let dir = TempDir::new("serve");
        let path = dir.0.join("secret-schema.json");
        let cfg = config(&dir, Some(path.clone()));

        let first = SecretSchema {
            version: 1,
            generated_at: 10,
            collections: vec![SecretSchemaCollection {
                key: "gateway-maintenance".to_string(),
                display_name: Some("网关维护码".to_string()),
                items: vec!["gw-001".to_string()],
            }],
        };
        std::fs::write(&path, serde_json::to_string(&first).unwrap()).expect("write");
        let served_first = served(&cfg).expect("served");
        assert_eq!(served_first.revision.len(), 64);
        assert_eq!(served_first.schema.collections[0].items, vec!["gw-001"]);

        let second = SecretSchema {
            generated_at: 20,
            ..first.clone()
        };
        std::fs::write(&path, serde_json::to_string(&second).unwrap()).expect("write");
        assert_eq!(served(&cfg).unwrap().revision, served_first.revision);

        let third = SecretSchema {
            collections: vec![SecretSchemaCollection {
                items: vec!["gw-001".to_string(), "gw-002".to_string()],
                ..first.collections[0].clone()
            }],
            ..first
        };
        std::fs::write(&path, serde_json::to_string(&third).unwrap()).expect("write");
        assert_ne!(served(&cfg).unwrap().revision, served_first.revision);
    }

    #[test]
    fn missing_or_malformed_file_is_reported() {
        let dir = TempDir::new("missing");
        let path = dir.0.join("secret-schema.json");
        let cfg = config(&dir, Some(path.clone()));
        let (supported, revision, error) = health(&cfg);
        assert!(supported);
        assert!(revision.is_none());
        assert!(
            error
                .as_deref()
                .is_some_and(|text| text.contains("secret-schema.json"))
        );

        std::fs::write(&path, "not json").expect("write");
        assert!(served(&cfg).unwrap_err().contains("parse secret schema"));

        let disabled = config(&dir, None);
        assert_eq!(health(&disabled), (false, None, None));
        assert!(served(&disabled).is_err());
    }
}
