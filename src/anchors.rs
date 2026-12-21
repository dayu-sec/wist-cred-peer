//! 向 cred 暴露本服务的信任锚（只读、按请求读文件）。
//!
//! 作用对象与 `PUT /api/v1/internal/trust-bundle` 相反：这里是 cred 主动来拉取。
//! 所有路径都在已配置的 mTLS listener 内，调用方身份由握手层保证（只认 cred 的 CA-I 客户端证书）。

use serde::Serialize;
use wist_auth::trust_bundle::{AnchorKind, inspect_bundle_pem};

use crate::config::{Config, TrustAnchorFile};

/// 提供给 cred 的一条信任锚（证书公钥，绝不包含私钥）。
#[derive(Debug, Clone, Serialize)]
pub struct ServedTrustAnchor {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub kind: AnchorKind,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    pub pem: String,
}

/// `GET /api/v1/internal/trust-anchors` 的响应体。
#[derive(Debug, Clone, Serialize)]
pub struct ServedTrustAnchors {
    /// 配置 + 证书内容摘要（cred 用它做变化检测；文件没变就不变）。
    pub revision: String,
    pub anchors: Vec<ServedTrustAnchor>,
}

/// 读取配置中的信任锚文件并生成响应；任何一个文件不可读/不合法都返回明确错误。
pub fn served(config: &Config) -> Result<ServedTrustAnchors, String> {
    let mut anchors = Vec::with_capacity(config.trust_anchors.len());
    for item in &config.trust_anchors {
        anchors.push(load_anchor(item)?);
    }
    let bytes = serde_json::to_vec(&anchors)
        .map_err(|error| format!("serialize trust anchors: {error}"))?;
    let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
    let revision = digest
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(ServedTrustAnchors { revision, anchors })
}

fn load_anchor(item: &TrustAnchorFile) -> Result<ServedTrustAnchor, String> {
    let text = std::fs::read_to_string(&item.file)
        .map_err(|error| format!("read trust anchor {}: {error}", item.file.display()))?;
    let (_sha256, _subject, _issuer, _not_before, _not_after, is_ca) = inspect_bundle_pem(&text)
        .map_err(|error| format!("trust anchor {}: {error}", item.file.display()))?;
    let kind = match item.kind {
        Some(kind) => {
            if (kind == AnchorKind::Ca) != is_ca {
                return Err(format!(
                    "trust anchor {}: configured kind {} does not match certificate basicConstraints",
                    item.file.display(),
                    kind.as_str()
                ));
            }
            kind
        }
        None => {
            if is_ca {
                AnchorKind::Ca
            } else {
                AnchorKind::Leaf
            }
        }
    };
    // id 未显式配置时留给 cred 生成（cred 会按 service + 证书 sha 生成且受 64 字符上限约束）。
    let id = item.id.clone();
    let hosts: Vec<String> = item
        .hosts
        .iter()
        .map(|host| host.trim().to_ascii_lowercase())
        .filter(|host| !host.is_empty())
        .collect();
    Ok(ServedTrustAnchor {
        id,
        kind,
        hosts,
        pem: text.trim().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wist-cred-peer-anchors-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn cert_pem(cn: &str, is_ca: bool) -> String {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.is_ca = if is_ca {
            IsCa::Ca(BasicConstraints::Unconstrained)
        } else {
            IsCa::NoCa
        };
        let key = KeyPair::generate().expect("key");
        params.self_signed(&key).expect("self signed").pem()
    }

    #[test]
    fn serves_auto_kind_normalized_hosts_and_a_stable_revision() {
        let dir = temp_dir("serve");
        let ca_path = dir.join("ca.pem");
        std::fs::write(&ca_path, cert_pem("Control Center CA", true)).expect("write ca");
        let config = Config::new("wist-center", dir.join("credentials.json")).trust_anchor(
            TrustAnchorFile::new(&ca_path).hosts([
                " Center.Example.COM ",
                "",
                "center.example.com",
            ]),
        );

        let first = served(&config).expect("served");
        assert_eq!(first.anchors.len(), 1);
        assert_eq!(first.anchors[0].kind, AnchorKind::Ca);
        assert_eq!(
            first.anchors[0].hosts,
            vec![
                "center.example.com".to_string(),
                "center.example.com".to_string()
            ],
            "peer only trims/lowercases; dedup happens in cred"
        );
        assert!(first.anchors[0].id.is_none());

        // 同一文件内容 => revision 稳定。
        let second = served(&config).expect("served again");
        assert_eq!(first.revision, second.revision);
        assert_eq!(first.revision.len(), 64);

        // 文件轮换（内容变了）=> revision 变。
        std::fs::write(&ca_path, cert_pem("Rotated Control Center CA", true)).expect("write");
        let third = served(&config).expect("served after rotate");
        assert_ne!(first.revision, third.revision);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn configured_kind_must_match_certificate_basic_constraints() {
        let dir = temp_dir("kind");
        let leaf_path = dir.join("leaf.pem");
        std::fs::write(&leaf_path, cert_pem("center server", false)).expect("write leaf");

        let wrong = Config::new("wist-center", dir.join("credentials.json"))
            .trust_anchor(TrustAnchorFile::new(&leaf_path).kind(AnchorKind::Ca));
        let error = served(&wrong).expect_err("kind mismatch must fail");
        assert!(error.contains("basicConstraints"), "{error}");

        let right = Config::new("wist-center", dir.join("credentials.json"))
            .trust_anchor(TrustAnchorFile::new(&leaf_path).kind(AnchorKind::Leaf));
        let ok = served(&right).expect("leaf kind matches");
        assert_eq!(ok.anchors[0].kind, AnchorKind::Leaf);

        // 不含证书的 PEM 也要报错，不能默默当空锚发出去。
        let bad_path = dir.join("bad.pem");
        std::fs::write(
            &bad_path,
            "-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----",
        )
        .expect("write bad");
        let bad =
            Config::new("wist-center", dir.join("credentials.json")).trust_anchor_file(&bad_path);
        let error = served(&bad).expect_err("invalid pem must fail");
        assert!(error.contains("bad.pem"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_empty_config_serves_an_empty_deterministic_list() {
        let dir = temp_dir("empty");
        let config = Config::new("wist-center", dir.join("credentials.json"));
        let first = served(&config).expect("served");
        assert!(first.anchors.is_empty());
        assert_eq!(first.revision.len(), 64);
        assert_eq!(first.revision, served(&config).unwrap().revision);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
