//! HTTP 面：接收 cred 推来的 `register` / `revoke`，外加一个健康检查。
//!
//! 路由本身**不认识 TLS**：它只读请求上的 `Extension<PeerIdentity>`（握手层注入的身份）。
//! 这样既能独立起服务（[`crate::serve`]），也能挂进已有的 axum 服务。

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use wist_auth::credential::{CredentialEntry, CredentialError};
use wist_auth::envelope::{self, Envelope};
use wist_auth::signing::{SignatureAlgorithm, verify_message};
use wist_auth::trust_bundle::{IssuerKeySet, TrustBundle};
use wist_pki::PeerIdentity;

use crate::peer::{AuthDenial, Peer};
use crate::trust::TrustError;

/// 撤销请求体。
///
/// - `revision`：比本地记录小就算过期（D12）；
/// - `revoked_at`：签发方给的撤销时间；缺省时用本机时间（兼容旧版 cred）；
/// - `signature`：签发方对“已撤销的那条记录”的签名（`require_signature` 时必填）。
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeRequest {
    pub revision: u64,
    #[serde(default)]
    pub revoked_at: Option<i64>,
    #[serde(default)]
    pub signature: Option<String>,
}

/// 联调用的校验请求体。**生产不要挂这个路由**（见 [`Peer::router_with_verify`]）。
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyRequest {
    pub token: String,
}

/// `PUT /api/v1/internal/secrets` 的请求体：一条资源条目的密文信封。
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretPutRequest {
    pub audience: String,
    pub collection: String,
    pub key: String,
    pub revision: u64,
    pub cek_id: String,
    pub envelope: Envelope,
    #[serde(default)]
    pub signature_algorithm: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
}

/// `POST /api/v1/internal/secrets/{collection}/{key}/delete` 的请求体。
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretDeleteRequest {
    pub audience: String,
    pub revision: u64,
    #[serde(default)]
    pub signature_algorithm: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
}

pub(crate) fn router(peer: Arc<Peer>, with_verify_endpoint: bool) -> Router {
    let base = peer.config().base_path.clone();
    let mut app = Router::new()
        .route(&base, post(register))
        .route(&format!("{base}/{{credential_id}}/revoke"), post(revoke))
        .route("/healthz", get(healthz))
        .route("/api/v1/internal/trust-anchors", get(get_trust_anchors));
    if peer.trust_bundle_supported() {
        app = app
            .route("/api/v1/internal/trust-bundle", put(put_trust_bundle))
            .route(
                "/api/v1/internal/issuer-keys",
                put(put_issuer_keys).get(get_issuer_keys),
            );
    }
    if peer.secrets_enabled() {
        app = app
            .route("/api/v1/internal/secrets", put(put_secret))
            .route(
                "/api/v1/internal/secrets/{collection}/{key}/delete",
                post(delete_secret),
            );
    }
    if peer.secret_schema_enabled() {
        app = app.route("/api/v1/internal/secret-schema", get(get_secret_schema));
    }
    if with_verify_endpoint {
        app = app.route("/verify", post(verify));
    }
    app.with_state(peer)
}

/// `POST <base>`：收一条摘要。
async fn register(
    State(peer): State<Arc<Peer>>,
    identity: Option<Extension<PeerIdentity>>,
    Json(entry): Json<CredentialEntry>,
) -> Response {
    if let Err(denial) = peer.authorize(identity.as_ref().map(|Extension(id)| id)) {
        return denial.into_response();
    }
    if entry.audience != peer.config().audience {
        return api_error(
            StatusCode::BAD_REQUEST,
            "audience_mismatch",
            format!(
                "this service is {:?}, the credential targets {:?}",
                peer.config().audience,
                entry.audience
            ),
        );
    }

    match peer.store().register(entry) {
        Ok(effective) => (
            StatusCode::OK,
            Json(json!({ "accepted": true, "effective": effective })),
        )
            .into_response(),
        Err(error) => credential_error(error),
    }
}

/// `POST <base>/{credential_id}/revoke`：撤销。幂等；`revision` 不前进会被拒。
async fn revoke(
    State(peer): State<Arc<Peer>>,
    identity: Option<Extension<PeerIdentity>>,
    Path(credential_id): Path<String>,
    Json(body): Json<RevokeRequest>,
) -> Response {
    if let Err(denial) = peer.authorize(identity.as_ref().map(|Extension(id)| id)) {
        return denial.into_response();
    }

    let revoked_at = body.revoked_at.unwrap_or_else(now_secs);
    match peer
        .store()
        .revoke(&credential_id, body.revision, revoked_at, body.signature)
    {
        Ok(Some(updated)) => (
            StatusCode::OK,
            Json(json!({
                "credential_id": updated.credential_id,
                "revoked_at": updated.revoked_at,
                "revision": updated.revision,
            })),
        )
            .into_response(),
        Ok(None) => api_error(
            StatusCode::NOT_FOUND,
            "credential_not_found",
            "no such credential in this store",
        ),
        Err(error) => credential_error(error),
    }
}

/// `GET /healthz`：cred 的心跳探这里（不是 `/`，避免和业务首页混在一起）。
async fn healthz(State(peer): State<Arc<Peer>>) -> Json<Value> {
    let anchors = peer.served_trust_anchors();
    let (trust_anchors_revision, trust_anchors_error) = match &anchors {
        Ok(served) => (Some(served.revision.clone()), None),
        Err(error) => (None, Some(error.clone())),
    };
    let (secret_schema_supported, secret_schema_revision, secret_schema_error) =
        crate::schema::health(peer.config());
    Json(json!({
        "status": "ok",
        "audience": peer.config().audience,
        "registered": peer.registered(),
        "rejected_on_load": peer.rejected_on_load(),
        "trust_bundle_supported": peer.trust_bundle_supported(),
        "trust_bundle_revision": peer.trust_bundle_revision(),
        "bundle_issuer_keys": peer.bundle_issuer_keys_supported(),
        "root_rotation": peer.root_rotation_supported(),
        "issuer_keys_generation": peer.issuer_keys_generation(),
        "supported_sig_algs": peer.supported_signature_algorithms(),
        "trust_anchors_supported": true,
        "trust_anchors_revision": trust_anchors_revision,
        "trust_anchors_error": trust_anchors_error,
        "secrets_enabled": peer.secrets_enabled(),
        "secret_items": peer.secret_store().map(|store| store.item_count()).unwrap_or(0),
        "secret_unreadable": peer
            .secret_store()
            .map(|store| store.unreadable_count())
            .unwrap_or(0),
        "secret_kid": peer.secret_kid(),
        "secret_public_key": peer.secret_public_key_hex(),
        "secret_schema_supported": secret_schema_supported,
        "secret_schema_revision": secret_schema_revision,
        "secret_schema_error": secret_schema_error,
    }))
}

/// `GET /api/v1/internal/trust-anchors`：cred 主动拉取本服务配置的信任锚（证书公钥）。
async fn get_trust_anchors(
    State(peer): State<Arc<Peer>>,
    identity: Option<Extension<PeerIdentity>>,
) -> Response {
    if let Err(denial) = peer.authorize(identity.as_ref().map(|Extension(id)| id)) {
        return denial.into_response();
    }
    match peer.served_trust_anchors() {
        Ok(served) => Json(served).into_response(),
        Err(error) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "trust_anchors_unavailable",
            error,
        ),
    }
}

/// `GET /api/v1/internal/secret-schema`：cred 主动拉取本服务维护的集合定义表。
async fn get_secret_schema(
    State(peer): State<Arc<Peer>>,
    identity: Option<Extension<PeerIdentity>>,
) -> Response {
    if let Err(denial) = peer.authorize(identity.as_ref().map(|Extension(id)| id)) {
        return denial.into_response();
    }
    match crate::schema::served(peer.config()) {
        Ok(served) => Json(served).into_response(),
        Err(error) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "secret_schema_unavailable",
            error,
        ),
    }
}

const MAX_TRUST_BODY_BYTES: usize = 1024 * 1024;

/// `PUT /api/v1/internal/trust-bundle`：接收 cred 推的签名 bundle。
async fn put_trust_bundle(
    State(peer): State<Arc<Peer>>,
    identity: Option<Extension<PeerIdentity>>,
    body: Bytes,
) -> Response {
    if let Err(denial) = peer.authorize(identity.as_ref().map(|Extension(id)| id)) {
        return denial.into_response();
    }
    if body.len() > MAX_TRUST_BODY_BYTES {
        return api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "trust_bundle_malformed",
            format!("trust bundle body exceeds {MAX_TRUST_BODY_BYTES} bytes"),
        );
    }
    let bundle: TrustBundle = match serde_json::from_slice(&body) {
        Ok(bundle) => bundle,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "trust_bundle_malformed",
                format!("invalid trust bundle JSON: {err}"),
            );
        }
    };
    match peer.apply_trust_bundle(bundle) {
        Ok(result) => (
            StatusCode::OK,
            Json(json!({
                "revision": result.revision,
                "accepted": result.accepted,
                "applied": result.applied,
            })),
        )
            .into_response(),
        Err(error) => trust_error(error),
    }
}

async fn put_issuer_keys(
    State(peer): State<Arc<Peer>>,
    identity: Option<Extension<PeerIdentity>>,
    body: Bytes,
) -> Response {
    if let Err(denial) = peer.authorize(identity.as_ref().map(|Extension(id)| id)) {
        return denial.into_response();
    }
    if body.len() > MAX_TRUST_BODY_BYTES {
        return api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "issuer_keys_verify_failed",
            format!("issuer keyset body exceeds {MAX_TRUST_BODY_BYTES} bytes"),
        );
    }
    let keyset: IssuerKeySet = match serde_json::from_slice(&body) {
        Ok(keyset) => keyset,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "issuer_keys_verify_failed",
                format!("invalid issuer keyset JSON: {err}"),
            );
        }
    };
    match peer.apply_issuer_keys(keyset) {
        Ok(result) => (
            StatusCode::OK,
            Json(json!({
                "generation": result.revision,
                "accepted": result.accepted,
                "applied": result.applied,
            })),
        )
            .into_response(),
        Err(error) => trust_error(error),
    }
}

async fn get_issuer_keys(
    State(peer): State<Arc<Peer>>,
    identity: Option<Extension<PeerIdentity>>,
) -> Response {
    if let Err(denial) = peer.authorize(identity.as_ref().map(|Extension(id)| id)) {
        return denial.into_response();
    }
    Json(json!({
        "generation": peer.issuer_keys_generation(),
        "trust_bundle_revision": peer.trust_bundle_revision(),
        "supported_sig_algs": peer.supported_signature_algorithms(),
    }))
    .into_response()
}

fn trust_error(error: TrustError) -> Response {
    let status = StatusCode::from_u16(error.status()).unwrap_or(StatusCode::BAD_REQUEST);
    api_error(status, error.code(), error.to_string())
}

/// `POST /verify`：**联调用**。把 token 交给本服务判一次，返回同样的 `VerifiedCredential`。
async fn verify(State(peer): State<Arc<Peer>>, Json(body): Json<VerifyRequest>) -> Response {
    match peer.verify(&body.token) {
        Ok(credential) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "credential": {
                    "credential_id": credential.credential_id,
                    "subject": credential.subject,
                    "audience": credential.audience,
                    "roles": credential.roles,
                    "resources": credential.resources,
                    "expires_at": credential.expires_at,
                }
            })),
        )
            .into_response(),
        Err(error) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "ok": false,
                "code": error.code(),
                "message": error.to_string(),
            })),
        )
            .into_response(),
    }
}

/// `PUT /api/v1/internal/secrets`：接收一条资源条目的密文信封（解密进内存、密文落盘）。
async fn put_secret(
    State(peer): State<Arc<Peer>>,
    identity: Option<Extension<PeerIdentity>>,
    Json(body): Json<SecretPutRequest>,
) -> Response {
    if let Err(denial) = peer.authorize(identity.as_ref().map(|Extension(id)| id)) {
        return denial.into_response();
    }
    if body.audience != peer.config().audience {
        return api_error(
            StatusCode::BAD_REQUEST,
            "audience_mismatch",
            format!(
                "this service is {:?}, the secret targets {:?}",
                peer.config().audience,
                body.audience
            ),
        );
    }
    let canonical = envelope::canonical_secret_bytes(
        &body.audience,
        &body.collection,
        &body.key,
        body.revision,
        &body.cek_id,
        &body.envelope,
    );
    if let Some(response) = verify_secret_signature(
        &peer,
        &canonical,
        body.signature_algorithm.as_deref(),
        body.signature.as_deref(),
    ) {
        return response;
    }
    let Some(store) = peer.secret_store() else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "secrets_disabled",
            "this peer does not accept resource secrets",
        );
    };
    match store.apply(
        &body.collection,
        &body.key,
        body.revision,
        &body.cek_id,
        &body.envelope,
    ) {
        Ok(outcome) => (
            StatusCode::OK,
            Json(json!({
                "accepted": true,
                "applied": matches!(outcome, crate::secrets::ApplyOutcome::Applied),
                "revision": body.revision,
                "kid": store.kid(),
            })),
        )
            .into_response(),
        Err(error) => secret_error(error),
    }
}

/// `POST /api/v1/internal/secrets/{collection}/{key}/delete`：删除条目（推墓碑）。
async fn delete_secret(
    State(peer): State<Arc<Peer>>,
    identity: Option<Extension<PeerIdentity>>,
    Path((collection, key)): Path<(String, String)>,
    Json(body): Json<SecretDeleteRequest>,
) -> Response {
    if let Err(denial) = peer.authorize(identity.as_ref().map(|Extension(id)| id)) {
        return denial.into_response();
    }
    if body.audience != peer.config().audience {
        return api_error(
            StatusCode::BAD_REQUEST,
            "audience_mismatch",
            format!(
                "this service is {:?}, the deletion targets {:?}",
                peer.config().audience,
                body.audience
            ),
        );
    }
    let canonical =
        envelope::canonical_secret_delete_bytes(&body.audience, &collection, &key, body.revision);
    if let Some(response) = verify_secret_signature(
        &peer,
        &canonical,
        body.signature_algorithm.as_deref(),
        body.signature.as_deref(),
    ) {
        return response;
    }
    let Some(store) = peer.secret_store() else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "secrets_disabled",
            "this peer does not accept resource secrets",
        );
    };
    match store.delete(&collection, &key, body.revision) {
        Ok(outcome) => (
            StatusCode::OK,
            Json(json!({
                "accepted": true,
                "applied": matches!(outcome, crate::secrets::ApplyOutcome::Applied),
                "revision": body.revision,
            })),
        )
            .into_response(),
        Err(error) => secret_error(error),
    }
}

fn verify_secret_signature(
    peer: &Peer,
    canonical: &[u8],
    alg: Option<&str>,
    signature: Option<&str>,
) -> Option<Response> {
    match signature {
        Some(signature) => {
            let keys = peer.store().issuer_public_keys();
            if keys.is_empty() {
                // 没配签发方公钥（且 `require_signature` 已由配置期保证为关）：
                // 传输层的 mTLS 已认证 cred，这里没法验签就不拿它当拒收理由。
                if peer.config().require_signature {
                    return Some(api_error(
                        StatusCode::BAD_REQUEST,
                        "secret_signature_invalid",
                        "this peer requires signatures on secret pushes but has no issuer key",
                    ));
                }
                return None;
            }
            let parsed = match alg.map(str::trim) {
                None | Some("") => SignatureAlgorithm::Ed25519,
                Some(text) => match SignatureAlgorithm::parse(text) {
                    Ok(alg) => alg,
                    Err(error) => {
                        return Some(api_error(
                            StatusCode::BAD_REQUEST,
                            "secret_signature_invalid",
                            error,
                        ));
                    }
                },
            };
            if verify_message(canonical, signature, parsed, &keys) {
                None
            } else {
                Some(api_error(
                    StatusCode::BAD_REQUEST,
                    "secret_signature_invalid",
                    "secret push signature does not verify against trusted issuer keys",
                ))
            }
        }
        None => {
            if peer.config().require_signature {
                Some(api_error(
                    StatusCode::BAD_REQUEST,
                    "secret_signature_invalid",
                    "this peer requires signatures on secret pushes",
                ))
            } else {
                None
            }
        }
    }
}

fn secret_error(error: crate::secrets::SecretError) -> Response {
    let status = StatusCode::from_u16(error.status()).unwrap_or(StatusCode::BAD_REQUEST);
    api_error(status, error.code(), error.to_string())
}

fn credential_error(error: CredentialError) -> Response {
    let status = StatusCode::from_u16(error.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    api_error(status, error.code(), error.to_string())
}

fn api_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({ "error": { "code": code, "message": message.into() } })),
    )
        .into_response()
}

impl IntoResponse for AuthDenial {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::UNAUTHORIZED);
        api_error(status, self.code, self.message)
    }
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use serde_json::json;
    use tower::ServiceExt;

    use super::*;
    use crate::Config;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "wist-cred-peer-{tag}-{}-{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const TOKEN: &str = "wcr_peer_test_token";

    fn peer(dir: &TempDir) -> Arc<Peer> {
        let config = Config::new("wist-ingest", dir.0.join("credentials.json"))
            .allow_issuer("wist-cred")
            .known_roles(["read", "investigation:run"])
            .max_ttl("read", 86_400);
        Peer::open(config).expect("open peer")
    }

    fn identity(id: &str) -> PeerIdentity {
        PeerIdentity {
            id: id.to_string(),
            uri: None,
            cn: Some(id.to_string()),
            fingerprint_sha256: "00".repeat(32),
            serial_hex: "01".to_string(),
            not_before: "2026-01-01T00:00:00Z".to_string(),
            not_after: "2027-01-01T00:00:00Z".to_string(),
        }
    }

    fn entry(revision: u64) -> CredentialEntry {
        let now = now_secs();
        CredentialEntry {
            credential_id: "cred_1".to_string(),
            digest: format!("sha256:{}", wist_auth::sha256_hex(TOKEN)),
            subject: "ci-nightly".to_string(),
            roles: vec!["read".to_string(), "unknown:role".to_string()],
            resources: Default::default(),
            audience: "wist-ingest".to_string(),
            issued_at: now,
            expires_at: now + 3_600,
            revision,
            revoked_at: None,
            signature_algorithm: None,
            signature: None,
        }
    }

    async fn post(
        app: Router,
        uri: &str,
        identity: Option<PeerIdentity>,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        if let Some(identity) = identity {
            request.extensions_mut().insert(identity);
        }
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, value)
    }

    #[tokio::test]
    async fn register_requires_a_client_certificate() {
        let dir = TempDir::new("no-cert");
        let app = peer(&dir).router_with_verify();
        let (status, body) = post(app, "/api/v1/internal/credentials", None, json!(entry(1))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"]["code"], "client_certificate_required");
    }

    #[tokio::test]
    async fn register_rejects_an_unlisted_issuer() {
        let dir = TempDir::new("bad-issuer");
        let app = peer(&dir).router_with_verify();
        let (status, body) = post(
            app,
            "/api/v1/internal/credentials",
            Some(identity("someone-else")),
            json!(entry(1)),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"]["code"], "issuer_not_allowed");
    }

    #[tokio::test]
    async fn register_rejects_another_audience() {
        // 防跨服务重放：给别的服务用的凭据，这里不收。
        let dir = TempDir::new("audience");
        let app = peer(&dir).router_with_verify();
        let mut body = entry(1);
        body.audience = "wist-center".to_string();
        let (status, rejected) = post(
            app,
            "/api/v1/internal/credentials",
            Some(identity("wist-cred")),
            json!(body),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
        assert_eq!(rejected["error"]["code"], "audience_mismatch");
    }

    #[tokio::test]
    async fn register_then_verify_then_revoke() {
        let dir = TempDir::new("closed-loop");
        let peer = peer(&dir);
        let app = peer.router_with_verify();

        let (status, accepted) = post(
            app.clone(),
            "/api/v1/internal/credentials",
            Some(identity("wist-cred")),
            json!(entry(1)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{accepted}");
        assert_eq!(accepted["accepted"], true);
        // 不认识的角色被裁掉（D9），不是照单全收。
        assert_eq!(accepted["effective"]["roles"], json!(["read"]));

        let (status, verified) =
            post(app.clone(), "/verify", None, json!({ "token": TOKEN })).await;
        assert_eq!(status, StatusCode::OK, "{verified}");
        assert_eq!(verified["credential"]["subject"], "ci-nightly");

        let (status, revoked) = post(
            app.clone(),
            "/api/v1/internal/credentials/cred_1/revoke",
            Some(identity("wist-cred")),
            json!({ "revision": 2 }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{revoked}");
        assert_eq!(revoked["revision"], 2);

        let (status, rejected) = post(app, "/verify", None, json!({ "token": TOKEN })).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{rejected}");
        assert_eq!(rejected["code"], "token_revoked");
    }

    #[tokio::test]
    async fn a_stale_revision_cannot_revive_a_revoked_credential() {
        let dir = TempDir::new("stale");
        let peer = peer(&dir);
        let app = peer.router_with_verify();
        post(
            app.clone(),
            "/api/v1/internal/credentials",
            Some(identity("wist-cred")),
            json!(entry(1)),
        )
        .await;
        post(
            app.clone(),
            "/api/v1/internal/credentials/cred_1/revoke",
            Some(identity("wist-cred")),
            json!({ "revision": 2 }),
        )
        .await;

        // 迟到的 register（revision 1）不许把撤销覆盖回去。
        let (status, rejected) = post(
            app.clone(),
            "/api/v1/internal/credentials",
            Some(identity("wist-cred")),
            json!(entry(1)),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{rejected}");
        assert_eq!(rejected["error"]["code"], "credential_revision_stale");

        let (status, body) = post(app, "/verify", None, json!({ "token": TOKEN })).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["code"], "token_revoked");
    }

    #[tokio::test]
    async fn healthz_reports_state_without_auth() {
        // 心跳是 mTLS 的，但路由本身不做应用层鉴权：握手层已经保证了来者是谁。
        let dir = TempDir::new("health");
        let app = peer(&dir).router();
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["status"], "ok");
        assert_eq!(body["audience"], "wist-ingest");
        assert_eq!(body["registered"], 0);
        assert_eq!(body["rejected_on_load"], 0);
        assert_eq!(body["trust_bundle_supported"], false);
        assert_eq!(body["bundle_issuer_keys"], false);
    }

    // ── 签名（Ed25519）：授权内容被改过就拒收 ───────────────────────────

    use ring::rand::SystemRandom;
    use ring::signature::Ed25519KeyPair;
    use wist_auth::signing::{public_key_from_pkcs8, sign};

    fn keypair() -> (Vec<u8>, Vec<u8>) {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("keypair");
        let public = public_key_from_pkcs8(pkcs8.as_ref()).expect("public");
        (pkcs8.as_ref().to_vec(), public)
    }

    fn signed_peer(dir: &TempDir, public: Vec<u8>) -> Arc<Peer> {
        let config = Config::new("wist-ingest", dir.0.join("credentials.json"))
            .allow_issuer("wist-cred")
            .known_roles(["read", "investigation:run"])
            .require_signature(true)
            .issuer_public_key(public);
        Peer::open(config).expect("open signed peer")
    }

    fn signed_entry(revision: u64, private_key: &[u8]) -> CredentialEntry {
        let mut entry = entry(revision);
        entry.signature = Some(sign(&entry, private_key).expect("sign"));
        entry
    }

    #[test]
    fn requiring_signatures_without_a_public_key_fails_closed() {
        let dir = TempDir::new("sig-nokey");
        let config =
            Config::new("wist-ingest", dir.0.join("credentials.json")).require_signature(true);
        let err = Peer::open(config).err().expect("must reject");
        assert!(
            err.to_string().contains("issuer_public_key"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn invalid_ttl_or_negative_skew_is_rejected() {
        let dir = TempDir::new("badcfg");
        let zero_ttl = Config::new("wist-ingest", dir.0.join("a.json")).max_ttl("read", 0);
        assert!(Peer::open(zero_ttl).is_err());

        let mut negative_skew = Config::new("wist-ingest", dir.0.join("b.json"));
        negative_skew.clock_skew_seconds = -1;
        assert!(Peer::open(negative_skew).is_err());
    }

    #[tokio::test]
    async fn p384_signed_register_is_accepted_with_p384_verifier_key() {
        let dir = TempDir::new("sig-p384");
        let (pkcs8, public) = wist_auth::signing::generate_signing_key(
            wist_auth::signing::SignatureAlgorithm::EcdsaP384Sha384,
        )
        .expect("p384 keypair");
        let verifier = wist_auth::signing::VerifierKey::ecdsa_p384(public).expect("p384 verifier");
        let config = Config::new("wist-ingest", dir.0.join("credentials.json"))
            .allow_issuer("wist-cred")
            .known_roles(["read", "investigation:run"])
            .require_signature(true)
            .issuer_verifier_key(verifier);
        let app = Peer::open(config)
            .expect("open p384 peer")
            .router_with_verify();
        let mut entry = entry(1);
        entry.signature_algorithm = Some("ecdsa-p384-sha384".to_string());
        entry.signature = Some(
            wist_auth::signing::sign_entry(
                &entry,
                wist_auth::signing::SignatureAlgorithm::EcdsaP384Sha384,
                &pkcs8,
            )
            .expect("sign p384"),
        );
        let (status, body) = post(
            app,
            "/api/v1/internal/credentials",
            Some(identity("wist-cred")),
            json!(entry),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    #[tokio::test]
    async fn unsigned_register_is_rejected_when_signature_is_required() {
        let dir = TempDir::new("sig-missing");
        let (_, public) = keypair();
        let app = signed_peer(&dir, public).router_with_verify();
        let (status, body) = post(
            app,
            "/api/v1/internal/credentials",
            Some(identity("wist-cred")),
            json!(entry(1)),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "credential_signature_invalid");
    }

    #[tokio::test]
    async fn signed_register_is_accepted_and_revoke_needs_a_signature_too() {
        let dir = TempDir::new("sig-ok");
        let (private, public) = keypair();
        let app = signed_peer(&dir, public).router_with_verify();

        let (status, body) = post(
            app.clone(),
            "/api/v1/internal/credentials",
            Some(identity("wist-cred")),
            json!(signed_entry(1, &private)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");

        // 撤销没带签名：拒。
        let (status, body) = post(
            app.clone(),
            "/api/v1/internal/credentials/cred_1/revoke",
            Some(identity("wist-cred")),
            json!({ "revision": 2 }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "credential_signature_invalid");

        // 对“已撤销”的记录重新签名：通过。
        let mut revoked = signed_entry(2, &private);
        revoked.revoked_at = Some(now_secs());
        revoked.signature = Some(sign(&revoked, &private).expect("sign"));
        let (status, body) = post(
            app,
            "/api/v1/internal/credentials/cred_1/revoke",
            Some(identity("wist-cred")),
            json!({
                "revision": 2,
                "revoked_at": revoked.revoked_at,
                "signature": revoked.signature,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["revision"], 2);
    }

    async fn put_raw(
        app: Router,
        uri: &str,
        identity: Option<PeerIdentity>,
        body: &str,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method("PUT")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        if let Some(identity) = identity {
            request.extensions_mut().insert(identity);
        }
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        (status, value)
    }

    #[tokio::test]
    async fn keyset_update_replaces_credential_verifier_keys_without_restart() {
        use wist_auth::trust_bundle::{
            IssuerKeySet, IssuerPublicKey, KeyPurpose, KeyStatus, SignatureEntry, sign_keyset,
        };
        let dir = TempDir::new("keyset-cred");
        let (root_private, root_public) = wist_auth::signing::generate_signing_key(
            wist_auth::signing::SignatureAlgorithm::Ed25519,
        )
        .expect("root key");
        let (old_private, old_public) = keypair();
        let (p384_private, p384_public) = wist_auth::signing::generate_signing_key(
            wist_auth::signing::SignatureAlgorithm::EcdsaP384Sha384,
        )
        .expect("p384 key");
        let config = Config::new("wist-ingest", dir.0.join("credentials.json"))
            .allow_issuer("wist-cred")
            .known_roles(["read", "investigation:run"])
            .require_signature(true)
            .issuer_public_key(old_public)
            .trust_bundle_store(dir.0.join("trust-bundle.json"))
            .issuer_root_key(
                wist_auth::signing::VerifierKey::ed25519(root_public).expect("root verifier"),
            );
        let peer = Peer::open(config).expect("open peer");
        assert!(peer.bundle_issuer_keys_supported());
        let mut keyset = IssuerKeySet {
            generation: 1,
            keys: vec![IssuerPublicKey {
                kid: "cred-p384-1".to_string(),
                alg: wist_auth::signing::SignatureAlgorithm::EcdsaP384Sha384,
                purpose: vec![KeyPurpose::Credential],
                public_key: p384_public
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect(),
                status: KeyStatus::Active,
                not_before: "2026-01-01T00:00:00+00:00".to_string(),
                not_after: "2027-01-01T00:00:00+00:00".to_string(),
            }],
            roots: Vec::new(),
            signatures: Vec::new(),
        };
        let value = sign_keyset(
            &keyset,
            wist_auth::signing::SignatureAlgorithm::Ed25519,
            "root-1",
            &root_private,
        )
        .expect("sign keyset");
        keyset.signatures.push(SignatureEntry {
            alg: wist_auth::signing::SignatureAlgorithm::Ed25519,
            kid: "root-1".to_string(),
            value,
        });
        let app = peer.router();
        let (status, body) = put_raw(
            app.clone(),
            "/api/v1/internal/issuer-keys",
            Some(identity("wist-cred")),
            &serde_json::to_string(&keyset).expect("json"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["generation"], 1);
        assert_eq!(body["applied"], true);

        // 旧 Ed25519 钥签的凭据现在被拒（keyset 只信任 P-384 钥）。
        let old_entry = signed_entry(1, &old_private);
        let (status, body) = post(
            app.clone(),
            "/api/v1/internal/credentials",
            Some(identity("wist-cred")),
            json!(old_entry),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "credential_signature_invalid");

        // P-384 钥签的凭据无需重启即通过。
        let mut new_entry = entry(2);
        new_entry.signature_algorithm = Some("ecdsa-p384-sha384".to_string());
        new_entry.signature = Some(
            wist_auth::signing::sign_entry(
                &new_entry,
                wist_auth::signing::SignatureAlgorithm::EcdsaP384Sha384,
                &p384_private,
            )
            .expect("sign p384"),
        );
        let (status, body) = post(
            app,
            "/api/v1/internal/credentials",
            Some(identity("wist-cred")),
            json!(new_entry),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    #[tokio::test]
    async fn trust_routes_are_mounted_only_when_configured_and_require_mtls() {
        let dir = TempDir::new("trust-routes");
        // 未配置 trust_bundle_store：路由不存在（老 peer 行为）。
        let plain = peer(&dir);
        let app = plain.router();
        let (status, _) = put_raw(
            app,
            "/api/v1/internal/trust-bundle",
            Some(identity("wist-cred")),
            "{}",
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // 配置后：无证书 401、非白名单 403、畸形报文 400。
        let config = Config::new("wist-ingest", dir.0.join("credentials2.json"))
            .allow_issuer("wist-cred")
            .trust_bundle_store(dir.0.join("trust-bundle.json"));
        let configured = Peer::open(config).expect("open configured peer");
        let app = configured.router();
        let (status, body) =
            put_raw(app.clone(), "/api/v1/internal/trust-bundle", None, "{}").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"]["code"], "client_certificate_required");

        let (status, body) = put_raw(
            app.clone(),
            "/api/v1/internal/trust-bundle",
            Some(identity("someone-else")),
            "{}",
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"]["code"], "issuer_not_allowed");

        let (status, body) = put_raw(
            app.clone(),
            "/api/v1/internal/trust-bundle",
            Some(identity("wist-cred")),
            "{}",
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "trust_bundle_malformed");

        // healthz 暴露 trust 状态字段。
        let response = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["trust_bundle_supported"], true);
        assert_eq!(value["trust_bundle_revision"], 0);
        // 没 pin root 公钥时不能声称支持 bundle 内嵌 keyset。
        assert_eq!(value["bundle_issuer_keys"], false);
        assert!(
            value["supported_sig_algs"]
                .as_array()
                .is_some_and(|a| !a.is_empty())
        );
    }

    async fn get_json(
        app: Router,
        uri: &str,
        identity: Option<PeerIdentity>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method("GET")
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        if let Some(identity) = identity {
            request.extensions_mut().insert(identity);
        }
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        (status, value)
    }

    fn test_cert(cn: &str, is_ca: bool) -> String {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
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

    #[tokio::test]
    async fn trust_anchors_endpoint_serves_configured_files_only_to_cred() {
        let dir = TempDir::new("served-anchors");
        let ca_path = dir.0.join("control-center.pem");
        let leaf_path = dir.0.join("center-server.pem");
        std::fs::write(&ca_path, test_cert("Control Center CA", true)).expect("write ca");
        std::fs::write(&leaf_path, test_cert("center", false)).expect("write leaf");
        let config = Config::new("wist-center", dir.0.join("credentials.json"))
            .allow_issuer("wist-cred")
            .trust_anchor(
                crate::TrustAnchorFile::new(&ca_path)
                    .hosts(["wgc.alpha.jingang.cloud", "center.alpha.jingang.cloud"]),
            )
            .trust_anchor(crate::TrustAnchorFile::new(&leaf_path).id("center-server"));
        let app = Peer::open(config).expect("open peer").router();

        // 无客户端证书 / 非 cred 签发方都被拒。
        let (status, body) = get_json(app.clone(), "/api/v1/internal/trust-anchors", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"]["code"], "client_certificate_required");
        let (status, body) = get_json(
            app.clone(),
            "/api/v1/internal/trust-anchors",
            Some(identity("someone-else")),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"]["code"], "issuer_not_allowed");

        let (status, body) = get_json(
            app.clone(),
            "/api/v1/internal/trust-anchors",
            Some(identity("wist-cred")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let revision = body["revision"].as_str().expect("revision");
        assert_eq!(revision.len(), 64);
        let anchors = body["anchors"].as_array().expect("anchors");
        assert_eq!(anchors.len(), 2);
        assert_eq!(anchors[0]["kind"], "ca");
        assert_eq!(
            anchors[0]["hosts"],
            json!(["wgc.alpha.jingang.cloud", "center.alpha.jingang.cloud"])
        );
        // 未配置 id 时不代为编造（交给 cred 按 service+sha 生成，满足 64 字符上限）。
        assert!(anchors[0].get("id").is_none());
        assert!(
            anchors[0]["pem"]
                .as_str()
                .expect("pem")
                .contains("BEGIN CERTIFICATE")
        );
        assert_eq!(anchors[1]["kind"], "leaf");
        assert_eq!(anchors[1]["id"], "center-server");

        // healthz 带能力与 revision（cred 心跳据此触发拉取）。
        let (status, health) = get_json(app, "/healthz", None).await;
        assert_eq!(status, StatusCode::OK, "{health}");
        assert_eq!(health["trust_anchors_supported"], true);
        assert_eq!(health["trust_anchors_revision"], revision);
        assert!(health["trust_anchors_error"].is_null());
    }

    #[tokio::test]
    async fn missing_trust_anchor_file_is_reported_not_silently_empty() {
        let dir = TempDir::new("missing-anchor");
        let config = Config::new("wist-center", dir.0.join("credentials.json"))
            .allow_issuer("wist-cred")
            .trust_anchor_file(dir.0.join("nope.pem"));
        let app = Peer::open(config).expect("open peer").router();
        let (status, body) = get_json(
            app.clone(),
            "/api/v1/internal/trust-anchors",
            Some(identity("wist-cred")),
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_eq!(body["error"]["code"], "trust_anchors_unavailable");

        let (status, health) = get_json(app, "/healthz", None).await;
        assert_eq!(status, StatusCode::OK, "{health}");
        assert!(health["trust_anchors_revision"].is_null());
        assert!(
            health["trust_anchors_error"]
                .as_str()
                .is_some_and(|text| text.contains("nope.pem"))
        );
    }

    #[tokio::test]
    async fn secret_schema_endpoint_serves_configured_file_only_to_cred() {
        let dir = TempDir::new("secret-schema");
        let schema_path = dir.0.join("secret-schema.json");
        std::fs::write(
            &schema_path,
            json!({
                "version": 1,
                "generated_at": 1_797_000_000,
                "collections": [{
                    "key": "gateway-maintenance",
                    "display_name": "网关维护码",
                    "items": ["gw-002", "gw-001", "gw-002"]
                }]
            })
            .to_string(),
        )
        .expect("write schema");
        let config = Config::new("wist-center", dir.0.join("credentials.json"))
            .allow_issuer("wist-cred")
            .secret_store(dir.0.join("secrets.json"), dir.0.join("secret.key"))
            .secret_schema(&schema_path);
        let peer = Peer::open(config).expect("open peer");
        assert!(peer.secret_schema_enabled());
        let app = peer.router();

        let (status, body) = get_json(app.clone(), "/api/v1/internal/secret-schema", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"]["code"], "client_certificate_required");

        let (status, body) = get_json(
            app.clone(),
            "/api/v1/internal/secret-schema",
            Some(identity("someone-else")),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"]["code"], "issuer_not_allowed");

        let (status, body) = get_json(
            app.clone(),
            "/api/v1/internal/secret-schema",
            Some(identity("wist-cred")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["revision"].as_str().expect("revision").len(), 64);
        assert_eq!(body["schema"]["version"], 1);
        assert_eq!(
            body["schema"]["collections"][0]["display_name"],
            "网关维护码"
        );
        // 条目去重保序。
        assert_eq!(
            body["schema"]["collections"][0]["items"],
            json!(["gw-002", "gw-001"])
        );

        let (status, health) = get_json(app, "/healthz", None).await;
        assert_eq!(status, StatusCode::OK, "{health}");
        assert_eq!(health["secret_schema_supported"], true);
        assert!(health["secret_schema_revision"].is_string());
        assert!(health["secret_schema_error"].is_null());
    }

    #[tokio::test]
    async fn secret_schema_route_is_missing_when_not_configured_and_errors_are_explicit() {
        let dir = TempDir::new("secret-schema-missing");
        let plain = peer(&dir);
        let (status, body) = get_json(
            plain.router(),
            "/api/v1/internal/secret-schema",
            Some(identity("wist-cred")),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

        let schema_path = dir.0.join("secret-schema.json");
        let config = Config::new("wist-center", dir.0.join("credentials2.json"))
            .allow_issuer("wist-cred")
            .secret_store(dir.0.join("secrets.json"), dir.0.join("secret.key"))
            .secret_schema(&schema_path);
        let app = Peer::open(config).expect("open peer").router();
        let (status, body) = get_json(
            app.clone(),
            "/api/v1/internal/secret-schema",
            Some(identity("wist-cred")),
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_eq!(body["error"]["code"], "secret_schema_unavailable");
        assert!(
            body["error"]["message"]
                .as_str()
                .is_some_and(|text| text.contains("secret-schema.json"))
        );

        std::fs::write(&schema_path, "not json").expect("write bad schema");
        let (status, body) = get_json(
            app,
            "/api/v1/internal/secret-schema",
            Some(identity("wist-cred")),
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_eq!(body["error"]["code"], "secret_schema_unavailable");
    }

    // ── 安全资源（订阅者秘密）：推密文 → 内存解密 → 宿主读取 ─────────────

    async fn send_json(
        app: Router,
        method: &str,
        uri: &str,
        identity: Option<PeerIdentity>,
        body: Option<Value>,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        let builder = Request::builder().method(method).uri(uri);
        let mut request = match body {
            Some(body) => builder
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
            None => builder.body(Body::empty()).unwrap(),
        };
        if let Some(identity) = identity {
            request.extensions_mut().insert(identity);
        }
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        (status, headers, value)
    }

    fn secret_peer(dir: &TempDir, public: Vec<u8>) -> Arc<Peer> {
        secret_peer_files(dir, public, "secrets.json", "secret.key")
    }

    fn secret_peer_with_key(dir: &TempDir, public: Vec<u8>, key_file: &str) -> Arc<Peer> {
        secret_peer_files(dir, public, "secrets.json", key_file)
    }

    fn secret_peer_files(
        dir: &TempDir,
        public: Vec<u8>,
        store_file: &str,
        key_file: &str,
    ) -> Arc<Peer> {
        let config = Config::new("wist-center", dir.0.join("credentials.json"))
            .allow_issuer("wist-cred")
            .require_signature(true)
            .issuer_public_key(public)
            .secret_store(dir.0.join(store_file), dir.0.join(key_file));
        Peer::open(config).expect("open secret peer")
    }

    fn secret_put_body(
        private: &[u8],
        peer: &Peer,
        collection: &str,
        key: &str,
        revision: u64,
        cek_id: &str,
        value: &[u8],
    ) -> Value {
        let public = peer.secret_public_key_hex().expect("public key");
        let mut bytes = [0u8; 32];
        for (index, chunk) in public.as_bytes().chunks(2).enumerate() {
            let hex = std::str::from_utf8(chunk).unwrap();
            bytes[index] = u8::from_str_radix(hex, 16).unwrap();
        }
        let recipient = wist_auth::envelope::RecipientKey::new(
            peer.secret_kid().expect("kid").to_string(),
            bytes,
        );
        let envelope = wist_auth::envelope::encrypt(
            value,
            &wist_auth::envelope::secret_aad(collection, key, cek_id),
            &[recipient],
        )
        .expect("encrypt");
        let canonical = wist_auth::envelope::canonical_secret_bytes(
            "wist-center",
            collection,
            key,
            revision,
            cek_id,
            &envelope,
        );
        let signature = wist_auth::signing::sign_message(
            &canonical,
            wist_auth::signing::SignatureAlgorithm::Ed25519,
            private,
        )
        .expect("sign");
        json!({
            "audience": "wist-center",
            "collection": collection,
            "key": key,
            "revision": revision,
            "cek_id": cek_id,
            "envelope": envelope,
            "signature": signature,
        })
    }

    #[tokio::test]
    async fn secret_push_decrypts_in_memory_and_host_api_serves_it() {
        let dir = TempDir::new("secret-push");
        let (private, public) = keypair();
        let peer = secret_peer(&dir, public);
        let app = peer.router();
        let body = secret_put_body(&private, &peer, "gateways", "X4", 1, "cek-1", b"wmg_abc");
        let (status, _, response) = send_json(
            app,
            "PUT",
            "/api/v1/internal/secrets",
            Some(identity("wist-cred")),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{response}");
        assert_eq!(response["accepted"], true);
        assert_eq!(response["applied"], true);

        let host = peer.secret_router();
        let (status, headers, response) = send_json(
            host.clone(),
            "GET",
            "/api/v1/secrets/gateways/X4",
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{response}");
        assert_eq!(response["value"], "wmg_abc");
        assert_eq!(response["revision"], 1);
        assert_eq!(headers.get("cache-control").unwrap(), "no-store");

        let (_, _, listing) = send_json(host, "GET", "/api/v1/secrets/gateways", None, None).await;
        assert_eq!(listing["items"][0]["key"], "X4");
        assert!(listing["items"][0].get("value").is_none());
    }

    #[tokio::test]
    async fn secret_push_rejects_wrong_signature_and_wrong_audience() {
        let dir = TempDir::new("secret-sig");
        let (private, public) = keypair();
        let peer = secret_peer(&dir, public);
        let app = peer.router();

        let mut body = secret_put_body(&private, &peer, "gateways", "X4", 1, "cek-1", b"wmg_abc");
        body["signature"] = json!("00".repeat(64));
        let (status, _, response) = send_json(
            app.clone(),
            "PUT",
            "/api/v1/internal/secrets",
            Some(identity("wist-cred")),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        assert_eq!(response["error"]["code"], "secret_signature_invalid");

        let mut body = secret_put_body(&private, &peer, "gateways", "X4", 1, "cek-1", b"wmg_abc");
        body["audience"] = json!("someone-else");
        let (status, _, response) = send_json(
            app,
            "PUT",
            "/api/v1/internal/secrets",
            Some(identity("wist-cred")),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        assert_eq!(response["error"]["code"], "audience_mismatch");
    }

    #[tokio::test]
    async fn secret_delete_clears_memory_and_blocks_replay() {
        let dir = TempDir::new("secret-delete");
        let (private, public) = keypair();
        let peer = secret_peer(&dir, public);
        let app = peer.router();
        let body = secret_put_body(&private, &peer, "gateways", "X4", 1, "cek-1", b"wmg_abc");
        let (status, _, response) = send_json(
            app.clone(),
            "PUT",
            "/api/v1/internal/secrets",
            Some(identity("wist-cred")),
            Some(body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{response}");

        let canonical =
            wist_auth::envelope::canonical_secret_delete_bytes("wist-center", "gateways", "X4", 2);
        let signature = wist_auth::signing::sign_message(
            &canonical,
            wist_auth::signing::SignatureAlgorithm::Ed25519,
            &private,
        )
        .expect("sign delete");
        let (status, _, response) = send_json(
            app.clone(),
            "POST",
            "/api/v1/internal/secrets/gateways/X4/delete",
            Some(identity("wist-cred")),
            Some(json!({
                "audience": "wist-center",
                "revision": 2,
                "signature": signature,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{response}");

        let host = peer.secret_router();
        let (status, _, response) =
            send_json(host, "GET", "/api/v1/secrets/gateways/X4", None, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{response}");
        assert_eq!(response["error"]["code"], "secret_not_found");

        let (status, _, response) = send_json(
            app,
            "PUT",
            "/api/v1/internal/secrets",
            Some(identity("wist-cred")),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{response}");
        assert_eq!(response["error"]["code"], "secret_revision_stale");
    }

    #[tokio::test]
    async fn unreadable_secret_is_distinct_from_missing_and_counted_in_healthz() {
        let dir = TempDir::new("secret-unreadable");
        let (private, public) = keypair();
        let peer = secret_peer(&dir, public.clone());
        let body = secret_put_body(&private, &peer, "gateways", "X4", 1, "cek-1", b"wmg_abc");
        let (status, _, response) = send_json(
            peer.router(),
            "PUT",
            "/api/v1/internal/secrets",
            Some(identity("wist-cred")),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{response}");
        drop(peer);

        // 换了一把私钥重启：密文还在、但解不开。先单独生成一把新钥。
        drop(secret_peer_files(
            &dir,
            public.clone(),
            "unused.json",
            "secret-b.key",
        ));
        let rotated = secret_peer_with_key(&dir, public, "secret-b.key");
        let host = rotated.secret_router();
        let (status, _, response) = send_json(
            host.clone(),
            "GET",
            "/api/v1/secrets/gateways/X4",
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{response}");
        assert_eq!(response["error"]["code"], "secret_unreadable");

        let (status, _, listing) =
            send_json(host, "GET", "/api/v1/secrets/gateways", None, None).await;
        assert_eq!(status, StatusCode::OK, "{listing}");
        assert_eq!(listing["items"][0]["key"], "X4");
        assert_eq!(listing["items"][0]["unreadable"], true);

        let (status, _, health) = send_json(rotated.router(), "GET", "/healthz", None, None).await;
        assert_eq!(status, StatusCode::OK, "{health}");
        assert_eq!(health["secret_items"], 0);
        assert_eq!(health["secret_unreadable"], 1);
    }
}
