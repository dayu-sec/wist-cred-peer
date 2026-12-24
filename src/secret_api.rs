//! 宿主读取秘密的本地路由（**不含 cred 推送接收**——那在 [`crate::api`] 里）。
//!
//! 宿主挂这个 router 的方式与 `Peer::router` 不同：这组端点**不经过 mTLS 的签发方校验**，
//! 它给同进程/同主机上的宿主程序用。因此：
//!
//! - 只应挂在本服务自己的**内网/进程内监听**上（不要暴露到公网）；
//! - 若宿主是独立进程，应通过本机回环或 Unix socket 暴露；
//! - 返回明文值的响应一律带 `Cache-Control: no-store`。

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};

use crate::peer::Peer;

pub(crate) fn router(peer: Arc<Peer>) -> Router {
    Router::new()
        .route("/api/v1/secrets", get(list_collections))
        .route("/api/v1/secrets/{collection}", get(list_items))
        .route("/api/v1/secrets/{collection}/{key}", get(get_secret))
        .with_state(peer)
}

fn disabled() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({
            "error": {
                "code": "secrets_disabled",
                "message": "this peer was not configured with a secret store",
            }
        })),
    )
        .into_response()
}

/// `GET /api/v1/secrets`：本机订阅者身份 + 已有的集合列表。
async fn list_collections(State(peer): State<Arc<Peer>>) -> Response {
    let Some(store) = peer.secret_store() else {
        return disabled();
    };
    Json(json!({
        "kid": store.kid(),
        "public_key": store.public_key_hex(),
        "collections": store.collections(),
    }))
    .into_response()
}

/// `GET /api/v1/secrets/{collection}`：列出集合下的条目（key / revision / cek_id / unreadable）。
async fn list_items(State(peer): State<Arc<Peer>>, Path(collection): Path<String>) -> Response {
    let Some(store) = peer.secret_store() else {
        return disabled();
    };
    let items: Vec<Value> = store
        .list(&collection)
        .into_iter()
        .map(|item| {
            json!({
                "key": item.key,
                "revision": item.revision,
                "cek_id": item.cek_id,
                "unreadable": item.unreadable,
            })
        })
        .collect();
    Json(json!({ "collection": collection, "items": items })).into_response()
}

/// `GET /api/v1/secrets/{collection}/{key}`：取出明文（内存里的解密结果）。
async fn get_secret(
    State(peer): State<Arc<Peer>>,
    Path((collection, key)): Path<(String, String)>,
) -> Response {
    let Some(store) = peer.secret_store() else {
        return disabled();
    };
    let Some(entry) = store.get(&collection, &key) else {
        if store.is_unreadable(&collection, &key) {
            return (
                StatusCode::CONFLICT,
                Json(json!({
                    "error": {
                        "code": "secret_unreadable",
                        "message": "secret exists but cannot be decrypted with this peer's current key",
                    }
                })),
            )
                .into_response();
        }
        return (
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": {
                    "code": "secret_not_found",
                    "message": "no such secret in this peer",
                }
            })),
        )
            .into_response();
    };
    let value = match String::from_utf8(entry.value.to_vec()) {
        Ok(value) => value,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "error": {
                        "code": "secret_not_utf8",
                        "message": "secret value is not valid UTF-8 text",
                    }
                })),
            )
                .into_response();
        }
    };
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (
        StatusCode::OK,
        headers,
        Json(json!({
            "collection": collection,
            "key": entry.key,
            "revision": entry.revision,
            "cek_id": entry.cek_id,
            "value": value,
        })),
    )
        .into_response()
}
