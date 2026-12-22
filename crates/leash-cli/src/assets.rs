use axum::body::Body;
use axum::http::{header, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "../../ui/dist"]
pub struct UiAssets;

/// Serve embedded React Mission Control UI assets from `/` with SPA fallback to `index.html`.
pub async fn serve_embedded_ui(uri: Uri) -> Response {
    let raw_path = uri.path().trim_start_matches('/');

    // Never return SPA HTML for unmatched API / proxy paths
    if raw_path.starts_with("api/")
        || raw_path.starts_with("v1/")
        || raw_path == "mcp"
        || raw_path.starts_with("ws/")
    {
        return (StatusCode::NOT_FOUND, "Not Found").into_response();
    }

    let path = if raw_path.is_empty() {
        "index.html"
    } else {
        raw_path
    };

    if let Some(asset) = UiAssets::get(path) {
        return asset_response(path, asset.data.into_owned());
    }

    // SPA client-side routing fallback
    if let Some(index) = UiAssets::get("index.html") {
        return asset_response("index.html", index.data.into_owned());
    }

    (
        StatusCode::NOT_FOUND,
        "Embedded LEASH Mission Control UI not found",
    )
        .into_response()
}

fn asset_response(path: &str, bytes: Vec<u8>) -> Response {
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime.as_ref())
        .body(Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}
