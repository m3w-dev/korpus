//! Self-hosted browser assets embedded into the server binary.
//!
//! Only the runtime files referenced by the templates are compiled in and
//! served under `/assets/`. Licence files, vendor notes, and every other file
//! in the repository are deliberately excluded.

use axum::body::Body;
use axum::extract::Path;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};

/// One embedded runtime asset and its response media type.
struct Asset {
    /// Exact path below `/assets/`.
    path: &'static str,
    /// Media type sent with the asset.
    content_type: &'static str,
    /// Compile-time bytes of the committed asset file.
    bytes: &'static [u8],
}

/// The complete allowlist of runtime assets served under `/assets/`.
static ASSETS: &[Asset] = &[
    Asset {
        path: "tabler.min.css",
        content_type: "text/css",
        bytes: include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/assets/tabler.min.css"
        )),
    },
    Asset {
        path: "korpus.css",
        content_type: "text/css",
        bytes: include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/korpus.css")),
    },
    Asset {
        path: "htmx.min.js",
        content_type: "application/javascript",
        bytes: include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/htmx.min.js")),
    },
    Asset {
        path: "inter-latin-wght-normal.woff2",
        content_type: "font/woff2",
        bytes: include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/assets/inter-latin-wght-normal.woff2"
        )),
    },
    Asset {
        path: "icons/alert-triangle.svg",
        content_type: "image/svg+xml",
        bytes: include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/assets/icons/alert-triangle.svg"
        )),
    },
    Asset {
        path: "icons/device-desktop.svg",
        content_type: "image/svg+xml",
        bytes: include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/assets/icons/device-desktop.svg"
        )),
    },
    Asset {
        path: "icons/file-search.svg",
        content_type: "image/svg+xml",
        bytes: include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/assets/icons/file-search.svg"
        )),
    },
    Asset {
        path: "icons/shield-check.svg",
        content_type: "image/svg+xml",
        bytes: include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/assets/icons/shield-check.svg"
        )),
    },
];

/// Serves a self-hosted runtime asset by its exact path below `/assets/`.
///
/// Unknown, unserved, and traversal paths return `404 Not Found` without a
/// body.
pub(crate) async fn serve(Path(path): Path<String>) -> Response {
    let Some(asset) = ASSETS.iter().find(|asset| asset.path == path) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    (
        [(header::CONTENT_TYPE, asset.content_type)],
        Body::from(asset.bytes),
    )
        .into_response()
}
