use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Response};

const INDEX: &str = include_str!("web/index.html");
const CSS: &str = include_str!("web/console.css");
const JS: &str = include_str!("web/console.js");

pub async fn index() -> Html<&'static str> {
    Html(INDEX)
}

pub async fn css() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        CSS,
    )
        .into_response()
}

pub async fn js() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        JS,
    )
        .into_response()
}

pub async fn favicon() -> Response {
    StatusCode::NO_CONTENT.into_response()
}

