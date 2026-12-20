use axum::{
    extract::{Path as AxumPath, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{delete, get, put},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, sync::{Arc, Mutex}};

use crate::Database;

#[derive(Clone)]
struct ApiState {
    db: Arc<Mutex<Database>>,
    token: Arc<String>,
}

#[derive(Deserialize)]
struct PutValue { value: String }

#[derive(Serialize)]
struct ValueResponse { key: String, value: String }

#[derive(Serialize)]
struct ErrorResponse { error: String }

fn authorized(headers: &HeaderMap, state: &ApiState) -> bool {
    headers.get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(|value| value == format!("Bearer {}", state.token.as_str()))
        .unwrap_or(false)
}

fn unauthorized() -> (StatusCode, Json<ErrorResponse>) {
    (StatusCode::UNAUTHORIZED, Json(ErrorResponse { error: "Missing or invalid bearer token".into() }))
}

async fn health() -> &'static str { "Sandeep Database API is online" }

async fn get_value(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(key): AxumPath<String>,
) -> Result<Json<ValueResponse>, (StatusCode, Json<ErrorResponse>)> {
    if !authorized(&headers, &state) { return Err(unauthorized()); }
    let db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse { error: "Database lock poisoned".into() })))?;
    match db.get(&key) {
        Some(value) => Ok(Json(ValueResponse { key, value: value.to_owned() })),
        None => Err((StatusCode::NOT_FOUND, Json(ErrorResponse { error: "Key not found".into() }))),
    }
}

async fn put_value(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(key): AxumPath<String>,
    Json(body): Json<PutValue>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    if !authorized(&headers, &state) { return Err(unauthorized()); }
    let mut db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse { error: "Database lock poisoned".into() })))?;
    db.set(key, body.value).map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse { error: error.to_string() })))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_value(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(key): AxumPath<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    if !authorized(&headers, &state) { return Err(unauthorized()); }
    let mut db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse { error: "Database lock poisoned".into() })))?;
    let deleted = db.delete(key).map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse { error: error.to_string() })))?;
    if deleted { Ok(StatusCode::NO_CONTENT) } else { Err((StatusCode::NOT_FOUND, Json(ErrorResponse { error: "Key not found".into() }))) }
}

async fn list_values(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ValueResponse>>, (StatusCode, Json<ErrorResponse>)> {
    if !authorized(&headers, &state) { return Err(unauthorized()); }
    let db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse { error: "Database lock poisoned".into() })))?;
    Ok(Json(db.list().map(|(key, value)| ValueResponse { key: key.into(), value: value.into() }).collect()))
}

pub async fn serve(path: PathBuf, bind: String) -> Result<(), Box<dyn std::error::Error>> {
    let token = std::env::var("SDB_API_TOKEN")
        .map_err(|_| "SDB_API_TOKEN must be set before starting the API")?;
    if token.len() < 32 {
        return Err("SDB_API_TOKEN must contain at least 32 characters".into());
    }
    let db = Database::open(path)?;
    let state = ApiState { db: Arc::new(Mutex::new(db)), token: Arc::new(token) };
    let app = Router::new()
        .route("/health", get(health))
        .route("/v1/kv", get(list_values))
        .route("/v1/kv/{key}", get(get_value).put(put_value).delete(delete_value))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    println!("Sandeep Database API listening on {bind}");
    axum::serve(listener, app).await?;
    Ok(())
}
