use axum::{
    extract::{Path as AxumPath, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{delete, get, post, put},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{path::PathBuf, sync::{Arc, Mutex}};

use crate::Database;

#[derive(Clone)]
struct ApiState {
    db: Arc<Mutex<Database>>,
    token: Arc<String>,
}

#[derive(Deserialize)]
struct PutValue { value: String }
#[derive(Deserialize)]
struct CreateTable { columns: Vec<String> }
#[derive(Deserialize)]
struct InsertRow { row: Value }
#[derive(Deserialize)]
struct QueryBody { statement: String }
#[derive(Serialize)]
struct ValueResponse { key: String, value: String }
#[derive(Serialize)]
struct ErrorResponse { error: String }
#[derive(Serialize)]
struct TableInfo { name: String, columns: Vec<String>, row_count: usize }

fn authorized(headers: &HeaderMap, state: &ApiState) -> bool {
    headers.get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(|value| value == format!("Bearer {}", state.token.as_str()))
        .unwrap_or(false)
}
fn unauthorized() -> (StatusCode, Json<ErrorResponse>) {
    (StatusCode::UNAUTHORIZED, Json(ErrorResponse { error: "Missing or invalid bearer token".into() }))
}
fn internal(error: impl std::fmt::Display) -> (StatusCode, Json<ErrorResponse>) {
    (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: error.to_string() }))
}
async fn health() -> Json<Value> {
    Json(serde_json::json!({"status":"ok","service":"Sandeep Database API","api_version":"v1"}))
}
async fn get_value(State(state): State<ApiState>, headers: HeaderMap, AxumPath(key): AxumPath<String>)
    -> Result<Json<ValueResponse>, (StatusCode, Json<ErrorResponse>)> {
    if !authorized(&headers, &state) { return Err(unauthorized()); }
    let db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse { error: "Database lock poisoned".into() })))?;
    match db.get(&key) { Some(value) => Ok(Json(ValueResponse { key, value: value.to_owned() })),
        None => Err((StatusCode::NOT_FOUND, Json(ErrorResponse { error: "Key not found".into() }))) }
}
async fn put_value(State(state): State<ApiState>, headers: HeaderMap, AxumPath(key): AxumPath<String>, Json(body): Json<PutValue>)
    -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    if !authorized(&headers, &state) { return Err(unauthorized()); }
    let mut db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse { error: "Database lock poisoned".into() })))?;
    db.set(key, body.value).map_err(internal)?; Ok(StatusCode::NO_CONTENT)
}
async fn delete_value(State(state): State<ApiState>, headers: HeaderMap, AxumPath(key): AxumPath<String>)
    -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    if !authorized(&headers, &state) { return Err(unauthorized()); }
    let mut db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse { error: "Database lock poisoned".into() })))?;
    if db.delete(key).map_err(internal)? { Ok(StatusCode::NO_CONTENT) }
    else { Err((StatusCode::NOT_FOUND, Json(ErrorResponse { error: "Key not found".into() }))) }
}
async fn list_values(State(state): State<ApiState>, headers: HeaderMap)
    -> Result<Json<Vec<ValueResponse>>, (StatusCode, Json<ErrorResponse>)> {
    if !authorized(&headers, &state) { return Err(unauthorized()); }
    let db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse { error: "Database lock poisoned".into() })))?;
    Ok(Json(db.list().map(|(key,value)| ValueResponse { key:key.into(), value:value.into() }).collect()))
}
async fn list_tables(State(state): State<ApiState>, headers: HeaderMap)
    -> Result<Json<Vec<TableInfo>>, (StatusCode, Json<ErrorResponse>)> {
    if !authorized(&headers, &state) { return Err(unauthorized()); }
    let db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse { error: "Database lock poisoned".into() })))?;
    Ok(Json(db.table_names().filter_map(|name| db.table(name).map(|table| TableInfo {
        name:name.into(), columns:table.columns.clone(), row_count:table.rows.len()
    })).collect()))
}
async fn create_table(State(state): State<ApiState>, headers: HeaderMap, AxumPath(name): AxumPath<String>, Json(body): Json<CreateTable>)
    -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    if !authorized(&headers, &state) { return Err(unauthorized()); }
    let mut db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse { error: "Database lock poisoned".into() })))?;
    db.create_table(name, body.columns).map_err(internal)?; Ok(StatusCode::CREATED)
}
async fn get_table(State(state): State<ApiState>, headers: HeaderMap, AxumPath(name): AxumPath<String>)
    -> Result<Json<Value>, (StatusCode, Json<ErrorResponse>)> {
    if !authorized(&headers, &state) { return Err(unauthorized()); }
    let db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse { error: "Database lock poisoned".into() })))?;
    let table = db.table(&name).ok_or_else(|| (StatusCode::NOT_FOUND, Json(ErrorResponse { error: format!("Unknown table: {name}") })))?;
    let rows: Vec<Value> = table.rows.iter().map(|(id,row)| { let mut row=row.clone(); if let Some(obj)=row.as_object_mut(){obj.insert("_id".into(),Value::from(*id));} row }).collect();
    Ok(Json(serde_json::json!({"name":name,"columns":table.columns,"rows":rows})))
}
async fn insert_row(State(state): State<ApiState>, headers: HeaderMap, AxumPath(name): AxumPath<String>, Json(body): Json<InsertRow>)
    -> Result<(StatusCode, Json<Value>), (StatusCode, Json<ErrorResponse>)> {
    if !authorized(&headers, &state) { return Err(unauthorized()); }
    let mut db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse { error: "Database lock poisoned".into() })))?;
    let id=db.insert(&name,body.row).map_err(internal)?;
    Ok((StatusCode::CREATED,Json(serde_json::json!({"id":id}))))
}
async fn update_row(State(state): State<ApiState>, headers: HeaderMap, AxumPath((name, id)): AxumPath<(String, u64)>, Json(body): Json<InsertRow>)
    -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    if !authorized(&headers, &state) { return Err(unauthorized()); }
    let mut db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse { error: "Database lock poisoned".into() })))?;
    if db.update_row(&name, id, body.row).map_err(internal)? { Ok(StatusCode::NO_CONTENT) }
    else { Err((StatusCode::NOT_FOUND, Json(ErrorResponse { error: "Row not found".into() }))) }
}
async fn delete_row(State(state): State<ApiState>, headers: HeaderMap, AxumPath((name, id)): AxumPath<(String, u64)>)
    -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    if !authorized(&headers, &state) { return Err(unauthorized()); }
    let mut db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse { error: "Database lock poisoned".into() })))?;
    if db.delete_row(&name, id).map_err(internal)? { Ok(StatusCode::NO_CONTENT) }
    else { Err((StatusCode::NOT_FOUND, Json(ErrorResponse { error: "Row not found".into() }))) }
}
async fn query(State(state): State<ApiState>, headers: HeaderMap, Json(body): Json<QueryBody>)
    -> Result<Json<Value>, (StatusCode, Json<ErrorResponse>)> {
    if !authorized(&headers, &state) { return Err(unauthorized()); }
    if body.statement.trim().is_empty() || body.statement.len()>100_000 {
        return Err((StatusCode::BAD_REQUEST,Json(ErrorResponse{error:"Statement must contain 1–100,000 characters".into()})));
    }
    let mut db=state.db.lock().map_err(|_|(StatusCode::INTERNAL_SERVER_ERROR,Json(ErrorResponse{error:"Database lock poisoned".into()})))?;
    let result=db.execute(&body.statement).map_err(internal)?;
    Ok(Json(serde_json::json!({"result":result})))
}

pub async fn serve(path: PathBuf, bind: String) -> Result<(), Box<dyn std::error::Error>> {
    let token=std::env::var("SDB_API_TOKEN").map_err(|_|"SDB_API_TOKEN must be set before starting the API")?;
    if token.len()<32 { return Err("SDB_API_TOKEN must contain at least 32 characters".into()); }
    let db=Database::open(path)?;
    let state=ApiState{db:Arc::new(Mutex::new(db)),token:Arc::new(token)};
    let app=Router::new()
        .route("/health",get(health))
        .route("/v1/kv",get(list_values))
        .route("/v1/kv/{key}",get(get_value).put(put_value).delete(delete_value))
        .route("/v1/tables",get(list_tables))
        .route("/v1/tables/{name}",get(get_table).post(create_table))
        .route("/v1/tables/{name}/rows",post(insert_row))
        .route("/v1/tables/{name}/rows/{id}",put(update_row).delete(delete_row))
        .route("/v1/query",post(query))
        .with_state(state);
    let listener=tokio::net::TcpListener::bind(&bind).await?;
    println!("Sandeep Database API listening on {bind}");
    axum::serve(listener,app).await?;
    Ok(())
}
