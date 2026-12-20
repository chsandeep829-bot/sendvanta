use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs::{File, OpenOptions}, io::{BufRead, BufReader, Write}, path::{Path, PathBuf}};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Record {
    Set { key: String, value: String },
    Delete { key: String },
    CreateTable { name: String, columns: Vec<String> },
    InsertRow { table: String, id: u64, row: Value },
    DeleteRow { table: String, id: u64 },
    UpdateRow { table: String, id: u64, row: Value },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LogEntry { record: Record, checksum: String }
impl LogEntry {
 fn new(record: &Record) -> Result<Self, DbError> {
  let checksum = format!("{:x}", Sha256::digest(serde_json::to_vec(record)?));
  Ok(Self { record: record.clone(), checksum })
 }
 fn verify(self, line: usize) -> Result<Record, DbError> {
  let expected = format!("{:x}", Sha256::digest(serde_json::to_vec(&self.record)?));
  if self.checksum != expected { return Err(DbError::Invalid(format!("Corrupt database log at line {line}: SHA-256 checksum mismatch"))); }
  Ok(self.record)
 }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Table {
    pub columns: Vec<String>,
    pub rows: BTreeMap<u64, Value>,
    next_id: u64,
}

#[derive(Debug)]
pub enum DbError { Io(std::io::Error), Json(serde_json::Error), Invalid(String) }
impl std::fmt::Display for DbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self { Self::Io(e) => write!(f, "I/O error: {e}"), Self::Json(e) => write!(f, "data format error: {e}"), Self::Invalid(e) => write!(f, "{e}") }
    }
}
impl std::error::Error for DbError {}
impl From<std::io::Error> for DbError { fn from(e: std::io::Error) -> Self { Self::Io(e) } }
impl From<serde_json::Error> for DbError { fn from(e: serde_json::Error) -> Self { Self::Json(e) } }

/// Single-process database with an append-only persistent operation log.
pub struct Database {
    path: PathBuf,
    data: BTreeMap<String, String>,
    tables: BTreeMap<String, Table>,
}

impl Database {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, DbError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() { if !parent.as_os_str().is_empty() { std::fs::create_dir_all(parent)?; } }
        if !path.exists() { File::create(&path)?; }
        let file = File::open(&path)?;
        let mut db = Self { path, data: BTreeMap::new(), tables: BTreeMap::new() };
        for (index, line) in BufReader::new(file).lines().enumerate() {
            let line = line?;
            if line.trim().is_empty() {
                return Err(DbError::Invalid(format!("Corrupt database log at line {}: blank record", index + 1)));
            }
            let value: Value = serde_json::from_str(&line).map_err(|error| DbError::Invalid(format!("Corrupt database log at line {}: {error}", index + 1)))?;
            let record = if value.get("record").is_some() || value.get("checksum").is_some() {
                let entry: LogEntry = serde_json::from_value(value).map_err(|error| DbError::Invalid(format!("Corrupt database log at line {}: invalid checksummed entry: {error}", index + 1)))?;
                entry.verify(index + 1)?
            } else {
                serde_json::from_value::<Record>(value).map_err(|error| DbError::Invalid(format!("Corrupt database log at line {}: {error}", index + 1)))?
            };
            db.apply(record);
        }
        Ok(db)
    }

    /// Copy the fully flushed database log to a separate backup file.
    pub fn backup_to(&self, destination: impl AsRef<Path>) -> Result<(), DbError> {
        let destination = destination.as_ref();
        if destination == self.path {
            return Err(DbError::Invalid("Backup destination must differ from the active database path".into()));
        }
        if let Some(parent) = destination.parent() {
            if !parent.as_os_str().is_empty() { std::fs::create_dir_all(parent)?; }
        }
        std::fs::copy(&self.path, destination)?;
        File::open(destination)?.sync_all()?;
        Ok(())
    }

    /// Validate a backup and restore it to the requested database path.
    /// The validated copy is staged beside the destination before replacement.
    pub fn restore_from(backup: impl AsRef<Path>, destination: impl AsRef<Path>) -> Result<(), DbError> {
        let backup = backup.as_ref();
        let destination = destination.as_ref();
        if backup == destination {
            return Err(DbError::Invalid("Backup source and database destination must differ".into()));
        }
        // Refuse to overwrite a database with an invalid backup.
        let _validated = Database::open(backup)?;
        if let Some(parent) = destination.parent() {
            if !parent.as_os_str().is_empty() { std::fs::create_dir_all(parent)?; }
        }
        let temp = destination.with_extension("sdb-restore-tmp");
        std::fs::copy(backup, &temp)?;
        File::open(&temp)?.sync_all()?;
        // Validate the staged bytes as well before replacing the destination.
        let _staged = Database::open(&temp)?;
        std::fs::rename(&temp, destination)?;
        Ok(())
    }

    fn apply(&mut self, record: Record) {
        match record {
            Record::Set { key, value } => { self.data.insert(key, value); }
            Record::Delete { key } => { self.data.remove(&key); }
            Record::CreateTable { name, columns } => {
                self.tables.entry(name).or_insert(Table { columns, rows: BTreeMap::new(), next_id: 1 });
            }
            Record::InsertRow { table, id, row } => {
                if let Some(t) = self.tables.get_mut(&table) { t.rows.insert(id, row); t.next_id = t.next_id.max(id.saturating_add(1)); }
            }
            Record::DeleteRow { table, id } => { if let Some(t) = self.tables.get_mut(&table) { t.rows.remove(&id); } }
            Record::UpdateRow { table, id, row } => { if let Some(t) = self.tables.get_mut(&table) { if t.rows.contains_key(&id) { t.rows.insert(id, row); } } }
        }
    }

    fn append(&mut self, record: Record) -> Result<(), DbError> {
        let mut file = OpenOptions::new().append(true).open(&self.path)?;
        let entry = LogEntry::new(&record)?;
        serde_json::to_writer(&mut file, &entry)?;
        file.write_all(b"\n")?;
        file.sync_data()?;
        self.apply(record);
        Ok(())
    }

    pub fn set(&mut self, key: impl Into<String>, value: impl Into<String>) -> Result<(), DbError> {
        self.append(Record::Set { key: key.into(), value: value.into() })
    }
    pub fn get(&self, key: &str) -> Option<&str> { self.data.get(key).map(String::as_str) }
    pub fn delete(&mut self, key: impl Into<String>) -> Result<bool, DbError> {
        let key = key.into();
        if !self.data.contains_key(&key) { return Ok(false); }
        self.append(Record::Delete { key })?;
        Ok(true)
    }
    pub fn list(&self) -> impl Iterator<Item = (&str, &str)> {
        self.data.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    pub fn create_table(&mut self, name: impl Into<String>, columns: Vec<String>) -> Result<(), DbError> {
        let name = name.into();
        if name.trim().is_empty() || columns.is_empty() { return Err(DbError::Invalid("Table name and at least one column are required".into())); }
        if self.tables.contains_key(&name) { return Err(DbError::Invalid(format!("Table already exists: {name}"))); }
        let mut unique = std::collections::BTreeSet::new();
        for c in &columns {
            if c.trim().is_empty() || !unique.insert(c) { return Err(DbError::Invalid("Column names must be non-empty and unique".into())); }
        }
        self.append(Record::CreateTable { name, columns })
    }

    pub fn table_names(&self) -> impl Iterator<Item = &str> { self.tables.keys().map(String::as_str) }
    pub fn table(&self, name: &str) -> Option<&Table> { self.tables.get(name) }

    pub fn insert(&mut self, table: &str, row: Value) -> Result<u64, DbError> {
        let t = self.tables.get(table).ok_or_else(|| DbError::Invalid(format!("Unknown table: {table}")))?;
        let object = row.as_object().ok_or_else(|| DbError::Invalid("A row must be a JSON object".into()))?;
        for key in object.keys() {
            if !t.columns.contains(key) { return Err(DbError::Invalid(format!("Unknown column '{key}' in table '{table}'"))); }
        }
        for column in &t.columns {
            if !object.contains_key(column) { return Err(DbError::Invalid(format!("Missing column '{column}'"))); }
        }
        let id = t.next_id;
        self.append(Record::InsertRow { table: table.to_string(), id, row })?;
        Ok(id)
    }

    pub fn update_row(&mut self, table: &str, id: u64, changes: Value) -> Result<bool, DbError> {
        let t = self.tables.get(table).ok_or_else(|| DbError::Invalid(format!("Unknown table: {table}")))?;
        let current = match t.rows.get(&id) { Some(row) => row, None => return Ok(false) };
        let patch = changes.as_object().ok_or_else(|| DbError::Invalid("Update data must be a JSON object".into()))?;
        let mut updated = current.clone();
        let object = updated.as_object_mut().ok_or_else(|| DbError::Invalid("Stored row is not an object".into()))?;
        for (key, value) in patch {
            if !t.columns.contains(key) { return Err(DbError::Invalid(format!("Unknown column '{key}' in table '{table}'"))); }
            object.insert(key.clone(), value.clone());
        }
        self.append(Record::UpdateRow { table: table.to_string(), id, row: updated })?;
        Ok(true)
    }

    /// Execute the initial SDBQL subset. Statements end with an optional semicolon.
    /// Supported: SELECT * FROM table; INSERT INTO table JSON {...};
    /// UPDATE table SET JSON {...} WHERE id = N; DELETE FROM table WHERE id = N.
    pub fn execute(&mut self, statement: &str) -> Result<String, DbError> {
        let q = statement.trim().trim_end_matches(';').trim();
        let upper = q.to_ascii_uppercase();
        if upper.starts_with("SELECT * FROM ") {
            let table = q[14..].trim();
            let t = self.tables.get(table).ok_or_else(|| DbError::Invalid(format!("Unknown table: {table}")))?;
            let rows: Vec<Value> = t.rows.iter().map(|(id, row)| {
                let mut value = row.clone();
                if let Some(obj) = value.as_object_mut() { obj.insert("_id".into(), Value::from(*id)); }
                value
            }).collect();
            return Ok(serde_json::to_string_pretty(&rows)?);
        }
        if upper.starts_with("INSERT INTO ") {
            let rest = &q[12..];
            let (table, json) = rest.split_once(" JSON ").or_else(|| rest.split_once(" json "))
                .ok_or_else(|| DbError::Invalid("Use: INSERT INTO table JSON {\"column\":value}".into()))?;
            let row: Value = serde_json::from_str(json.trim())?;
            let id = self.insert(table.trim(), row)?;
            return Ok(format!("Inserted row id {id}"));
        }
        if upper.starts_with("UPDATE ") {
            let rest = &q[7..];
            let (table, tail) = rest.split_once(" SET JSON ").or_else(|| rest.split_once(" set json "))
                .ok_or_else(|| DbError::Invalid("Use: UPDATE table SET JSON {\"column\":value} WHERE id = N".into()))?;
            let (json, where_part) = tail.rsplit_once(" WHERE id = ")
                .or_else(|| tail.rsplit_once(" where id = "))
                .ok_or_else(|| DbError::Invalid("UPDATE requires WHERE id = N".into()))?;
            let changes: Value = serde_json::from_str(json.trim())?;
            let id: u64 = where_part.trim().parse().map_err(|_| DbError::Invalid("Invalid row id".into()))?;
            return Ok(if self.update_row(table.trim(), id, changes)? { "Row updated".into() } else { "Row not found".into() });
        }
        if upper.starts_with("DELETE FROM ") {
            let rest = &q[12..];
            let (table, id_text) = rest.split_once(" WHERE id = ")
                .or_else(|| rest.split_once(" where id = "))
                .ok_or_else(|| DbError::Invalid("DELETE requires WHERE id = N".into()))?;
            let id: u64 = id_text.trim().parse().map_err(|_| DbError::Invalid("Invalid row id".into()))?;
            return Ok(if self.delete_row(table.trim(), id)? { "Row deleted".into() } else { "Row not found".into() });
        }
        Err(DbError::Invalid("Unsupported SDBQL statement. Supported: SELECT * FROM, INSERT INTO ... JSON, UPDATE ... SET JSON ... WHERE id, DELETE FROM ... WHERE id".into()))
    }

    pub fn delete_row(&mut self, table: &str, id: u64) -> Result<bool, DbError> {
        let t = self.tables.get(table).ok_or_else(|| DbError::Invalid(format!("Unknown table: {table}")))?;
        if !t.rows.contains_key(&id) { return Ok(false); }
        self.append(Record::DeleteRow { table: table.to_string(), id })?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn persists_and_replays_values() {
        let dir = tempfile::tempdir().unwrap(); let path = dir.path().join("test.sdb");
        { let mut db = Database::open(&path).unwrap(); db.set("name", "Sandeep").unwrap(); db.set("city", "Vemulawada").unwrap(); }
        let db = Database::open(&path).unwrap();
        assert_eq!(db.get("name"), Some("Sandeep")); assert_eq!(db.get("city"), Some("Vemulawada"));
    }
    #[test]
    fn tables_and_rows_survive_restart() {
        let dir = tempfile::tempdir().unwrap(); let path = dir.path().join("tables.sdb");
        { let mut db = Database::open(&path).unwrap(); db.create_table("users", vec!["name".into(), "age".into()]).unwrap();
          let id = db.insert("users", serde_json::json!({"name":"Sandeep","age":21})).unwrap(); assert_eq!(id, 1); }
        let db = Database::open(&path).unwrap(); let table = db.table("users").unwrap();
        assert_eq!(table.rows.get(&1).unwrap()["name"], "Sandeep");
    }
    #[test]
    fn rejects_invalid_rows_and_duplicate_tables() {
        let dir = tempfile::tempdir().unwrap(); let mut db = Database::open(dir.path().join("test.sdb")).unwrap();
        db.create_table("users", vec!["name".into()]).unwrap();
        assert!(db.create_table("users", vec!["name".into()]).is_err());
        assert!(db.insert("users", serde_json::json!({"wrong":"x"})).is_err());
    }
    #[test]
    fn deletes_values() {
        let dir = tempfile::tempdir().unwrap(); let path = dir.path().join("test.sdb");
        let mut db = Database::open(&path).unwrap(); db.set("temporary", "value").unwrap();
        assert!(db.delete("temporary").unwrap()); assert!(!db.delete("temporary").unwrap());
        drop(db); assert_eq!(Database::open(path).unwrap().get("temporary"), None);
    }
    #[test]
    fn sdbql_select_insert_update_delete() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = Database::open(dir.path().join("query.sdb")).unwrap();
        db.create_table("users", vec!["name".into(), "age".into()]).unwrap();
        assert_eq!(db.execute(r#"INSERT INTO users JSON {"name":"Sandeep","age":21}"#).unwrap(), "Inserted row id 1");
        let selected = db.execute("SELECT * FROM users;").unwrap();
        assert!(selected.contains("Sandeep"));
        assert_eq!(db.execute(r#"UPDATE users SET JSON {"age":22} WHERE id = 1"#).unwrap(), "Row updated");
        assert_eq!(db.table("users").unwrap().rows[&1]["age"], 22);
        assert_eq!(db.execute("DELETE FROM users WHERE id = 1").unwrap(), "Row deleted");
        assert!(db.table("users").unwrap().rows.is_empty());
    }

    #[test]
    fn refuses_corrupt_log_with_line_number() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("corrupt.sdb");
        std::fs::write(&path, "{\"op\":\"set\",\"key\":\"ok\",\"value\":\"yes\"}\nnot-json\n").unwrap();
        let error = Database::open(&path).err().unwrap().to_string();
        assert!(error.contains("line 2"), "unexpected error: {error}");
        assert!(error.contains("Corrupt database log"), "unexpected error: {error}");
    }

    #[test]
    fn refuses_blank_log_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("blank.sdb");
        std::fs::write(&path, "\n").unwrap();
        assert!(Database::open(&path).is_err());
    }

    #[test]
    fn backup_and_restore_preserve_database_state() {
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("original.sdb");
        let backup = dir.path().join("backup.sdb");
        let restored = dir.path().join("restored.sdb");
        {
            let mut db = Database::open(&original).unwrap();
            db.set("owner", "Sandeep").unwrap();
            db.create_table("users", vec!["name".into()]).unwrap();
            db.insert("users", serde_json::json!({"name":"Sandeep"})).unwrap();
            db.backup_to(&backup).unwrap();
        }
        Database::restore_from(&backup, &restored).unwrap();
        let db = Database::open(&restored).unwrap();
        assert_eq!(db.get("owner"), Some("Sandeep"));
        assert_eq!(db.table("users").unwrap().rows[&1]["name"], "Sandeep");
    }

    #[test]
    fn restore_rejects_corrupt_backup_without_overwriting_destination() {
        let dir = tempfile::tempdir().unwrap();
        let backup = dir.path().join("bad.sdb");
        let destination = dir.path().join("live.sdb");
        std::fs::write(&backup, "not-json\\n").unwrap();
        std::fs::write(&destination, "").unwrap();
        assert!(Database::restore_from(&backup, &destination).is_err());
        assert_eq!(std::fs::read_to_string(&destination).unwrap(), "");
    }

    #[test]
    fn checksummed_records_detect_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("checksummed.sdb");
        let mut db = Database::open(&path).unwrap();
        db.set("account", "original").unwrap();
        drop(db);
        let contents = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, contents.replace("original", "modified")).unwrap();
        let error = Database::open(&path).err().unwrap().to_string();
        assert!(error.contains("SHA-256 checksum mismatch"), "unexpected error: {error}");
    }

    #[test]
    fn replays_legacy_unchecksummed_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.sdb");
        std::fs::write(&path, "{\"op\":\"set\",\"key\":\"legacy\",\"value\":\"works\"}\n").unwrap();
        let db = Database::open(&path).unwrap();
        assert_eq!(db.get("legacy"), Some("works"));
    }

}

pub mod server;
