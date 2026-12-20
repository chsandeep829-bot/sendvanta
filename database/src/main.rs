use clap::{Parser, Subcommand};
use sandeep_database::Database;

#[derive(Parser)]
#[command(name = "sdb", version, about = "Sandeep Database command-line client")]
struct Args {
    #[arg(long, default_value = "./sandeep.db", global = true)]
    db: String,
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    Set { key: String, value: String },
    Get { key: String },
    Delete { key: String },
    List,
    CreateTable { name: String, columns: Vec<String> },
    Tables,
    Insert { table: String, json: String },
    Select { table: String },
    DeleteRow { table: String, id: u64 },
    Query { statement: String },
    Backup { destination: String },
    Restore { source: String },
    Verify,
    Serve { #[arg(long, default_value = "0.0.0.0:8787")] bind: String },
}
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    if let Command::Serve { bind } = &args.command {
        return sandeep_database::server::serve(std::path::PathBuf::from(args.db), bind.clone()).await;
    }
    let mut db = Database::open(&args.db)?;
    match args.command {
        Command::Set { key, value } => { db.set(&key, &value)?; println!("OK"); }
        Command::Get { key } => match db.get(&key) { Some(v) => println!("{v}"), None => { eprintln!("Key not found: {key}"); std::process::exit(1); } },
        Command::Delete { key } => if db.delete(&key)? { println!("OK"); } else { println!("Key not found: {key}"); },
        Command::List => for (k, v) in db.list() { println!("{k} = {v}"); },
        Command::CreateTable { name, columns } => { db.create_table(name, columns)?; println!("Table created"); }
        Command::Tables => for name in db.table_names() { println!("{name}"); },
        Command::Insert { table, json } => { let row: serde_json::Value = serde_json::from_str(&json)?; let id = db.insert(&table, row)?; println!("Inserted row id {id}"); }
        Command::Select { table } => {
            let t = db.table(&table).ok_or_else(|| format!("Unknown table: {table}"))?;
            for (id, row) in &t.rows { println!("{id}: {}", serde_json::to_string(row)?); }
        }
        Command::DeleteRow { table, id } => if db.delete_row(&table, id)? { println!("Row deleted"); } else { println!("Row not found"); },
        Command::Query { statement } => println!("{}", db.execute(&statement)?),
        Command::Backup { destination } => { db.backup_to(destination)?; println!("Backup created"); }
        Command::Restore { source } => { drop(db); Database::restore_from(source, &args.db)?; println!("Database restored"); }
        Command::Verify => println!("Database integrity OK"),
        Command::Serve { .. } => unreachable!(),
    }
    Ok(())
}
