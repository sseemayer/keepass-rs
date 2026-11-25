use std::{fs::File, path::{Path, PathBuf}};

use anyhow::Result;
use keepass::Database;

use crate::common::KeyArgs;

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Database file
    in_kdbx: PathBuf,
    /// Output database file
    out_kdbx: PathBuf,
    #[command(flatten)]
    key: KeyArgs,
}

pub fn run(args: Args) -> Result<()> {
    let mut source = File::open(args.in_kdbx)?;
    let key = args.key.key()?;
    let db = Database::open(&mut source, key.clone())?;
    save(&db, &args.out_kdbx, key)
}

fn save(db: &Database, out_kdbx: &Path, key: keepass::DatabaseKey) -> Result<()> {
    db.save(&mut File::create(out_kdbx)?, key)?;
    Ok(())
}
