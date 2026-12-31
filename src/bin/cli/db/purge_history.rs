use std::{fs::File, path::PathBuf};

use anyhow::Result;
use keepass::Database;

use crate::common::KeyArgs;

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Database file (modified in place)
    in_kdbx: PathBuf,
    #[command(flatten)]
    key: KeyArgs,
}

pub fn run(args: Args) -> Result<()> {
    let mut source = File::open(&args.in_kdbx)?;
    let key = args.key.key()?;
    let mut db = Database::open(&mut source, key.clone())?;
    db.foreach_entry_mut(|mut entry| {
        if let Some(history) = &entry.history {
            let count = history.get_entries().len();
            if count != 0 {
                println!("Removing {} history entries from {}", count, entry.id());
            }
        }
        entry.history = None;
    });
    db.save(&mut File::options().write(true).open(args.in_kdbx)?, key)?;
    Ok(())
}
