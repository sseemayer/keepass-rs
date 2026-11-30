use std::{fs::File, path::PathBuf};

use anyhow::Result;
use keepass::Database;

use crate::common::KeyArgs;

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Database file
    in_kdbx: PathBuf,
    #[command(flatten)]
    key: KeyArgs,
}

pub fn run(args: Args) -> Result<()> {
    let mut source = File::open(args.in_kdbx)?;
    let db = Database::open(&mut source, args.key.key()?)?;
    println!("{:#?}", db);
    Ok(())
}
