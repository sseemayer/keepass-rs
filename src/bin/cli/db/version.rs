use std::{fs::File, path::PathBuf};

use anyhow::Result;

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Database file
    in_kdbx: PathBuf,
}

pub fn run(args: Args) -> Result<()> {
    let version = keepass::Database::get_version(&mut File::open(args.in_kdbx)?)?;
    println!("{}", version);
    Ok(())
}
