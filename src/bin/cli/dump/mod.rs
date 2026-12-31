mod json;
mod xml;

use std::{
    fs::File,
    io::{self, Write},
    path::PathBuf,
};

use anyhow::Result;
use clap::ValueEnum;
use keepass::Database;

use crate::common::KeyArgs;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Format {
    Json,
    Xml,
}

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Database file
    in_kdbx: PathBuf,
    /// Export format
    #[arg(long, value_enum)]
    format: Format,
    /// Output file (defaults to stdout; contains sensitive data)
    #[arg(short, long)]
    output: Option<PathBuf>,
    #[command(flatten)]
    key: KeyArgs,
}

pub fn run(args: Args) -> Result<()> {
    let mut source = File::open(args.in_kdbx)?;
    let key = args.key.key()?;
    // Read the database before creating the output file.
    match args.format {
        Format::Json => {
            let db = Database::open(&mut source, key)?;
            json::write(&db, output(args.output)?)?;
        }
        Format::Xml => {
            let data = Database::get_xml(&mut source, key)?;
            xml::write(&data, output(args.output)?)?;
        }
    }
    Ok(())
}

fn output(path: Option<PathBuf>) -> Result<Box<dyn Write>> {
    match path {
        Some(path) => Ok(Box::new(File::create(path)?)),
        None => Ok(Box::new(io::stdout().lock())),
    }
}
