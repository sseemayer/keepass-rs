use std::{fs::File, path::PathBuf};

use anyhow::Result;
use keepass::Database;

use crate::common::YubikeyKeyArgs;

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Database file
    in_kdbx: PathBuf,
    /// Output database file
    out_kdbx: PathBuf,
    #[command(flatten)]
    key: YubikeyKeyArgs,
}

pub fn run(args: Args) -> Result<()> {
    let mut source = File::open(args.in_kdbx)?;
    let key_without_yubikey = args.key.key()?;
    let key = key_without_yubikey
        .clone()
        .with_hmac_sha1_secret_from_prompt("HMAC-SHA1 secret: ")?;
    let db = Database::open(&mut source, key)?;
    drop(source);
    db.save_to_file(args.out_kdbx, key_without_yubikey)?;
    println!("Yubikey was removed from the database key.");
    Ok(())
}
