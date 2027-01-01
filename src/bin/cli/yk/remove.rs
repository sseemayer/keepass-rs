use std::{fs::File, path::PathBuf};

use anyhow::Result;
use keepass::{ChallengeResponseKey, Database};

use crate::common::YubikeyKeyArgs;

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Database file
    in_kdbx: PathBuf,
    /// Output database file
    out_kdbx: PathBuf,
    /// YubiKey slot
    slot: String,
    /// YubiKey serial number
    #[arg(short = 'n', long)]
    serial_number: Option<u32>,
    #[command(flatten)]
    key: YubikeyKeyArgs,
}

pub fn run(args: Args) -> Result<()> {
    let mut source = File::open(args.in_kdbx)?;
    let key_without_yubikey = args.key.key()?;
    let yubikey = ChallengeResponseKey::get_yubikey(args.serial_number)?;
    let key = key_without_yubikey
        .clone()
        .with_challenge_response_key(ChallengeResponseKey::YubikeyChallenge(yubikey, args.slot));
    let db = Database::open(&mut source, key)?;
    drop(source);
    db.save_to_file(args.out_kdbx, key_without_yubikey)?;
    println!("Yubikey was removed from the database key.");
    Ok(())
}
