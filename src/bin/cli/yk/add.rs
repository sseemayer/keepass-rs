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
    let key = args.key.key()?;
    let db = Database::open(&mut source, key.clone())?;
    drop(source);
    let yubikey = ChallengeResponseKey::get_yubikey(args.serial_number)?;
    let new_key = key.with_challenge_response_key(ChallengeResponseKey::YubikeyChallenge(yubikey, args.slot));
    db.save_to_file(args.out_kdbx, new_key)?;
    println!("Yubikey was added to the database key.");
    Ok(())
}
