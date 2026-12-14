use std::{fs::File, path::PathBuf};

use anyhow::{bail, Result};
use clap::Args;
use keepass::DatabaseKey;

#[derive(Debug, Args)]
pub struct KeyArgs {
    /// Provide a keyfile
    #[arg(short = 'k', long)]
    keyfile: Option<PathBuf>,

    /// Do not use a password to decrypt the database
    #[arg(short = 'n', long)]
    no_password: bool,
}

impl KeyArgs {
    pub fn key(&self) -> Result<DatabaseKey> {
        make_key(self.keyfile.as_ref(), self.no_password)
    }
}

// YubiKey commands reserve -n for the device serial number.
#[cfg(all(feature = "save_kdbx4", feature = "challenge_response"))]
#[derive(Debug, Args)]
pub struct YubikeyKeyArgs {
    /// Provide a keyfile
    #[arg(short = 'k', long)]
    keyfile: Option<PathBuf>,

    /// Do not use a password to decrypt the database
    #[arg(long)]
    no_password: bool,
}

#[cfg(all(feature = "save_kdbx4", feature = "challenge_response"))]
impl YubikeyKeyArgs {
    pub fn key(&self) -> Result<DatabaseKey> {
        make_key(self.keyfile.as_ref(), self.no_password)
    }
}

fn make_key(keyfile: Option<&PathBuf>, no_password: bool) -> Result<DatabaseKey> {
    let mut key = DatabaseKey::new();
    if let Some(path) = keyfile {
        key = key.with_keyfile(&mut File::open(path)?)?;
    }
    if !no_password {
        key = key.with_password_from_prompt("Password: ")?;
    }
    if key.is_empty() {
        bail!("No database key was provided.");
    }
    Ok(key)
}
