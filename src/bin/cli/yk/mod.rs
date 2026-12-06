mod add;
mod recover;
mod remove;

use anyhow::Result;
use clap::Subcommand;

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Add a YubiKey to the database key
    Add(add::Args),
    /// Remove a YubiKey from the database key
    Remove(remove::Args),
    /// Recover a database using the HMAC-SHA1 secret
    Recover(recover::Args),
}

pub fn run(command: Command) -> Result<()> {
    match command {
        Command::Add(args) => add::run(args),
        Command::Remove(args) => remove::run(args),
        Command::Recover(args) => recover::run(args),
    }
}
