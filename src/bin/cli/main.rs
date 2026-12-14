//! Command-line utilities for KeePass databases.
mod common;
mod db;
mod dump;
mod entry;
#[cfg(all(feature = "save_kdbx4", feature = "challenge_response"))]
mod yk;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(version, about = "KeePass database utilities")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Inspect or modify a database
    Db {
        #[command(subcommand)]
        command: db::Command,
    },
    /// Export a database as JSON or XML
    Dump(dump::Args),
    /// Inspect an entry
    Entry {
        #[command(subcommand)]
        command: entry::Command,
    },
    /// Manage YubiKey database keys
    #[cfg(all(feature = "save_kdbx4", feature = "challenge_response"))]
    Yk {
        #[command(subcommand)]
        command: yk::Command,
    },
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Db { command } => db::run(command),
        Command::Dump(args) => dump::run(args),
        Command::Entry { command } => entry::run(command),
        #[cfg(all(feature = "save_kdbx4", feature = "challenge_response"))]
        Command::Yk { command } => yk::run(command),
    }
}
