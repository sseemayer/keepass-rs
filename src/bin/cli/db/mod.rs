#[cfg(feature = "save_kdbx4")]
mod purge_history;
#[cfg(feature = "save_kdbx4")]
mod rewrite;
mod show;
mod version;

use anyhow::Result;
use clap::Subcommand;

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show the database format version
    Version(version::Args),
    /// Show the parsed database
    Show(show::Args),
    /// Read and write a database
    #[cfg(feature = "save_kdbx4")]
    Rewrite(rewrite::Args),
    /// Remove all entry history in place
    #[cfg(feature = "save_kdbx4")]
    PurgeHistory(purge_history::Args),
}

pub fn run(command: Command) -> Result<()> {
    match command {
        Command::Version(args) => version::run(args),
        Command::Show(args) => show::run(args),
        #[cfg(feature = "save_kdbx4")]
        Command::Rewrite(args) => rewrite::run(args),
        #[cfg(feature = "save_kdbx4")]
        Command::PurgeHistory(args) => purge_history::run(args),
    }
}
