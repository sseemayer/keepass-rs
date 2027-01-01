mod show;

use anyhow::Result;
use clap::Subcommand;

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show entry fields or a current OTP
    Show(show::Args),
}

pub fn run(command: Command) -> Result<()> {
    match command {
        Command::Show(args) => show::run(args),
    }
}
