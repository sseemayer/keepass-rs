use std::{fs::File, path::PathBuf};

use anyhow::{bail, Context, Result};
use keepass::{
    db::{EntryId, GroupRef},
    Database,
};

use crate::common::KeyArgs;

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Database file
    in_kdbx: PathBuf,
    /// Entry title (case-insensitive, searched across all groups)
    entry: String,
    /// Print one stored field, including its value if sensitive
    #[arg(long, conflicts_with_all = ["otp", "show_secrets"])]
    field: Option<String>,
    /// Print the current TOTP code instead of stored fields
    #[arg(long, conflicts_with_all = ["field", "show_secrets"])]
    otp: bool,
    /// Reveal sensitive values when listing all fields
    #[arg(long, conflicts_with_all = ["field", "otp"])]
    show_secrets: bool,
    #[command(flatten)]
    key: KeyArgs,
}

fn find_entries(group: GroupRef<'_>, title: &str, matches: &mut Vec<EntryId>) {
    for entry in group.entries() {
        if entry
            .get_title()
            .is_some_and(|name| name.eq_ignore_ascii_case(title))
        {
            matches.push(entry.id());
        }
    }
    for child in group.groups() {
        find_entries(child, title, matches);
    }
}

pub fn run(args: Args) -> Result<()> {
    let mut source = File::open(args.in_kdbx)?;
    let db = Database::open(&mut source, args.key.key()?)?;
    let mut matches = Vec::new();
    find_entries(db.root(), &args.entry, &mut matches);
    let id = match matches.as_slice() {
        [] => bail!("No entry found with title {:?}", args.entry),
        [id] => *id,
        _ => bail!("Multiple entries found with title {:?}", args.entry),
    };
    let entry = db.entry(id).context("Entry disappeared from the database")?;

    if let Some(field) = args.field {
        let value = entry
            .get(&field)
            .with_context(|| format!("No field found with name {:?}", field))?;
        println!("{}", value);
    } else if args.otp {
        println!("{}", entry.get_otp()?.value_now()?.code);
    } else {
        let mut fields: Vec<_> = entry.fields.iter().collect();
        fields.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
        for (name, value) in fields {
            let sensitive = value.is_protected()
                || name.eq_ignore_ascii_case("password")
                || name.eq_ignore_ascii_case("otp");
            let text = if sensitive && !args.show_secrets {
                "[redacted]"
            } else {
                value.get()
            };
            println!("{}: {}", name, text);
        }
    }
    Ok(())
}
