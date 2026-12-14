use std::io::Write;

use anyhow::Result;
use keepass::Database;

pub fn write(db: &Database, output: impl Write) -> Result<()> {
    serde_json::to_writer(output, db)?;
    Ok(())
}
