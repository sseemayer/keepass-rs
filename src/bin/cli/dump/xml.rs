use std::io::Write;

use anyhow::Result;

pub fn write(xml: &[u8], mut output: impl Write) -> Result<()> {
    output.write_all(xml)?;
    Ok(())
}
