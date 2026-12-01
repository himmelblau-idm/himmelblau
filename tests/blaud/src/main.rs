//! CI-only service adapter. Protocol and cryptographic behavior live in Mittelblau.

use anyhow::{Context, Result, bail};
use std::path::Path;

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let command = args
        .get(1)
        .context("usage: blaud pki|serve DIRECTORY [PORT]")?;
    let directory = Path::new(args.get(2).context("missing fixture directory")?);
    match command.as_str() {
        "pki" if args.len() == 3 => mittelblau::test_support::make_pki(directory),
        "serve" if (3..=4).contains(&args.len()) => {
            let port = args.get(3).map(|v| v.parse()).transpose()?.unwrap_or(443);
            mittelblau::test_support::serve_fixture(directory, port)
        }
        _ => bail!("usage: blaud pki|serve DIRECTORY [PORT]"),
    }
}
