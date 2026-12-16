//! Additional pinned-client protocol checks inside the isolated guest.
#[path = "../authenticator.rs"]
mod authenticator;
#[path = "../broker.rs"]
mod broker;
#[path = "../client.rs"]
mod client;
use blaud::profiles;
#[path = "../edges.rs"]
mod edges;
fn client_error(error: himmelblau::error::MsalError) -> anyhow::Error {
    anyhow::anyhow!("{error:?}")
}
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let scenario = args.get(2).map(String::as_str).unwrap_or("totp");
    let directory = std::path::Path::new(
        args.get(1)
            .ok_or_else(|| anyhow::anyhow!("fixture directory required"))?,
    );
    if scenario.starts_with("edge-") {
        edges::run(directory, scenario).await?;
    } else {
        client::run(directory, scenario.strip_prefix("sdk-").unwrap_or(scenario)).await?;
    }
    println!("PASS protocol: {scenario}");
    Ok(())
}
