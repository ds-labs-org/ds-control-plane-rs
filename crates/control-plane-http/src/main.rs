//! `ds-control-plane-rs`: boots the DSP connector control plane HTTP
//! server, or changes its settings. See `../../../README.md` and
//! `../../../ARCHITECTURE.md`.

use control_plane_http::settings;
use tracing_subscriber::fmt::writer::BoxMakeWriter;

const USAGE: &str = "usage: ds-control-plane-rs                 start
       ds-control-plane-rs config import   keep the settings given as variables
       ds-control-plane-rs config show     print the settings, without the secrets";

fn variable(name: &str) -> Option<String> {
    std::env::var_os(name).map(|value| value.to_string_lossy().into_owned())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // The commands have an output of their own.
    let log = match args.is_empty() {
        true => BoxMakeWriter::new(std::io::stdout),
        false => BoxMakeWriter::new(std::io::stderr),
    };
    tracing_subscriber::fmt()
        .with_writer(log)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => {}
        ["config", "import"] => {
            let names = settings::import(variable)?;
            println!("kept: {}", names.join(", "));
            return Ok(());
        }
        ["config", "show"] => {
            print!("{}", settings::show(variable)?);
            return Ok(());
        }
        _ => anyhow::bail!("{USAGE}"),
    }

    let config = settings::load(variable)?;
    tracing::info!(
        port = config.port,
        base_url = %config.base_url,
        dsp_base_url = %config.dsp_base_url(),
        agent_id = %config.agent_id,
        dcp_did = config.dcp.as_ref().map(|d| d.did.as_str()).unwrap_or("(off)"),
        "starting ds-control-plane-rs"
    );

    let app = control_plane_http::build(config).await?;
    tracing::info!(addr = %app.listener.local_addr()?, "listening");
    control_plane_http::serve(app).await
}
