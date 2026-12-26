//! Process configuration, read from environment variables with sane
//! defaults so the binary runs unconfigured out of the box.

use std::net::SocketAddr;
use std::path::PathBuf;

use control_plane_dcp::{DEFAULT_REQUIRED_SCOPE, DcpConfig, StsConfig};

use crate::offers::CheckedLater;

/// Runtime configuration for the control plane HTTP server.
#[derive(Debug, Clone)]
pub struct Config {
    /// Port the single HTTP listener binds on. `0` lets the OS assign an
    /// ephemeral port (used by tests).
    pub port: u16,
    /// This connector's agent id, as reported in the well-known metadata
    /// response is not itself part of `VersionResponse` (the spec's
    /// `dataspacetck.dsp.connector.agent.id` is a TCK-side config knob
    /// describing the CUT to the TCK, not a value the CUT serves) — kept
    /// here anyway since a real connector would use it as the
    /// `participantId` on catalogs/agreements it issues.
    pub agent_id: String,
    /// The connector's externally reachable base URL, e.g.
    /// `http://localhost:8080` — no trailing slash. The well-known metadata
    /// endpoint is served unversioned at `<base_url>/.well-known/dspace-version`.
    pub base_url: String,
    /// The path segment appended to `base_url` for every versioned DSP
    /// endpoint (catalog/negotiations/transfers), e.g. `/dsp/2025-1` — no
    /// trailing slash.
    pub dsp_path: String,
    /// Directory of the on-disk RDF store holding this connector's settings
    /// graph and runtime state (`control-plane-graph`). `None` keeps
    /// everything in memory, lost on exit. Read from `GRAPH_STORE_PATH`,
    /// the same variable Contreforts' own `GraphConfig` uses.
    pub store_path: Option<PathBuf>,
    /// Directory of the settings changed while the connector runs, kept with
    /// `contreforts-config`: the optional credentials. Read from
    /// `CONFIG_STORE_PATH`. A build without the feature
    /// `optional-credentials` refuses to start with it.
    pub config_store_path: Option<PathBuf>,
    /// DCP authentication of the counterparty (`control-plane-dcp`).
    /// `None` leaves every DSP endpoint unauthenticated, as before DCP:
    /// the `Authorization` header is ignored and nothing is bound to a
    /// participant. The Docker DSP TCK runs this way, since it cannot mint
    /// DCP tokens.
    pub dcp: Option<DcpConfig>,
    /// Data Plane Signaling. `None`: transfers have no data plane, and
    /// nothing listens for one.
    pub signaling: Option<SignalingConfig>,
    /// The API the participant's own systems use this connector through as
    /// a consumer. `None`: it can't be asked to act as one.
    pub management: Option<ManagementConfig>,
    /// The conditions of an offer that this participant's data planes check:
    /// the control plane agrees to an offer that has them.
    pub checked_later: CheckedLater,
}

/// The management API (see `management`).
#[derive(Clone)]
pub struct ManagementConfig {
    /// Where it listens, apart from the DSP endpoints.
    pub bind: SocketAddr,
    /// The bearer token its callers must present.
    pub token: String,
}

impl std::fmt::Debug for ManagementConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagementConfig")
            .field("bind", &self.bind)
            .field("token", &"***")
            .finish()
    }
}

/// Data Plane Signaling (see `signaling`).
#[derive(Clone)]
pub struct SignalingConfig {
    /// Where the signaling API for data planes listens, apart from the DSP
    /// endpoints other participants reach.
    pub bind: SocketAddr,
    /// The bearer token data planes must present on it.
    pub token: String,
    /// `dataspaceContext` in the messages to data planes.
    pub dataspace_context: String,
    /// Accept data planes whose signaling endpoint is plain `http`.
    pub insecure_http: bool,
}

impl std::fmt::Debug for SignalingConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignalingConfig")
            .field("bind", &self.bind)
            .field("token", &"***")
            .field("dataspace_context", &self.dataspace_context)
            .field("insecure_http", &self.insecure_http)
            .finish()
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            port: 8080,
            agent_id: "urn:connector:ds-control-plane-rs".to_string(),
            base_url: "http://localhost:8080".to_string(),
            dsp_path: "/dsp/2025-1".to_string(),
            store_path: None,
            config_store_path: None,
            dcp: None,
            signaling: None,
            management: None,
            checked_later: CheckedLater::default(),
        }
    }
}

impl Config {
    /// Reads `PORT`, `AGENT_ID`, `BASE_URL`, `DSP_PATH`, `GRAPH_STORE_PATH`,
    /// `OFFER_TERMS_CHECKED_LATER` ([`CheckedLater::parse`]),
    /// `CONFIG_STORE_PATH`,
    /// the `DCP_*` variables ([`dcp_from_lookup`]), the `SIGNALING_*` ones
    /// ([`signaling_from_lookup`]) and the `MANAGEMENT_*` ones
    /// ([`management_from_lookup`]) from the environment, falling back to [`Config::default`] for anything unset
    /// (an empty path counts as unset). An unusable `DCP_*`
    /// value is an error, never a silent fallback to no authentication.
    pub fn from_env() -> anyhow::Result<Self> {
        let default = Self::default();
        Ok(Self {
            port: std::env::var("PORT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(default.port),
            agent_id: std::env::var("AGENT_ID").unwrap_or(default.agent_id),
            base_url: std::env::var("BASE_URL").unwrap_or(default.base_url),
            dsp_path: std::env::var("DSP_PATH").unwrap_or(default.dsp_path),
            store_path: path_from_env("GRAPH_STORE_PATH"),
            config_store_path: path_from_env("CONFIG_STORE_PATH"),
            dcp: dcp_from_lookup(|name| std::env::var(name).ok())?,
            signaling: signaling_from_lookup(|name| std::env::var(name).ok())?,
            management: management_from_lookup(|name| std::env::var(name).ok())?,
            checked_later: CheckedLater::parse(
                &std::env::var("OFFER_TERMS_CHECKED_LATER").unwrap_or_default(),
            )
            .map_err(|e| anyhow::anyhow!("OFFER_TERMS_CHECKED_LATER: {e}"))?,
        })
    }

    /// `base_url` + `dsp_path` — the root every catalog/negotiation/transfer
    /// endpoint is mounted under, and the value that should be configured
    /// as the TCK's `dataspacetck.dsp.connector.http.url`.
    pub fn dsp_base_url(&self) -> String {
        format!("{}{}", self.base_url, self.dsp_path)
    }
}

fn path_from_env(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// The DCP configuration from `DCP_*` variables, read through `get`:
///
/// - `DCP_DID`: this connector's `did:web` DID. Unset or empty turns DCP
///   off (`None`); any other `DCP_*` variable set without it is an error.
/// - `DCP_STS_URL`, `DCP_STS_CLIENT_ID`, `DCP_STS_CLIENT_SECRET`: the token
///   service of this participant's identity hub. All required.
/// - `DCP_TRUSTED_ISSUERS`: issuer DIDs whose credentials are accepted,
///   comma-separated. Unset or empty trusts nobody.
/// - `DCP_REQUIRED_SCOPES`: the scopes a counterparty must hold credentials
///   for, separated by commas or spaces. Default
///   `org.eclipse.dspace.dcp.vc.type:MembershipCredential:read`.
/// - `DCP_PRESENTED_SCOPES`: the scopes of this participant's own
///   credentials its messages let the receiver read. Default: the required
///   ones.
/// - `DCP_ALLOWED_HOSTS`: hosts the verifier may contact to resolve
///   counterparty DIDs and query their Credential Services,
///   comma-separated (trusted issuers' hosts are added). Unset allows none.
/// - `DCP_INSECURE_HTTP`: `true` resolves `did:web` over `http` and accepts
///   `http` Credential Services. Tests and local setups only.
pub fn dcp_from_lookup(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<Option<DcpConfig>> {
    const OTHERS: [&str; 8] = [
        "DCP_STS_URL",
        "DCP_STS_CLIENT_ID",
        "DCP_STS_CLIENT_SECRET",
        "DCP_PRESENTED_SCOPES",
        "DCP_TRUSTED_ISSUERS",
        "DCP_REQUIRED_SCOPES",
        "DCP_ALLOWED_HOSTS",
        "DCP_INSECURE_HTTP",
    ];
    let get = |name: &str| get(name).map(|v| v.trim().to_string());
    let Some(did) = get("DCP_DID").filter(|v| !v.is_empty()) else {
        if let Some(name) = OTHERS
            .iter()
            .find(|n| get(n).is_some_and(|v| !v.is_empty()))
        {
            anyhow::bail!("{name} is set but DCP_DID is not: set DCP_DID to turn DCP on");
        }
        return Ok(None);
    };
    let list = |name: &str, separators: &[char]| -> Vec<String> {
        get(name)
            .unwrap_or_default()
            .split(separators)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(String::from)
            .collect()
    };
    if get("DCP_KEY_FILE").is_some_and(|v| !v.is_empty()) {
        anyhow::bail!(
            "DCP_KEY_FILE is no longer used: the participant's identity hub holds its key. Set DCP_DID to the hub's DID, and DCP_STS_URL, DCP_STS_CLIENT_ID and DCP_STS_CLIENT_SECRET to its token service"
        );
    }
    let required = |name: &str| {
        get(name)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| anyhow::anyhow!("{name} is required with DCP_DID"))
    };
    let sts = StsConfig {
        token_url: required("DCP_STS_URL")?,
        client_id: required("DCP_STS_CLIENT_ID")?,
        client_secret: required("DCP_STS_CLIENT_SECRET")?,
    };
    let mut dcp = DcpConfig::new(did, sts);
    dcp.trusted_issuers = list("DCP_TRUSTED_ISSUERS", &[',']);
    dcp.required_scopes = match get("DCP_REQUIRED_SCOPES") {
        Some(_) => list("DCP_REQUIRED_SCOPES", &[',', ' ', '\t', '\n']),
        None => vec![DEFAULT_REQUIRED_SCOPE.to_string()],
    };
    dcp.presented_scopes = match get("DCP_PRESENTED_SCOPES") {
        Some(_) => list("DCP_PRESENTED_SCOPES", &[',', ' ', '\t', '\n']),
        None => dcp.required_scopes.clone(),
    };
    dcp.allowed_hosts = list("DCP_ALLOWED_HOSTS", &[',']);
    dcp.insecure_http = flag("DCP_INSECURE_HTTP", get("DCP_INSECURE_HTTP"))?;
    Ok(Some(dcp))
}

fn flag(name: &str, value: Option<String>) -> anyhow::Result<bool> {
    match value.unwrap_or_default().to_lowercase().as_str() {
        "" | "false" | "0" | "no" => Ok(false),
        "true" | "1" | "yes" => Ok(true),
        other => anyhow::bail!("{name} must be true or false, not '{other}'"),
    }
}

/// The signaling configuration from `SIGNALING_*` variables:
///
/// - `SIGNALING_BIND`: `address:port` to listen on for data planes. Unset
///   or empty turns signaling off; any other `SIGNALING_*` variable set
///   without it is an error.
/// - `SIGNALING_TOKEN`: the bearer token data planes present. Required.
/// - `SIGNALING_DATASPACE_CONTEXT`: default `default`.
/// - `SIGNALING_INSECURE_HTTP`: `true` accepts data planes over `http`.
pub fn signaling_from_lookup(
    get: impl Fn(&str) -> Option<String>,
) -> anyhow::Result<Option<SignalingConfig>> {
    const OTHERS: [&str; 3] = [
        "SIGNALING_TOKEN",
        "SIGNALING_DATASPACE_CONTEXT",
        "SIGNALING_INSECURE_HTTP",
    ];
    let get = |name: &str| {
        get(name)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let Some(bind) = get("SIGNALING_BIND") else {
        if let Some(name) = OTHERS.iter().find(|n| get(n).is_some()) {
            anyhow::bail!("{name} is set but SIGNALING_BIND is not: set it to turn signaling on");
        }
        return Ok(None);
    };
    Ok(Some(SignalingConfig {
        bind: bind
            .parse()
            .map_err(|e| anyhow::anyhow!("SIGNALING_BIND '{bind}': {e}"))?,
        token: get("SIGNALING_TOKEN").ok_or_else(|| {
            anyhow::anyhow!(
                "SIGNALING_BIND needs SIGNALING_TOKEN: a registered data plane receives data flows"
            )
        })?,
        dataspace_context: get("SIGNALING_DATASPACE_CONTEXT")
            .unwrap_or_else(|| "default".to_string()),
        insecure_http: flag("SIGNALING_INSECURE_HTTP", get("SIGNALING_INSECURE_HTTP"))?,
    }))
}

/// The management API's configuration: `MANAGEMENT_BIND`, `address:port`
/// (unset or empty turns it off), and `MANAGEMENT_TOKEN`, the bearer token
/// its callers present. One without the other is an error.
pub fn management_from_lookup(
    get: impl Fn(&str) -> Option<String>,
) -> anyhow::Result<Option<ManagementConfig>> {
    let get = |name: &str| {
        get(name)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    match (get("MANAGEMENT_BIND"), get("MANAGEMENT_TOKEN")) {
        (None, None) => Ok(None),
        (Some(bind), Some(token)) => Ok(Some(ManagementConfig {
            bind: bind
                .parse()
                .map_err(|e| anyhow::anyhow!("MANAGEMENT_BIND '{bind}': {e}"))?,
            token,
        })),
        _ => anyhow::bail!("MANAGEMENT_BIND and MANAGEMENT_TOKEN must be set together"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn management_is_off_by_default_and_needs_a_token() {
        let read = |vars: &[(&str, &str)]| {
            management_from_lookup(|name| {
                vars.iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| v.to_string())
            })
        };
        assert!(read(&[]).unwrap().is_none());
        assert!(read(&[("MANAGEMENT_BIND", "127.0.0.1:8082")]).is_err());
        assert!(read(&[("MANAGEMENT_TOKEN", "t")]).is_err());
        assert!(read(&[("MANAGEMENT_BIND", "nowhere"), ("MANAGEMENT_TOKEN", "t")]).is_err());
        let config = read(&[
            ("MANAGEMENT_BIND", "127.0.0.1:8082"),
            ("MANAGEMENT_TOKEN", "s3cret"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(config.bind.port(), 8082);
        assert!(!format!("{config:?}").contains("s3cret"));
    }

    fn signaling(vars: &[(&str, &str)]) -> anyhow::Result<Option<SignalingConfig>> {
        signaling_from_lookup(|name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.to_string())
        })
    }

    #[test]
    fn signaling_is_off_by_default_and_needs_a_token() {
        assert!(signaling(&[]).unwrap().is_none());
        assert!(signaling(&[("SIGNALING_BIND", "127.0.0.1:8081")]).is_err());
        assert!(signaling(&[("SIGNALING_TOKEN", "t")]).is_err());
        assert!(signaling(&[("SIGNALING_BIND", "nowhere"), ("SIGNALING_TOKEN", "t")]).is_err());
        let config = signaling(&[
            ("SIGNALING_BIND", "127.0.0.1:8081"),
            ("SIGNALING_TOKEN", "s3cret"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(config.bind.port(), 8081);
        assert_eq!(config.dataspace_context, "default");
        assert!(!config.insecure_http);
        assert!(!format!("{config:?}").contains("s3cret"));
    }

    const STS: [(&str, &str); 3] = [
        ("DCP_STS_URL", "https://hub.example/sts/token"),
        ("DCP_STS_CLIENT_ID", "cp"),
        ("DCP_STS_CLIENT_SECRET", "s3cret"),
    ];

    fn with_sts<'a>(vars: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
        [vars, STS.as_slice()].concat()
    }

    fn lookup(vars: &[(&str, &str)]) -> anyhow::Result<Option<DcpConfig>> {
        let vars: Vec<(String, String)> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        dcp_from_lookup(|name| vars.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone()))
    }

    #[test]
    fn without_a_did_dcp_is_off() {
        assert!(lookup(&[]).unwrap().is_none());
        assert!(lookup(&[("DCP_DID", " ")]).unwrap().is_none());
        assert!(lookup(&[("DCP_TRUSTED_ISSUERS", "did:web:i")]).is_err());
    }

    #[test]
    fn the_dcp_variables_are_read() {
        let dcp = lookup(&with_sts(&[
            ("DCP_DID", "did:web:cp.example"),
            ("DCP_TRUSTED_ISSUERS", "did:web:a, did:web:b,"),
            ("DCP_ALLOWED_HOSTS", "consumer.example,other.example"),
            ("DCP_INSECURE_HTTP", "true"),
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(dcp.did, "did:web:cp.example");
        assert_eq!(dcp.sts.token_url, "https://hub.example/sts/token");
        assert_eq!(dcp.sts.client_id, "cp");
        assert_eq!(dcp.sts.client_secret, "s3cret");
        assert!(!format!("{dcp:?}").contains("s3cret"));
        assert_eq!(dcp.trusted_issuers, ["did:web:a", "did:web:b"]);
        assert_eq!(dcp.required_scopes, [DEFAULT_REQUIRED_SCOPE]);
        assert_eq!(dcp.allowed_hosts, ["consumer.example", "other.example"]);
        assert!(dcp.insecure_http);

        let dcp = lookup(&with_sts(&[
            ("DCP_DID", "did:web:cp.example"),
            (
                "DCP_REQUIRED_SCOPES",
                "org.eclipse.dspace.dcp.vc.type:A:read org.eclipse.dspace.dcp.vc.type:B:read",
            ),
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(dcp.required_scopes.len(), 2);
        assert_eq!(dcp.presented_scopes, dcp.required_scopes);
        assert!(dcp.trusted_issuers.is_empty());
        assert!(dcp.allowed_hosts.is_empty());
        assert!(!dcp.insecure_http);

        let wrong = [("DCP_DID", "did:web:x"), ("DCP_INSECURE_HTTP", "maybe")];
        assert!(lookup(&with_sts(&wrong)).is_err());
    }

    #[test]
    fn dcp_needs_the_token_service_and_no_key() {
        for missing in STS {
            let mut vars = with_sts(&[("DCP_DID", "did:web:x")]);
            vars.retain(|v| *v != missing);
            let error = lookup(&vars).unwrap_err().to_string();
            assert!(error.contains(missing.0), "{error}");
        }
        let old = [("DCP_DID", "did:web:x"), ("DCP_KEY_FILE", "/key.pem")];
        let error = lookup(&with_sts(&old)).unwrap_err().to_string();
        assert!(error.contains("no longer used"), "{error}");
    }
}
