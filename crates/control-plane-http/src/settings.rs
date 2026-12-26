//! The connector's settings and secrets, kept by `contreforts-config` in the
//! directory `CONFIG_STORE_PATH`, the secrets encrypted under the key in
//! `CONFIG_STORE_KEY_FILE`. Those two variables are the only ones read at the
//! start.
//!
//! A setting is named as the variable [`import`] reads it from. They are
//! settings of the installation: a connector has no companies. The catalog, its
//! offers and the access policies are not settings: `control-plane-graph` has
//! them, in a store of its own.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::sync::LazyLock;

use contreforts_config::{
    ConfigGraph, ConfigGraphError, ConfigStore, Scope, all_connector_kinds, register_connector_kind,
};
use contreforts_declaration::{ConnectorValidator, SecretBinding};
use control_plane_dcp::Dcp;

use crate::config::Config;

const PATH: &str = "CONFIG_STORE_PATH";
const KEY_FILE: &str = "CONFIG_STORE_KEY_FILE";

const NAMES: [&str; 21] = [
    "PORT",
    "AGENT_ID",
    "BASE_URL",
    "DSP_PATH",
    "GRAPH_STORE_PATH",
    "OFFER_TERMS_CHECKED_LATER",
    "DCP_DID",
    STS_URL,
    "DCP_STS_CLIENT_ID",
    STS_SECRET,
    "DCP_PRESENTED_SCOPES",
    "DCP_TRUSTED_ISSUERS",
    "DCP_REQUIRED_SCOPES",
    "DCP_ALLOWED_HOSTS",
    "DCP_INSECURE_HTTP",
    "SIGNALING_BIND",
    "SIGNALING_TOKEN",
    "SIGNALING_DATASPACE_CONTEXT",
    "SIGNALING_INSECURE_HTTP",
    "MANAGEMENT_BIND",
    "MANAGEMENT_TOKEN",
];
const SECRETS: [&str; 3] = [STS_SECRET, "SIGNALING_TOKEN", "MANAGEMENT_TOKEN"];
const STS_URL: &str = "DCP_STS_URL";
const STS_SECRET: &str = "DCP_STS_CLIENT_SECRET";

const KIND: &str = "ds-control-plane";
const CLASS: &str = "ControlPlaneSettings";
/// See `optional`. Known to every build, so that one without the feature sees
/// that it would ignore them.
pub(crate) const OPTIONAL_CREDENTIAL: &str = "ds-optional-credential";
const SHAPES: &str = concat!(
    include_str!("settings.ttl"),
    include_str!("optional_credentials.ttl")
);

static VALIDATOR: LazyLock<Result<ConnectorValidator, String>> = LazyLock::new(|| {
    let registered = register_connector_kind(KIND, CLASS, true)
        .and_then(|()| register_connector_kind(OPTIONAL_CREDENTIAL, "OptionalCredential", false));
    registered.map_err(|e| e.to_string())?;
    ConnectorValidator::new(SHAPES, &all_connector_kinds()).map_err(|e| e.to_string())
});

/// Values by the names of [`NAMES`].
pub type Values = BTreeMap<&'static str, String>;

/// The open store. One process at a time can have it, and it stays open as long
/// as a clone of this lives.
#[derive(Clone)]
pub struct Settings(ConfigStore);

impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Settings")
    }
}

impl Settings {
    /// Creates the store if there is none in `path`.
    pub fn open(path: impl AsRef<Path>, key_file: impl AsRef<Path>) -> anyhow::Result<Self> {
        let path = path.as_ref();
        ConfigStore::open_with_secrets(path, key_file, SHAPES)
            .map(Self)
            .map_err(|e| anyhow::anyhow!("{PATH} {}: {e}", path.display()))
    }

    /// The store the variables name; `None` if they name none.
    fn from_env(env: &impl Fn(&str) -> Option<String>) -> anyhow::Result<Option<Self>> {
        match (value(env, PATH), value(env, KEY_FILE)) {
            (None, None) => Ok(None),
            (Some(path), Some(key)) => Self::open(path, key).map(Some),
            _ => anyhow::bail!(
                "{PATH} and {KEY_FILE} must be set together: the key is a file of 32 random bytes that only this program can read (umask 077; head -c 32 /dev/urandom > FILE)"
            ),
        }
    }

    pub(crate) fn with_graph<R>(
        &self,
        f: impl FnOnce(&ConfigGraph) -> Result<R, ConfigGraphError>,
    ) -> Result<R, String> {
        let validator = VALIDATOR.as_ref().map_err(Clone::clone)?;
        let graph = ConfigGraph::with_validator(&self.0, validator.declarations(), validator);
        f(&graph).map_err(|e| e.to_string())
    }

    pub fn read(&self) -> anyhow::Result<Values> {
        let stored = self
            .with_graph(|graph| graph.get_declared_connector(Scope::Installation, KIND, None))
            .map_err(anyhow::Error::msg)?
            .unwrap_or_default();
        let names = NAMES.into_iter();
        Ok(names
            .filter_map(|name| Some((name, stored.get(&field(name))?.clone())))
            .collect())
    }

    /// Sets each value of `changes`, or removes it if it is empty, all at once.
    /// What they lead to must be a [`Config`] that can start.
    pub fn change(&self, changes: &Values) -> anyhow::Result<()> {
        let old = self.read()?;
        let mut new = old.clone();
        new.extend(changes.iter().map(|(name, v)| (*name, v.clone())));
        new.retain(|_, value| !value.is_empty());
        let config = Config::from_lookup(|name| new.get(name).cloned())?;
        if let Some(dcp) = config.dcp {
            Dcp::new(dcp)?;
        }
        // Else a new address would be sent the secret of the old one.
        anyhow::ensure!(
            old.get(STS_URL) == new.get(STS_URL)
                || !new.contains_key(STS_SECRET)
                || changes.contains_key(STS_SECRET),
            "{STS_URL} changes, and {STS_SECRET} would be sent there: give the secret again with it"
        );
        let patch = changes
            .iter()
            .map(|(name, v)| (field(name), Some(v.clone()).filter(|v| !v.is_empty())))
            .collect();
        let bindings = [SecretBinding {
            secret: field(STS_SECRET),
            sends_to: vec![field(STS_URL)],
        }];
        self.with_graph(|graph| {
            graph.set_declared_connector(Scope::Installation, KIND, None, &patch, &[], &bindings)
        })
        .map_err(anyhow::Error::msg)
    }

    /// Whether credentials callers may do without are kept here.
    #[cfg(not(feature = "optional-credentials"))]
    pub(crate) fn has_optional_credentials(&self) -> anyhow::Result<bool> {
        self.with_graph(|graph| {
            graph.list_declared_connector_labels(Scope::Installation, OPTIONAL_CREDENTIAL)
        })
        .map(|types| !types.is_empty())
        .map_err(anyhow::Error::msg)
    }
}

/// What the variable `name` is set to, if it is to something.
fn value(env: &impl Fn(&str) -> Option<String>, name: &str) -> Option<String> {
    let value = env(name)?.trim().to_string();
    (!value.is_empty()).then_some(value)
}

/// `DCP_STS_URL` is `dcpStsUrl` in the store.
fn field(name: &str) -> String {
    let mut words = name.split('_').map(str::to_lowercase);
    let mut field = words.next().unwrap_or_default();
    for word in words {
        field.push_str(&word[..1].to_uppercase());
        field.push_str(&word[1..]);
    }
    field
}

/// The configuration to start with. Without a store, the default one.
///
/// A setting given as a variable is an error unless the store has the same: to
/// ignore it could mean to run without authentication.
pub fn load(env: impl Fn(&str) -> Option<String>) -> anyhow::Result<Config> {
    anyhow::ensure!(
        value(&env, "DCP_KEY_FILE").is_none(),
        "DCP_KEY_FILE is no longer used: the participant's identity hub holds its key. Set DCP_DID to the hub's DID, and DCP_STS_URL, DCP_STS_CLIENT_ID and DCP_STS_CLIENT_SECRET to its token service"
    );
    let given = NAMES.iter().filter_map(|n| Some((*n, value(&env, n)?)));
    let given: Values = given.collect();
    let import = "`ds-control-plane-rs config import` keeps the settings it is given as variables";
    let Some(settings) = Settings::from_env(&env)? else {
        anyhow::ensure!(
            given.is_empty(),
            "settings are not read from variables any more ({}). Set {PATH} and {KEY_FILE}: {import}",
            names(given.keys())
        );
        tracing::warn!("{PATH} is not set: starting with the default settings, nothing is kept");
        return Ok(Config::default());
    };
    let kept = settings.read()?;
    // A wrong path, say. The defaults have no authentication.
    anyhow::ensure!(!kept.is_empty(), "{PATH} has no settings: {import}");
    let same = |(name, value): &(&&str, &String)| kept.get(**name) == Some(*value);
    let (same, other): (Vec<_>, Vec<_>) = given.iter().partition(same);
    anyhow::ensure!(
        other.is_empty(),
        "{} set as variables, but not to what {PATH} has, which is what counts. Remove them; {import}",
        names(other.iter().map(|(name, _)| *name))
    );
    if !same.is_empty() {
        let same = names(same.iter().map(|(name, _)| *name));
        tracing::warn!("no longer needed as variables, as {PATH} has them: {same}");
    }
    let mut config = Config::from_lookup(|name| kept.get(name).cloned())?;
    config.settings = Some(settings);
    Ok(config)
}

fn names<'a>(names: impl Iterator<Item = &'a &'static str>) -> String {
    names.copied().collect::<Vec<_>>().join(", ")
}

/// Keeps the settings given as variables, removes those given empty, and leaves
/// the others as they are. Returns the names of those given.
pub fn import(env: impl Fn(&str) -> Option<String>) -> anyhow::Result<Vec<&'static str>> {
    let given = NAMES.iter().filter_map(|n| Some((*n, env(n)?)));
    let given: Values = given.map(|(n, v)| (n, v.trim().to_string())).collect();
    anyhow::ensure!(
        !given.is_empty(),
        "no setting is given as a variable: {}",
        names(NAMES.iter())
    );
    stored(env)?.change(&given)?;
    Ok(given.into_keys().collect())
}

/// The settings kept, one `NAME=value` a line, without the secrets.
pub fn show(env: impl Fn(&str) -> Option<String>) -> anyhow::Result<String> {
    let kept = stored(env)?.read()?;
    let line = |(name, value): (&'static str, String)| match SECRETS.contains(&name) {
        true => format!("{name} is set (secret)\n"),
        false => format!("{name}={value}\n"),
    };
    Ok(kept.into_iter().map(line).collect())
}

fn stored(env: impl Fn(&str) -> Option<String>) -> anyhow::Result<Settings> {
    Settings::from_env(&env)?.ok_or_else(|| anyhow::anyhow!("set {PATH} and {KEY_FILE}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Env(tempfile::TempDir, BTreeMap<String, String>);

    impl Env {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let key = dir.path().join("key");
            std::fs::write(&key, [7; 32]).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            let store = dir.path().join("config");
            let at = |p: &Path| p.to_str().unwrap().to_string();
            let vars = [(PATH, at(&store)), (KEY_FILE, at(&key))];
            let vars = vars.map(|(name, value)| (name.to_string(), value));
            Self(dir, vars.into())
        }
        fn with(&self, more: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
            let mut vars = self.1.clone();
            vars.extend(more.iter().map(|(k, v)| (k.to_string(), v.to_string())));
            move |name| vars.get(name).cloned()
        }
    }

    const DCP: [(&str, &str); 4] = [
        ("DCP_DID", "did:web:cp.example"),
        ("DCP_STS_URL", "https://hub.example/sts/token"),
        ("DCP_STS_CLIENT_ID", "cp"),
        ("DCP_STS_CLIENT_SECRET", "s3cret-of-the-hub"),
    ];

    fn error<T>(result: anyhow::Result<T>) -> String {
        result.err().expect("no error").to_string()
    }

    /// Else a secret would be stored in clear, or a setting not at all.
    #[test]
    fn the_declaration_has_every_setting_and_says_which_are_secret() {
        let declared = include_str!("settings.ttl");
        for name in NAMES {
            let start = format!("cp:{} ; sh:name \"{name}\" ;", field(name));
            let at = declared.find(&start).unwrap_or_else(|| panic!("{name}"));
            let property = declared[at..].split(']').next().unwrap();
            let secret = property.contains("contreforts:secret true");
            assert_eq!(secret, SECRETS.contains(&name), "{name}");
        }
        assert_eq!(declared.matches("sh:path").count(), NAMES.len());
    }

    #[test]
    fn every_setting_is_kept_and_used() {
        let env = Env::new();
        let graph = env.0.path().join("graph");
        let mut all = DCP.to_vec();
        all.extend([
            ("PORT", "9999"),
            ("AGENT_ID", "urn:me"),
            ("BASE_URL", "https://cp.example"),
            ("DSP_PATH", "/dsp"),
            ("GRAPH_STORE_PATH", graph.to_str().unwrap()),
            ("OFFER_TERMS_CHECKED_LATER", "purpose"),
            (
                "DCP_PRESENTED_SCOPES",
                "org.eclipse.dspace.dcp.vc.type:P:read",
            ),
            ("DCP_TRUSTED_ISSUERS", "did:web:i"),
            (
                "DCP_REQUIRED_SCOPES",
                "org.eclipse.dspace.dcp.vc.type:R:read",
            ),
            ("DCP_ALLOWED_HOSTS", "h.example"),
            ("DCP_INSECURE_HTTP", "true"),
            ("SIGNALING_BIND", "127.0.0.1:1"),
            ("SIGNALING_TOKEN", "signaling-token"),
            ("SIGNALING_DATASPACE_CONTEXT", "c"),
            ("SIGNALING_INSECURE_HTTP", "true"),
            ("MANAGEMENT_BIND", "127.0.0.1:2"),
            ("MANAGEMENT_TOKEN", "management-token"),
        ]);
        assert_eq!(all.len(), NAMES.len());
        assert_eq!(import(env.with(&all)).unwrap().len(), NAMES.len());

        let config = load(env.with(&[])).unwrap();
        assert_eq!((config.port, config.agent_id.as_str()), (9999, "urn:me"));
        assert_eq!(config.dsp_base_url(), "https://cp.example/dsp");
        assert_eq!(config.store_path.as_deref(), Some(graph.as_path()));
        let later = crate::offers::CheckedLater::parse("purpose").unwrap();
        assert_eq!(config.checked_later, later);
        let dcp = config.dcp.as_ref().unwrap();
        assert_eq!(dcp.sts.client_secret, "s3cret-of-the-hub");
        assert_eq!(
            dcp.presented_scopes,
            ["org.eclipse.dspace.dcp.vc.type:P:read"]
        );
        assert_eq!(
            dcp.required_scopes,
            ["org.eclipse.dspace.dcp.vc.type:R:read"]
        );
        assert_eq!(
            (
                dcp.trusted_issuers[0].as_str(),
                dcp.allowed_hosts[0].as_str()
            ),
            ("did:web:i", "h.example")
        );
        assert!(dcp.insecure_http);
        let signaling = config.signaling.as_ref().unwrap();
        assert_eq!(
            (
                signaling.token.as_str(),
                signaling.dataspace_context.as_str()
            ),
            ("signaling-token", "c")
        );
        assert!(signaling.insecure_http);
        assert_eq!(
            config.management.as_ref().unwrap().token,
            "management-token"
        );
        drop(config);

        let shown = show(env.with(&[])).unwrap();
        assert!(shown.contains("PORT=9999\n") && shown.contains("DCP_STS_CLIENT_SECRET is set"));
        for secret in ["s3cret-of-the-hub", "signaling-token", "management-token"] {
            assert!(!shown.contains(secret), "{shown}");
        }
    }

    #[test]
    fn an_import_changes_only_what_it_is_given() {
        let env = Env::new();
        import(env.with(&DCP)).unwrap();
        import(env.with(&[("PORT", "1"), ("AGENT_ID", "a")])).unwrap();
        import(env.with(&[("PORT", " 2 "), ("AGENT_ID", "")])).unwrap();
        let config = load(env.with(&[])).unwrap();
        assert_eq!((config.port, config.dcp.is_some()), (2, true));
        assert_eq!(config.agent_id, Config::default().agent_id);
    }

    #[test]
    fn what_could_not_start_is_not_kept() {
        let env = Env::new();
        import(env.with(&DCP)).unwrap();
        for (name, value) in [
            ("PORT", "many"),
            ("DCP_DID", ""),
            ("DCP_STS_CLIENT_SECRET", ""),
            ("DCP_REQUIRED_SCOPES", "Membership"),
            ("MANAGEMENT_BIND", "127.0.0.1:1"),
            ("OFFER_TERMS_CHECKED_LATER", "dateTime"),
        ] {
            assert!(
                import(env.with(&[(name, value)])).is_err(),
                "{name}={value}"
            );
        }
        assert!(error(import(env.with(&[]))).contains("no setting"));
        assert!(load(env.with(&[])).unwrap().dcp.is_some());
    }

    #[test]
    fn a_secret_does_not_follow_its_destination() {
        let env = Env::new();
        import(env.with(&DCP)).unwrap();
        let elsewhere = ("DCP_STS_URL", "https://other.example/token");
        let refused = error(import(env.with(&[elsewhere])));
        assert!(refused.contains("give the secret again"), "{refused}");
        import(env.with(&[elsewhere, ("DCP_STS_CLIENT_SECRET", "s3cret-of-the-hub")])).unwrap();
        // The same address isn't a change.
        import(env.with(&[elsewhere])).unwrap();
    }

    #[test]
    fn a_variable_that_would_be_ignored_stops_the_start() {
        let env = Env::new();
        let none = |vars: &[(&str, &str)]| {
            let (name, value) = vars.first().copied().unwrap_or(("RUST_LOG", "info"));
            let (name, value) = (name.to_string(), value.to_string());
            load(move |n| (n == name).then(|| value.clone()))
        };
        assert!(none(&[]).unwrap().settings.is_none());
        assert!(none(&[("SIGNALING_TOKEN", "")]).is_ok());
        assert!(error(none(&[DCP[0]])).contains("DCP_DID"));
        assert!(error(none(&[(PATH, "/nowhere")])).contains(KEY_FILE));
        assert!(error(none(&[("DCP_KEY_FILE", "/k")])).contains("no longer used"));

        assert!(error(load(env.with(&[]))).contains("has no settings"));
        import(env.with(&[
            ("PORT", "1"),
            ("MANAGEMENT_BIND", "127.0.0.1:1"),
            ("MANAGEMENT_TOKEN", "t0ken"),
        ]))
        .unwrap();
        assert!(load(env.with(&[("PORT", "1")])).is_ok());
        let refused = error(load(env.with(&[
            ("PORT", "1"),
            ("MANAGEMENT_TOKEN", "0ther"),
            DCP[0],
        ])));
        assert!(
            refused.starts_with("DCP_DID, MANAGEMENT_TOKEN set"),
            "{refused}"
        );
        assert!(!refused.contains("t0ken") && !refused.contains("0ther"));
    }

    /// A setting this build would ignore must not look as if it applied.
    #[cfg(not(feature = "optional-credentials"))]
    #[test]
    fn a_build_without_optional_credentials_refuses_to_ignore_them() {
        let env = Env::new();
        import(env.with(&[("PORT", "1")])).unwrap();
        let config = load(env.with(&[])).unwrap();
        let settings = config.settings.clone().unwrap();
        crate::state::AppState::open(config.clone()).unwrap();
        let ty = BTreeMap::from([("label".to_string(), Some("Auditor".to_string()))]);
        settings
            .with_graph(|graph| {
                let kind = OPTIONAL_CREDENTIAL;
                graph.set_declared_connector(
                    Scope::Installation,
                    kind,
                    Some("Auditor"),
                    &ty,
                    &[],
                    &[],
                )
            })
            .unwrap();
        let refused = error(crate::state::AppState::open(config));
        assert!(refused.contains("optional-credentials"), "{refused}");
    }
}
