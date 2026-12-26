//! The credentials callers are asked for but may do without: the feature
//! `optional-credentials`.
//!
//! An access policy can only test the credentials a caller was asked for.
//! Those of `DCP_REQUIRED_SCOPES` are asked of everyone, who is refused
//! without them; these are asked where an access policy applies, and one that
//! is missing or no good only counts as not there.
//!
//! The list is a setting, changed through the management API while the
//! connector runs. `contreforts-config` keeps it, one entry per credential
//! type, as a setting of the installation: a connector has no companies.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex, RwLock};

use contreforts_config::{
    ConfigGraph, ConfigStore, Scope, all_connector_kinds, register_connector_kind,
};
use contreforts_declaration::ConnectorValidator;

const KIND: &str = "ds-optional-credential";
const CLASS: &str = "OptionalCredential";
const SHAPES: &str = include_str!("optional_credentials.ttl");

static VALIDATOR: LazyLock<Result<ConnectorValidator, String>> = LazyLock::new(|| {
    register_connector_kind(KIND, CLASS, false).map_err(|e| e.to_string())?;
    ConnectorValidator::new(SHAPES, &all_connector_kinds()).map_err(|e| e.to_string())
});

/// The longest list. EDC's hub refuses a query of more than 100 scopes, by
/// default, and with it the caller.
const MAX_TYPES: usize = 50;

/// Why the list was not changed.
#[derive(Debug, thiserror::Error)]
pub enum SetError {
    #[error("{0}")]
    Invalid(String),
    #[error("there is nowhere to keep it: set CONFIG_STORE_PATH")]
    NoStore,
    #[error("{0}")]
    Store(String),
}

pub struct OptionalCredentials {
    store: Option<Mutex<ConfigStore>>,
    /// What `store` holds, sorted.
    types: RwLock<Arc<[String]>>,
}

impl OptionalCredentials {
    /// Reads the list kept in `path`; empty, and unchangeable, without one.
    /// One of the `required` types in it is an error.
    pub fn open(path: Option<&Path>, required: &[String]) -> anyhow::Result<Self> {
        let Some(path) = path else {
            return Ok(Self {
                store: None,
                types: RwLock::default(),
            });
        };
        let store = ConfigStore::open(path)
            .map_err(|e| anyhow::anyhow!("CONFIG_STORE_PATH {}: {e}", path.display()))?;
        let types = with_graph(&store, stored).map_err(anyhow::Error::msg)?;
        if let Some(both) = types.iter().find(|ty| required.contains(ty)) {
            anyhow::bail!(
                "'{both}' is both a required credential (DCP_REQUIRED_SCOPES) and an optional one (in CONFIG_STORE_PATH): take it off one of the lists"
            );
        }
        tracing::info!(?types, "optional credentials");
        if types.len() > MAX_TYPES {
            tracing::warn!(
                "{} optional credential types are kept, more than {MAX_TYPES}: callers' hubs may refuse to be asked for that many",
                types.len()
            );
        }
        Ok(Self {
            store: Some(Mutex::new(store)),
            types: RwLock::new(types.into()),
        })
    }

    pub fn types(&self) -> Arc<[String]> {
        self.types.read().expect("types lock poisoned").clone()
    }

    /// Replaces the list and returns it as kept. Blocks on the disk.
    pub fn set(
        &self,
        mut types: Vec<String>,
        required: &[String],
    ) -> Result<Arc<[String]>, SetError> {
        for ty in &types {
            check(ty, required).map_err(SetError::Invalid)?;
        }
        types.sort();
        types.dedup();
        if types.len() > MAX_TYPES {
            return Err(SetError::Invalid(format!(
                "{} types: at most {MAX_TYPES}, as callers' hubs refuse to be asked for too many",
                types.len()
            )));
        }
        let store = self.store.as_ref().ok_or(SetError::NoStore)?;
        // Held to the end, so that two changes don't mix.
        let store = store.lock().expect("configuration store lock poisoned");
        let written = with_graph(&store, |graph| replace(graph, &types));
        // Even after a failure: some entries may have changed.
        let kept = with_graph(&store, stored).map_err(SetError::Store)?;
        let kept: Arc<[String]> = kept.into();
        *self.types.write().expect("types lock poisoned") = kept.clone();
        written.map_err(SetError::Store)?;
        Ok(kept)
    }
}

fn check(ty: &str, required: &[String]) -> Result<(), String> {
    // What a scope and an access policy can name.
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    if ty.is_empty() || !ty.chars().all(plain) {
        return Err(format!(
            "'{ty}' is not a credential type: letters, digits, '-', '_' and '.' only"
        ));
    }
    if ty == "VerifiableCredential" {
        return Err("every credential is a VerifiableCredential: name a type".to_string());
    }
    if required.iter().any(|r| r == ty) {
        return Err(format!("'{ty}' is already required (DCP_REQUIRED_SCOPES)"));
    }
    Ok(())
}

fn with_graph<R>(
    store: &ConfigStore,
    f: impl FnOnce(&ConfigGraph) -> Result<R, String>,
) -> Result<R, String> {
    let validator = VALIDATOR.as_ref().map_err(Clone::clone)?;
    f(&ConfigGraph::with_validator(
        store,
        validator.declarations(),
        validator,
    ))
}

fn stored(graph: &ConfigGraph) -> Result<Vec<String>, String> {
    let mut types = graph
        .list_declared_connector_labels(Scope::Installation, KIND)
        .map_err(|e| e.to_string())?;
    types.sort();
    Ok(types)
}

/// One write of a change.
#[derive(Debug, PartialEq)]
enum Step<'a> {
    Add(&'a str),
    Remove(&'a str),
}

/// The writes that make `old` into `new`. Adds before it removes, so that cut
/// short it leaves more asked, not less, unless that would keep more than
/// [`MAX_TYPES`] on the way.
fn steps<'a>(old: &'a [String], new: &'a [String]) -> Vec<Step<'a>> {
    let added = new.iter().filter(|ty| !old.contains(ty));
    let removed = old.iter().filter(|ty| !new.contains(ty));
    let mut added: Vec<Step> = added.map(|ty| Step::Add(ty)).collect();
    let mut removed: Vec<Step> = removed.map(|ty| Step::Remove(ty)).collect();
    if old.len() + added.len() > MAX_TYPES {
        removed.append(&mut added);
        return removed;
    }
    added.append(&mut removed);
    added
}

fn replace(graph: &ConfigGraph, types: &[String]) -> Result<(), String> {
    let old = stored(graph)?;
    for step in steps(&old, types) {
        match step {
            Step::Add(ty) => {
                let values = BTreeMap::from([("label".to_string(), Some(ty.to_string()))]);
                graph
                    .set_declared_connector(Scope::Installation, KIND, Some(ty), &values, &[], &[])
                    .map_err(|e| e.to_string())?;
            }
            Step::Remove(ty) => graph
                .remove_connector(Scope::Installation, KIND, Some(ty))
                .map(drop)
                .map_err(|e| e.to_string())?,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A change cut short leaves what was written so far.
    #[test]
    fn no_change_keeps_more_than_the_limit_on_the_way() {
        let named = |prefix: &str, n: usize| -> Vec<String> {
            (0..n).map(|i| format!("{prefix}{i}")).collect()
        };
        for (old, new) in [(50, 50), (30, 40), (60, 5)] {
            let (old, new) = (named("Old", old), named("New", new));
            let mut kept = old.len();
            for step in steps(&old, &new) {
                match step {
                    Step::Add(_) => kept += 1,
                    Step::Remove(_) => kept -= 1,
                }
                let adding = matches!(step, Step::Add(_));
                assert!(!adding || kept <= MAX_TYPES, "{kept} kept: {step:?}");
            }
            assert_eq!(kept, new.len());
        }
    }
}
