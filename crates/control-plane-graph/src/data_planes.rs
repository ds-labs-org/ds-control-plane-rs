//! The data planes registered with this connector, in the settings graph.

use chrono::Utc;
use contreforts_oxdb::model::{Literal, NamedNode, NamedOrBlankNodeRef, Term};

use crate::runtime::{has_open_flow_on, runtime_graph};
use crate::store::{ControlPlaneGraph, GraphError, Reader, Writer, iri, readable};
use crate::vocab::{SETTINGS_GRAPH, dcterms, dscp};

/// A registered data plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataPlane {
    pub id: String,
    /// Base URL of its signaling API, no trailing slash.
    pub endpoint: String,
    /// The transfer profiles (DSP `format`s) it serves.
    pub profiles: Vec<String>,
}

/// What [`ControlPlaneGraph::delete_data_plane`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deletion {
    Deleted,
    NotFound,
    /// It still runs data flows, which could no longer be ended.
    InUse,
}

fn settings_graph() -> NamedNode {
    iri(SETTINGS_GRAPH.to_string())
}

/// The node of the data plane `id`, which is any string.
fn node(id: &str) -> NamedNode {
    let hex: String = id.bytes().map(|b| format!("{b:02x}")).collect();
    iri(format!("urn:ds-control-plane-rs:dataplane:{hex}"))
}

fn read(r: &Reader<'_>, node: &NamedNode) -> Result<DataPlane, GraphError> {
    let s: NamedOrBlankNodeRef<'_> = node.as_ref().into();
    let mut profiles: Vec<String> = r
        .objects(s, &dscp("profile"))?
        .into_iter()
        .filter_map(|o| match o {
            Term::Literal(l) => Some(l.value().to_string()),
            _ => None,
        })
        .collect();
    profiles.sort();
    Ok(DataPlane {
        id: r.str(s, &dscp("dataplaneId"))?,
        endpoint: r.str(s, &dscp("signalingEndpoint"))?,
        profiles,
    })
}

impl ControlPlaneGraph {
    /// Registers `plane`, replacing any registration with the same id.
    pub fn put_data_plane(&self, plane: &DataPlane) -> Result<(), GraphError> {
        let _guard = self.write_guard();
        let graph = settings_graph();
        let node = node(&plane.id);
        let mut w = Writer::new(&graph);
        w.add_type(node.clone(), dscp("DataPlane"));
        w.add_str(node.clone(), dscp("dataplaneId"), &plane.id);
        w.add_str(node.clone(), dscp("signalingEndpoint"), &plane.endpoint);
        for profile in &plane.profiles {
            w.add(
                node.clone(),
                dscp("profile"),
                Literal::new_simple_literal(profile),
            );
        }
        w.add_date_time(node.clone(), dcterms("modified"), Utc::now());
        self.replace(&graph, &node, w.quads)
    }

    /// The data plane registered as `id`.
    pub fn data_plane(&self, id: &str) -> Result<Option<DataPlane>, GraphError> {
        let _guard = self.read_guard();
        let graph = settings_graph();
        let r = self.reader(&graph);
        let node = node(id);
        if !r.has_type(node.as_ref().into(), &dscp("DataPlane"))? {
            return Ok(None);
        }
        read(&r, &node).map(Some)
    }

    /// The data plane that serves `profile`: the first by id if several do.
    pub fn data_plane_for(&self, profile: &str) -> Result<Option<DataPlane>, GraphError> {
        let _guard = self.read_guard();
        let graph = settings_graph();
        let r = self.reader(&graph);
        let mut nodes = crate::runtime::named(r.instances(&dscp("DataPlane"))?);
        nodes.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        Ok(readable("data plane", &nodes, |n| read(&r, n))?
            .into_iter()
            .find(|p| p.profiles.iter().any(|p| p == profile)))
    }

    /// Removes the registration `id`, unless a data flow still runs on it.
    pub fn delete_data_plane(&self, id: &str) -> Result<Deletion, GraphError> {
        let _guard = self.write_guard();
        let graph = settings_graph();
        let node = node(id);
        if !self
            .reader(&graph)
            .has_type(node.as_ref().into(), &dscp("DataPlane"))?
        {
            return Ok(Deletion::NotFound);
        }
        if has_open_flow_on(&self.reader(&runtime_graph()), id)? {
            return Ok(Deletion::InUse);
        }
        self.replace(&graph, &node, Vec::new())?;
        Ok(Deletion::Deleted)
    }
}
