//! Access policies: who sees a dataset of the catalog. Each is a node of the
//! settings graph named by its own id, and a dataset points at one with
//! `dscp:accessPolicy`. Neither is ever part of a [`Dataset`], so neither
//! can be published with it. What a policy means is the caller's business.
//!
//! [`Dataset`]: control_plane_core::catalog::Dataset

use contreforts_oxdb::model::{NamedNode, NamedOrBlankNode, Term};
use control_plane_core::common::Offer;

use crate::policy::{read_offer, write_offer};
use crate::settings::{check_kind, settings_graph};
use crate::store::{ControlPlaneGraph, GraphError, Reader, Writer, lookup_iri, readable};
use crate::vocab::{dcat, dscp, odrl};

fn read_access_policy(r: &Reader<'_>, node: &NamedNode) -> Result<Offer, GraphError> {
    let policies = r.ordered_children(node.as_ref().into(), &odrl("hasPolicy"))?;
    match policies.as_slice() {
        [policy] => read_offer(r, policy.as_ref()),
        _ => Err(GraphError::Missing {
            node: node.to_string(),
            property: odrl("hasPolicy"),
        }),
    }
}

impl ControlPlaneGraph {
    /// Stores the access policy `policy.id`, replacing the one of that id.
    pub fn put_access_policy(&self, policy: &Offer) -> Result<(), GraphError> {
        let _guard = self.write_guard();
        let graph = settings_graph();
        let node = NamedNode::new(&policy.id)?;
        check_kind(&self.reader(&graph), &node, &dscp("AccessPolicy"))?;
        let mut w = Writer::new(&graph);
        w.add_type(node.clone(), dscp("AccessPolicy"));
        write_offer(&mut w, node.clone(), odrl("hasPolicy"), 0, policy);
        self.replace(&graph, &node, w.quads)
    }

    pub fn access_policy(&self, id: &str) -> Result<Option<Offer>, GraphError> {
        let _guard = self.read_guard();
        let graph = settings_graph();
        match self.access_policy_node(id)? {
            Some(node) => read_access_policy(&self.reader(&graph), &node).map(Some),
            None => Ok(None),
        }
    }

    /// Every readable access policy, sorted by id.
    pub fn access_policies(&self) -> Result<Vec<Offer>, GraphError> {
        let _guard = self.read_guard();
        let graph = settings_graph();
        let r = self.reader(&graph);
        let mut nodes: Vec<NamedNode> = r
            .instances(&dscp("AccessPolicy"))?
            .into_iter()
            .filter_map(|n| match n {
                NamedOrBlankNode::NamedNode(n) => Some(n),
                NamedOrBlankNode::BlankNode(_) => None,
            })
            .collect();
        nodes.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        readable("access policy", &nodes, |n| read_access_policy(&r, n))
    }

    /// The number of access policies, without reading them.
    pub fn access_policy_count(&self) -> Result<usize, GraphError> {
        self.count(&settings_graph(), &dscp("AccessPolicy"))
    }

    /// Removes the access policy `id`; the datasets that point at it keep
    /// doing so. Returns whether it existed.
    pub fn remove_access_policy(&self, id: &str) -> Result<bool, GraphError> {
        let _guard = self.write_guard();
        match self.access_policy_node(id)? {
            Some(node) => self
                .replace(&settings_graph(), &node, Vec::new())
                .map(|()| true),
            None => Ok(false),
        }
    }

    /// Makes `policy` the access policy of `dataset`, or leaves it with none.
    /// Returns whether both exist; `false` writes nothing.
    pub fn set_dataset_access_policy(
        &self,
        dataset: &str,
        policy: Option<&str>,
    ) -> Result<bool, GraphError> {
        let _guard = self.write_guard();
        let graph = settings_graph();
        let policy = match policy {
            Some(id) => match self.access_policy_node(id)? {
                Some(node) => Some(node),
                None => return Ok(false),
            },
            None => None,
        };
        let Some(node) = self.typed_node(dataset, &dcat("Dataset"))? else {
            return Ok(false);
        };
        let mut w = Writer::new(&graph);
        w.quads = self.tree(&graph, node.as_ref().into())?;
        let link = dscp("accessPolicy");
        w.quads.retain(|q| q.predicate.as_str() != link);
        if let Some(policy) = policy {
            w.add(node.clone(), link, policy);
        }
        self.replace(&graph, &node, w.quads).map(|()| true)
    }

    /// The id of `dataset`'s access policy, whether that one exists or not.
    pub fn dataset_access_policy(&self, dataset: &str) -> Result<Option<String>, GraphError> {
        let _guard = self.read_guard();
        let Some(node) = self.typed_node(dataset, &dcat("Dataset"))? else {
            return Ok(None);
        };
        let graph = settings_graph();
        let links = self
            .reader(&graph)
            .objects(node.as_ref().into(), &dscp("accessPolicy"))?;
        match links.as_slice() {
            [] => Ok(None),
            [Term::NamedNode(policy)] => Ok(Some(policy.as_str().to_string())),
            _ => Err(GraphError::Conflict {
                node: dataset.to_string(),
                kind: dcat("Dataset"),
                reason: "it must have one access policy".to_string(),
            }),
        }
    }

    fn access_policy_node(&self, id: &str) -> Result<Option<NamedNode>, GraphError> {
        self.typed_node(id, &dscp("AccessPolicy"))
    }

    /// The node `id` of the settings graph if it is a `class`. The caller
    /// holds a lock.
    fn typed_node(&self, id: &str, class: &str) -> Result<Option<NamedNode>, GraphError> {
        let Some(node) = lookup_iri(id) else {
            return Ok(None);
        };
        let graph = settings_graph();
        let found = self.reader(&graph).has_type(node.as_ref().into(), class)?;
        Ok(found.then_some(node))
    }
}
