//! The runtime graph's records of the Consumer role: the negotiations and
//! transfers this connector asked other participants for.
//!
//! Each record's node is its own `consumerPid` IRI, typed
//! `dscp:ConsumerNegotiation`/`dscp:ConsumerTransfer`, never the
//! `dspace:ContractNegotiation`/`dspace:TransferProcess` of the Provider
//! role. That difference is what keeps an agreement another participant
//! granted to this connector from granting anyone a transfer *from* it:
//! [`ControlPlaneGraph::agreement`] only follows the Provider's type.

use chrono::Utc;
use contreforts_oxdb::model::{NamedNode, NamedOrBlankNodeRef, Quad};
use control_plane_core::consumer::{ConsumerNegotiation, ConsumerTransfer};
use control_plane_core::negotiation::NegotiationState;

use crate::policy::{read_agreement, read_offer, write_agreement, write_offer};
use crate::runtime::{
    MAX_NEGOTIATIONS, MAX_TRANSFERS, has_open_flow, named, progress_name, read_flow, read_state,
    runtime_graph, state_iri,
};
use crate::store::{ControlPlaneGraph, GraphError, Reader, Writer, readable};
use crate::vocab::{dcterms, dscp, dspace, odrl};

fn negotiation_class() -> String {
    dscp("ConsumerNegotiation")
}

fn transfer_class() -> String {
    dscp("ConsumerTransfer")
}

fn write_negotiation(n: &ConsumerNegotiation) -> Result<(NamedNode, Vec<Quad>), GraphError> {
    let node = NamedNode::new(&n.consumer_pid)?;
    let mut w = Writer::new(&runtime_graph());
    w.add_type(node.clone(), negotiation_class());
    w.add_str(node.clone(), dspace("consumerPid"), &n.consumer_pid);
    w.add_opt_str(
        node.clone(),
        dspace("providerPid"),
        n.provider_pid.as_deref(),
    );
    w.add_str(node.clone(), dscp("providerId"), &n.provider_id);
    w.add_str(node.clone(), dscp("providerAddress"), &n.provider_address);
    w.add(node.clone(), dspace("state"), state_iri(n.state));
    w.add_str(
        node.clone(),
        dscp("autoVerify"),
        if n.auto_verify { "true" } else { "false" },
    );
    w.add_opt_str(node.clone(), dscp("error"), n.error.as_deref());
    write_offer(&mut w, node.clone(), dspace("offer"), 0, &n.offer);
    if let Some(offer) = &n.counter_offer {
        write_offer(&mut w, node.clone(), dscp("counterOffer"), 0, offer);
    }
    w.add_opt_str(
        node.clone(),
        dscp("offerMessage"),
        n.offer_message.as_deref(),
    );
    if let Some(agreement) = &n.agreement {
        write_agreement(&mut w, node.clone(), dspace("agreement"), agreement);
    }
    w.add_date_time(node.clone(), dcterms("modified"), Utc::now());
    Ok((node, w.quads))
}

fn read_negotiation(r: &Reader<'_>, node: &NamedNode) -> Result<ConsumerNegotiation, GraphError> {
    let s: NamedOrBlankNodeRef<'_> = node.as_ref().into();
    let offer = |predicate: String| match r.ordered_children(s, &predicate)?.first() {
        Some(o) => read_offer(r, o.as_ref()).map(Some),
        None => Ok(None),
    };
    Ok(ConsumerNegotiation {
        consumer_pid: r.str(s, &dspace("consumerPid"))?,
        provider_pid: r.opt_str(s, &dspace("providerPid"))?,
        provider_id: r.str(s, &dscp("providerId"))?,
        provider_address: r.str(s, &dscp("providerAddress"))?,
        state: read_state(r, s)?,
        offer: offer(dspace("offer"))?.ok_or_else(|| GraphError::Missing {
            node: node.to_string(),
            property: dspace("offer"),
        })?,
        counter_offer: offer(dscp("counterOffer"))?,
        offer_message: r.opt_str(s, &dscp("offerMessage"))?,
        agreement: match r.ordered_children(s, &dspace("agreement"))?.first() {
            Some(a) => Some(read_agreement(r, a.as_ref())?),
            None => None,
        },
        auto_verify: r.str(s, &dscp("autoVerify"))? == "true",
        error: r.opt_str(s, &dscp("error"))?,
    })
}

fn write_transfer(t: &ConsumerTransfer) -> Result<(NamedNode, Vec<Quad>), GraphError> {
    let node = NamedNode::new(&t.consumer_pid)?;
    let mut w = Writer::new(&runtime_graph());
    w.add_type(node.clone(), transfer_class());
    w.add_str(node.clone(), dspace("consumerPid"), &t.consumer_pid);
    w.add_opt_str(
        node.clone(),
        dspace("providerPid"),
        t.provider_pid.as_deref(),
    );
    w.add_str(node.clone(), dscp("providerId"), &t.provider_id);
    w.add_str(node.clone(), dscp("providerAddress"), &t.provider_address);
    w.add(node.clone(), dspace("state"), state_iri(t.state));
    w.add_str(node.clone(), dspace("agreementId"), &t.agreement_id);
    w.add_str(node.clone(), dcterms("format"), &t.format);
    w.add_str(
        node.clone(),
        dscp("push"),
        if t.push { "true" } else { "false" },
    );
    w.add_opt_str(node.clone(), dscp("error"), t.error.as_deref());
    if let Some(flow) = &t.data_flow {
        w.add_str(node.clone(), dscp("dataplaneId"), &flow.data_plane_id);
        w.add_str(
            node.clone(),
            dscp("flowProgress"),
            progress_name(flow.progress),
        );
    }
    w.add_date_time(node.clone(), dcterms("modified"), Utc::now());
    Ok((node, w.quads))
}

fn read_transfer(r: &Reader<'_>, node: &NamedNode) -> Result<ConsumerTransfer, GraphError> {
    let s: NamedOrBlankNodeRef<'_> = node.as_ref().into();
    Ok(ConsumerTransfer {
        consumer_pid: r.str(s, &dspace("consumerPid"))?,
        provider_pid: r.opt_str(s, &dspace("providerPid"))?,
        provider_id: r.str(s, &dscp("providerId"))?,
        provider_address: r.str(s, &dscp("providerAddress"))?,
        agreement_id: r.str(s, &dspace("agreementId"))?,
        format: r.str(s, &dcterms("format"))?,
        state: read_state(r, s)?,
        data_flow: read_flow(r, s)?,
        push: r.str(s, &dscp("push"))? == "true",
        error: r.opt_str(s, &dscp("error"))?,
    })
}

/// Whether losing the negotiation `node` would lose an agreement.
fn is_finalized(r: &Reader<'_>, node: NamedOrBlankNodeRef<'_>) -> bool {
    matches!(
        read_state::<NegotiationState>(r, node),
        Ok(NegotiationState::Finalized)
    )
}

impl ControlPlaneGraph {
    /// The negotiation this connector started as `consumer_pid`.
    pub fn consumer_negotiation(
        &self,
        consumer_pid: &str,
    ) -> Result<Option<ConsumerNegotiation>, GraphError> {
        let _guard = self.read_guard();
        let graph = runtime_graph();
        match self.find(consumer_pid, &negotiation_class())? {
            Some(node) => read_negotiation(&self.reader(&graph), &node).map(Some),
            None => Ok(None),
        }
    }

    /// Every readable one, by `consumerPid`.
    pub fn consumer_negotiations(&self) -> Result<Vec<ConsumerNegotiation>, GraphError> {
        let _guard = self.read_guard();
        let graph = runtime_graph();
        let r = self.reader(&graph);
        let mut nodes = named(r.instances(&negotiation_class())?);
        nodes.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        readable("consumer negotiation", &nodes, |n| read_negotiation(&r, n))
    }

    /// Stores `negotiation`, evicting the least recently modified past
    /// [`MAX_NEGOTIATIONS`] as [`Self::put_negotiation`] does.
    pub fn put_consumer_negotiation(
        &self,
        negotiation: &ConsumerNegotiation,
    ) -> Result<(), GraphError> {
        let _guard = self.write_guard();
        let (node, quads) = write_negotiation(negotiation)?;
        let graph = runtime_graph();
        self.replace(&graph, &node, quads)?;
        self.evict_oldest(
            &graph,
            &negotiation_class(),
            MAX_NEGOTIATIONS,
            node.as_ref().into(),
            is_finalized,
        )
    }

    /// As [`Self::update_negotiation`].
    pub fn update_consumer_negotiation<R, E>(
        &self,
        consumer_pid: &str,
        f: impl FnOnce(&mut ConsumerNegotiation) -> Result<R, E>,
    ) -> Result<Option<Result<R, E>>, GraphError> {
        let _guard = self.write_guard();
        let graph = runtime_graph();
        let Some(node) = self.find(consumer_pid, &negotiation_class())? else {
            return Ok(None);
        };
        let mut negotiation = read_negotiation(&self.reader(&graph), &node)?;
        let result = f(&mut negotiation);
        if result.is_ok() {
            let (node, quads) = write_negotiation(&negotiation)?;
            self.replace(&graph, &node, quads)?;
        }
        Ok(Some(result))
    }

    /// The `FINALIZED` negotiations in which a Provider granted this
    /// connector the agreement `agreement_id`; only those with
    /// `provider_id` if given. Providers choose the ids, so two of them may
    /// use the same one.
    pub fn obtained_agreement(
        &self,
        agreement_id: &str,
        provider_id: Option<&str>,
    ) -> Result<Vec<ConsumerNegotiation>, GraphError> {
        let _guard = self.read_guard();
        let graph = runtime_graph();
        let r = self.reader(&graph);
        let mut found = Vec::new();
        for policy in r.subjects_with_str(&dscp("policyId"), agreement_id)? {
            if !r.has_type(policy.as_ref(), &odrl("Agreement"))? {
                continue;
            }
            for node in named(r.subjects_linking_to(&dspace("agreement"), policy.as_ref())?) {
                let s: NamedOrBlankNodeRef<'_> = node.as_ref().into();
                if !r.has_type(s, &negotiation_class())? || !is_finalized(&r, s) {
                    continue;
                }
                let negotiation = read_negotiation(&r, &node)?;
                if provider_id.is_none_or(|id| id == negotiation.provider_id) {
                    found.push(negotiation);
                }
            }
        }
        Ok(found)
    }

    /// The transfer this connector requested as `consumer_pid`.
    pub fn consumer_transfer(
        &self,
        consumer_pid: &str,
    ) -> Result<Option<ConsumerTransfer>, GraphError> {
        let _guard = self.read_guard();
        let graph = runtime_graph();
        match self.find(consumer_pid, &transfer_class())? {
            Some(node) => read_transfer(&self.reader(&graph), &node).map(Some),
            None => Ok(None),
        }
    }

    /// Every readable one, by `consumerPid`.
    pub fn consumer_transfers(&self) -> Result<Vec<ConsumerTransfer>, GraphError> {
        let _guard = self.read_guard();
        let graph = runtime_graph();
        let r = self.reader(&graph);
        let mut nodes = named(r.instances(&transfer_class())?);
        nodes.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        readable("consumer transfer", &nodes, |n| read_transfer(&r, n))
    }

    /// Stores `transfer`, evicting past [`MAX_TRANSFERS`] as
    /// [`Self::put_transfer`] does.
    pub fn put_consumer_transfer(&self, transfer: &ConsumerTransfer) -> Result<(), GraphError> {
        let _guard = self.write_guard();
        let (node, quads) = write_transfer(transfer)?;
        let graph = runtime_graph();
        self.replace(&graph, &node, quads)?;
        self.evict_oldest(
            &graph,
            &transfer_class(),
            MAX_TRANSFERS,
            node.as_ref().into(),
            has_open_flow,
        )
    }

    /// As [`Self::update_transfer`].
    pub fn update_consumer_transfer<R, E>(
        &self,
        consumer_pid: &str,
        f: impl FnOnce(&mut ConsumerTransfer) -> Result<R, E>,
    ) -> Result<Option<Result<R, E>>, GraphError> {
        let _guard = self.write_guard();
        let graph = runtime_graph();
        let Some(node) = self.find(consumer_pid, &transfer_class())? else {
            return Ok(None);
        };
        let mut transfer = read_transfer(&self.reader(&graph), &node)?;
        let result = f(&mut transfer);
        if result.is_ok() {
            let (node, quads) = write_transfer(&transfer)?;
            self.replace(&graph, &node, quads)?;
        }
        Ok(Some(result))
    }
}
