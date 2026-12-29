//! The service behind a dataset, described as DCAT has it.
//!
//! `Dataset -> dcterms:relation -> DataService -> dcat:endpointDescription`. It isn't the
//! `accessService` of a distribution: that one is the connector, where a contract is negotiated
//! (Dataspace Protocol, "Dataset"), and several datasets share it.

use serde_json::{Value, json};

use contreforts_oxdb::io::{JsonLdProfileSet, RdfFormat, RdfParser};
use contreforts_oxdb::model::{NamedNode, NamedOrBlankNodeRef, Quad, Term};

use crate::store::{GraphError, Reader, Writer};
use crate::vocab::{DCAT, DCTERMS, FORMAL_DESCRIPTION, dcat, dcterms, rdf};

/// For a term without a vocabulary. JSON-LD drops it otherwise, and nobody would know.
const UNDEFINED: &str = "urn:undefined:";

/// The property of a dataset that holds it.
pub(crate) fn relation() -> String {
    dcterms("relation")
}

/// Adds `value`, the [`relation`] of `dataset`, or says why it can't be published.
pub(crate) fn write(w: &mut Writer, dataset: &NamedNode, value: &Value) -> Result<(), GraphError> {
    let quads = parse(dataset, value).and_then(|quads| check(dataset, &quads).map(|()| quads));
    let quads = quads.map_err(|reason| GraphError::Property {
        node: dataset.as_str().to_string(),
        property: relation(),
        reason,
    })?;
    for quad in quads {
        w.add(quad.subject, quad.predicate.into_string(), quad.object);
    }
    Ok(())
}

/// The triples that `value` stands for, whatever its spelling.
fn parse(dataset: &NamedNode, value: &Value) -> Result<Vec<Quad>, String> {
    let document = json!({
        "@context": { "dcat": DCAT, "dct": DCTERMS, "dcterms": DCTERMS, "@vocab": UNDEFINED },
        "@id": dataset.as_str(),
        (relation()): value,
    });
    let format = RdfFormat::JsonLd {
        profile: JsonLdProfileSet::empty(),
    };
    RdfParser::from_format(format)
        .rename_blank_nodes()
        .for_slice(document.to_string().as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|e| format!("it isn't JSON-LD: {e}"))
}

/// Whether `quads` are one service of `dataset`, with its description, and nothing else.
fn check(dataset: &NamedNode, quads: &[Quad]) -> Result<(), String> {
    let known = [
        (relation(), "one data service"),
        (rdf("type"), "the type dcat:DataService"),
        (dcat("servesDataset"), "this dataset"),
        (dcat("endpointDescription"), "one resource"),
        (dcterms("conformsTo"), "the IRI of one specification"),
        (FORMAL_DESCRIPTION.to_string(), "one text"),
    ];
    if let Some(other) = quads
        .iter()
        .map(|q| q.predicate.as_str())
        .find(|p| known.iter().all(|(k, _)| k != p))
    {
        let other = other.strip_prefix(UNDEFINED).unwrap_or(other);
        return Err(format!("a described service can't have '{other}'"));
    }
    // Neither the service nor its description has an id, so that they can't be mistaken for another
    // record.
    let mut subject = NamedOrBlankNodeRef::from(dataset.as_ref());
    let mut service = subject;
    for (predicate, what) in &known {
        let mut found = quads.iter().filter(|q| q.predicate.as_str() == predicate);
        let (Some(quad), None) = (found.next(), found.next()) else {
            return Err(format!("'{predicate}' has to be {what}"));
        };
        let right = quad.subject.as_ref() == subject
            && match &quad.object {
                Term::BlankNode(node) if *predicate == relation() => {
                    service = node.as_ref().into();
                    subject = service;
                    true
                }
                Term::BlankNode(node) if *predicate == dcat("endpointDescription") => {
                    subject = node.as_ref().into();
                    subject != service
                }
                Term::NamedNode(node) if *predicate == rdf("type") => {
                    node.as_str() == dcat("DataService")
                }
                Term::NamedNode(node) if *predicate == dcat("servesDataset") => node == dataset,
                Term::NamedNode(_) => *predicate == dcterms("conformsTo"),
                Term::Literal(text) => {
                    predicate == FORMAL_DESCRIPTION
                        && text.datatype().as_str() == crate::vocab::xsd("string")
                }
                _ => false,
            };
        if !right {
            return Err(format!("'{predicate}' has to be {what}"));
        }
    }
    Ok(())
}

/// With full IRIs: it means the same under any context.
pub(crate) fn read(
    r: &Reader<'_>,
    dataset: NamedOrBlankNodeRef<'_>,
) -> Result<Option<Value>, GraphError> {
    let Some(service) = r.ordered_children(dataset, &relation())?.into_iter().next() else {
        return Ok(None);
    };
    let service = service.as_ref();
    let mut descriptions = r.ordered_children(service, &dcat("endpointDescription"))?;
    let description = descriptions.pop().ok_or_else(|| GraphError::Missing {
        node: service.to_string(),
        property: dcat("endpointDescription"),
    })?;
    let description = description.as_ref();
    Ok(Some(json!({
        "@type": dcat("DataService"),
        (dcat("servesDataset")): { "@id": r.str(service, &dcat("servesDataset"))? },
        (dcat("endpointDescription")): {
            (dcterms("conformsTo")): { "@id": r.str(description, &dcterms("conformsTo"))? },
            (FORMAL_DESCRIPTION): r.str(description, FORMAL_DESCRIPTION)?,
        },
    })))
}
