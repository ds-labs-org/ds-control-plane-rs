//! Data Plane Signaling messages, per the
//! [Data Plane Signaling specification](https://eclipse-dataplane-signaling.github.io/dataplane-signaling/HEAD/)
//! `1.0-RC4`: what a control plane sends a data plane to run the data flow
//! of a transfer process, and what it gets back.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::common::DataAddress;

/// A data flow's state, as a data plane reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DataFlowState {
    Initialized,
    Preparing,
    Prepared,
    Starting,
    Started,
    Completed,
    Suspended,
    Terminated,
}

/// Asks the consumer's data plane to get ready for a data flow, before the
/// provider is asked for the transfer. For a push transfer, its reply says
/// where the data must go.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataFlowPrepareMessage {
    pub message_id: String,
    /// This connector's participant id.
    pub participant_id: String,
    /// The provider's participant id.
    pub counter_party_id: String,
    pub dataspace_context: String,
    /// The transfer process's own id on this side, its `consumerPid`.
    pub data_flow_id: String,
    pub agreement_id: String,
    pub dataset_id: String,
    pub profile: String,
    pub claims: Map<String, Value>,
}

/// Tells the consumer's data plane that the provider has started, and, for
/// a pull transfer, where to fetch the data.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataFlowStartedNotificationMessage {
    pub message_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_address: Option<DataAddress>,
}

/// Asks the provider's data plane to start a data flow.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataFlowStartMessage {
    pub message_id: String,
    /// This connector's participant id.
    pub participant_id: String,
    /// The consumer's participant id.
    pub counter_party_id: String,
    pub dataspace_context: String,
    /// The transfer process's own id on this side, its `providerPid`.
    pub data_flow_id: String,
    pub agreement_id: String,
    pub dataset_id: String,
    /// The transfer profile: the DSP `format` of the transfer request.
    pub profile: String,
    /// What the control plane verified about the counterparty.
    pub claims: Map<String, Value>,
    /// Where to push the data; absent for a pull transfer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_address: Option<DataAddress>,
}

/// The state of a data flow, in a data plane's reply or its callback.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataFlowStatusMessage {
    /// Required by the specification, but some data planes leave it out of
    /// a reply, where the request already says which flow it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_flow_id: Option<String>,
    pub state: DataFlowState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_address: Option<DataAddress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The body of a `suspend` or `terminate` signal.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataFlowReasonMessage {
    pub message_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The body of a `resume` signal.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataFlowResumeMessage {
    pub message_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_address: Option<DataAddress>,
}

/// A data plane announcing itself to this control plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataPlaneRegistrationMessage {
    pub dataplane_id: String,
    /// Base URL of its signaling API; `/dataflows/…` is appended to it.
    pub endpoint: String,
    /// The transfer profiles it serves.
    pub profiles: Vec<String>,
    /// How this control plane must authenticate to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<Value>,
}
