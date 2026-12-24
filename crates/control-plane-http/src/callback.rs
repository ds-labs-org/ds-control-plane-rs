//! Messages this Provider sends on its own to a Consumer's
//! `callbackAddress`, per the Contract Negotiation HTTPS Binding's
//! "Consumer Callback Path Bindings": the Agreement to
//! `{callback}/negotiations/:consumerPid/agreement`, the `FINALIZED`
//! event to `{callback}/negotiations/:consumerPid/events` and its own
//! termination to `{callback}/negotiations/:consumerPid/termination`; and
//! the transfer messages of [`crate::flow`], to
//! `{callback}/transfers/:consumerPid/…`.
//!
//! The callback address comes from the Consumer's own request, so this
//! client never follows redirects and gives up after [`TIMEOUT`]. With DCP
//! on, each callback carries `Authorization: Bearer <token>`, a
//! Self-Issued ID Token from this participant's token service for the
//! negotiation's authenticated participant (`aud` its DID), with an access
//! token to this participant's credentials, so the Consumer can
//! authenticate the Provider in turn.

use std::sync::Arc;
use std::time::Duration;

use control_plane_dcp::Dcp;

use control_plane_core::common::Agreement;
use control_plane_core::dsp_context;
use control_plane_core::negotiation::{
    ContractAgreementMessage, ContractNegotiationEventMessage,
    ContractNegotiationTerminationMessage, NegotiationEventType,
};
use control_plane_core::transfer::TransferProcess;

/// How long one callback may take before this Provider gives up on it.
pub const TIMEOUT: Duration = Duration::from_secs(10);

/// How long to wait before sending a message again that the other side
/// can't process yet, attempt by attempt.
const NOT_YET: [Duration; 5] = [
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
];

#[derive(Debug, thiserror::Error)]
pub enum CallbackError {
    #[error("callback request failed: {0}")]
    Request(#[from] reqwest::Error),
    #[error("the other participant answered {0}")]
    Status(reqwest::StatusCode),
    #[error(transparent)]
    Token(#[from] control_plane_dcp::DcpError),
    #[error("{0}")]
    Unusable(String),
}

/// Why `callback` and `consumer_pid` cannot make the callback URLs, or
/// `Ok` if they can. The DSP path is appended to the callback address, so
/// it must be a plain `http(s)` URL with no query or fragment; and the URL
/// parser resolves a `.` or `..` segment away even when percent-encoded,
/// so such a pid can never be sent as one segment.
pub fn check(callback: &str, consumer_pid: &str) -> Result<(), String> {
    check_base("callbackAddress", callback)?;
    if matches!(consumer_pid, "." | "..") {
        return Err("consumerPid cannot be a URL path segment".to_string());
    }
    Ok(())
}

/// Why DSP paths can't be appended to `url`, called `name` in the message.
pub(crate) fn check_base(name: &str, url: &str) -> Result<(), String> {
    let parsed = reqwest::Url::parse(url).map_err(|e| format!("{name} is not a URL: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!("{name} must be an http or https URL"));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(format!("{name} must not have a query or fragment"));
    }
    Ok(())
}

/// The HTTP client for messages to other participants: a Consumer's
/// callbacks, and as a Consumer ([`crate::consumer`]) the Provider.
#[derive(Clone)]
pub struct Callbacks {
    client: reqwest::Client,
    dcp: Option<Arc<Dcp>>,
}

impl Callbacks {
    /// With `dcp`, callbacks to a negotiation bound to a participant carry
    /// a token for it.
    pub fn new(dcp: Option<Arc<Dcp>>) -> Self {
        let client = reqwest::Client::builder()
            .timeout(TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("a client with only a timeout and no redirects always builds");
        Self { client, dcp }
    }

    /// Sends `agreement` for the negotiation `provider_pid`/`consumer_pid`
    /// of `participant` (`None` with DCP off).
    pub async fn send_agreement(
        &self,
        participant: Option<&str>,
        callback: &str,
        provider_pid: &str,
        consumer_pid: &str,
        agreement: Agreement,
    ) -> Result<(), CallbackError> {
        let msg = ContractAgreementMessage {
            context: dsp_context(),
            type_: "ContractAgreementMessage".to_string(),
            provider_pid: provider_pid.to_string(),
            consumer_pid: consumer_pid.to_string(),
            agreement,
        };
        check(callback, consumer_pid).map_err(CallbackError::Unusable)?;
        self.post(participant, &url(callback, consumer_pid, "agreement"), &msg)
            .await
    }

    /// Tells the Consumer the negotiation is `FINALIZED`.
    pub async fn send_finalized(
        &self,
        participant: Option<&str>,
        callback: &str,
        provider_pid: &str,
        consumer_pid: &str,
    ) -> Result<(), CallbackError> {
        let msg = ContractNegotiationEventMessage {
            context: dsp_context(),
            type_: "ContractNegotiationEventMessage".to_string(),
            provider_pid: provider_pid.to_string(),
            consumer_pid: consumer_pid.to_string(),
            event_type: NegotiationEventType::Finalized,
        };
        check(callback, consumer_pid).map_err(CallbackError::Unusable)?;
        self.post(participant, &url(callback, consumer_pid, "events"), &msg)
            .await
    }

    /// Tells the Consumer this Provider terminated the negotiation.
    pub async fn send_terminated(
        &self,
        participant: Option<&str>,
        callback: &str,
        provider_pid: &str,
        consumer_pid: &str,
        code: &str,
        reason: String,
    ) -> Result<(), CallbackError> {
        let msg = ContractNegotiationTerminationMessage {
            context: dsp_context(),
            type_: "ContractNegotiationTerminationMessage".to_string(),
            provider_pid: provider_pid.to_string(),
            consumer_pid: consumer_pid.to_string(),
            code: Some(code.to_string()),
            reason: vec![reason],
        };
        check(callback, consumer_pid).map_err(CallbackError::Unusable)?;
        self.post(
            participant,
            &url(callback, consumer_pid, "termination"),
            &msg,
        )
        .await
    }

    /// Sends `message` about `transfer` to
    /// `{callback}/transfers/:consumerPid/{last}`.
    pub async fn send_transfer(
        &self,
        transfer: &TransferProcess,
        last: &str,
        message: &impl serde::Serialize,
    ) -> Result<(), CallbackError> {
        let callback = transfer
            .callback_address
            .as_deref()
            .ok_or_else(|| CallbackError::Unusable("no callbackAddress".to_string()))?;
        check(callback, &transfer.consumer_pid).map_err(CallbackError::Unusable)?;
        let url = format!(
            "{}/transfers/{}/{last}",
            callback.trim_end_matches('/'),
            segment(&transfer.consumer_pid)
        );
        self.post(transfer.participant_id.as_deref(), &url, message)
            .await
    }

    /// Posts `body` to `url` as this connector, to `participant`.
    ///
    /// A 503 is not a refusal: EDC answers it to a message that arrives
    /// before it has recorded that its own previous one was delivered. So
    /// the message is sent again, with a new token since EDC takes each
    /// only once. The same if this participant's own token service has no
    /// token for it right now.
    pub async fn post(
        &self,
        participant: Option<&str>,
        url: &str,
        body: &impl serde::Serialize,
    ) -> Result<(), CallbackError> {
        for delay in NOT_YET {
            match self.exchange(participant, url, body).await {
                Err(
                    CallbackError::Status(reqwest::StatusCode::SERVICE_UNAVAILABLE)
                    | CallbackError::Token(_),
                ) => {
                    tokio::time::sleep(delay).await;
                }
                answer => return answer.map(|_| ()),
            }
        }
        self.exchange(participant, url, body).await.map(|_| ())
    }

    /// Posts `body` once and returns the JSON answer, of at most `max`
    /// bytes. A 503 is not tried again: a gateway may answer it for a
    /// request that did arrive, and one that starts a process would start
    /// two.
    pub async fn request(
        &self,
        participant: Option<&str>,
        url: &str,
        body: &impl serde::Serialize,
        max: usize,
    ) -> Result<serde_json::Value, CallbackError> {
        let mut response = self.exchange(participant, url, body).await?;
        let mut answer = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if answer.len() + chunk.len() > max {
                return Err(CallbackError::Unusable(format!(
                    "the answer is larger than {max} bytes"
                )));
            }
            answer.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&answer)
            .map_err(|e| CallbackError::Unusable(format!("the answer is not JSON: {e}")))
    }

    async fn exchange(
        &self,
        participant: Option<&str>,
        url: &str,
        body: &impl serde::Serialize,
    ) -> Result<reqwest::Response, CallbackError> {
        let mut request = self.client.post(url).json(body);
        if let (Some(dcp), Some(participant)) = (&self.dcp, participant) {
            request = request.bearer_auth(dcp.message_token(participant).await?);
        }
        let response = request.send().await?;
        if response.status().is_success() {
            Ok(response)
        } else {
            Err(CallbackError::Status(response.status()))
        }
    }
}

/// `{callback}/negotiations/{consumer_pid}/{last}`, with every byte of the
/// pid outside RFC 3986 unreserved characters, `:` and `@` percent-encoded,
/// so it stays one path segment for any pid [`check`] accepts.
fn url(callback: &str, consumer_pid: &str, last: &str) -> String {
    format!(
        "{}/negotiations/{}/{last}",
        callback.trim_end_matches('/'),
        segment(consumer_pid)
    )
}

/// `value` percent-encoded as one path segment.
pub(crate) fn segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b':' | b'@') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_consumer_pid_is_escaped() {
        assert_eq!(
            url("http://c.example/cb/", "urn:uuid:c1", "agreement"),
            "http://c.example/cb/negotiations/urn:uuid:c1/agreement"
        );
        assert_eq!(
            url("http://c.example/cb", "a/b?c#d%e f", "events"),
            "http://c.example/cb/negotiations/a%2Fb%3Fc%23d%25e%20f/events"
        );
    }

    /// What reqwest actually sends: the WHATWG parser turns `\\` into `/`
    /// and drops tabs, so those must be escaped too.
    #[test]
    fn the_parsed_url_keeps_the_consumer_pid_as_one_segment() {
        for (pid, escaped) in [("a\\b", "a%5Cb"), ("a\tb", "a%09b"), ("a\nb", "a%0Ab")] {
            let parsed =
                reqwest::Url::parse(&url("http://c.example/cb", pid, "agreement")).unwrap();
            let segments: Vec<_> = parsed.path_segments().unwrap().collect();
            assert_eq!(
                segments,
                ["cb", "negotiations", escaped, "agreement"],
                "{pid:?}"
            );
        }
    }
}
