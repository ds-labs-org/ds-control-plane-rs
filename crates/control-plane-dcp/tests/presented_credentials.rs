//! What a counterparty may present: credentials and presentations of VC Data
//! Model 2.0, plain or as EDC wraps them, and of VC 1.1 with the `vc11`
//! feature; and only credentials that are not revoked. One loopback server
//! plays the holder, its Credential Service, the issuer and our token service.

use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};

use axum::http::{StatusCode, Uri};
use axum::response::IntoResponse;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use control_plane_dcp::{DEFAULT_REQUIRED_SCOPE, Dcp, DcpConfig, DcpError, StsConfig};
use dcp_core::{DcpKeyPair, now_secs, sign_jws};
use serde_json::{Value, json};

const OWN_DID: &str = "did:web:cp.example";
const VC2: &str = "https://www.w3.org/ns/credentials/v2";
const LIST_BITS: usize = 131_072;

struct World {
    base: String,
    /// What the server answers, by path.
    answers: Arc<Mutex<HashMap<String, String>>>,
    holder: DcpKeyPair,
    issuer: DcpKeyPair,
    dcp: Dcp,
}

fn sign(key: &DcpKeyPair, payload: &Value) -> String {
    sign_jws(payload, &key.signing_key(), &key.own_key_id)
}

/// GZIP in multibase base64url, bit `set` being 1.
fn encoded_list(bits: usize, set: Option<usize>) -> String {
    let mut bytes = vec![0u8; bits / 8];
    if let Some(index) = set {
        bytes[index / 8] |= 0x80 >> (index % 8);
    }
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(&bytes).unwrap();
    format!("u{}", URL_SAFE_NO_PAD.encode(gzip.finish().unwrap()))
}

impl World {
    async fn new() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let answers: Arc<Mutex<HashMap<String, String>>> = Arc::default();
        let served = answers.clone();
        let router = axum::Router::new().fallback(move |uri: Uri| {
            let answer = served.lock().unwrap().get(uri.path()).cloned();
            async move { answer.ok_or(StatusCode::NOT_FOUND).into_response() }
        });
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let base = format!("http://{addr}");
        let did = |name: &str| format!("did:web:127.0.0.1%3A{}:{name}", addr.port());
        let (holder, issuer) = (
            DcpKeyPair::generate(did("holder")),
            DcpKeyPair::generate(did("issuer")),
        );
        let own = DcpKeyPair::generate(OWN_DID.to_string());
        let mut config = DcpConfig::new(
            OWN_DID,
            StsConfig {
                token_url: format!("{base}/sts"),
                client_id: "cp".to_string(),
                client_secret: "s3cret".to_string(),
            },
        );
        config.trusted_issuers = vec![issuer.own_did.clone()];
        config.allowed_hosts = vec!["127.0.0.1".to_string()];
        config.insecure_http = true;
        let world = Self {
            dcp: Dcp::new(config).unwrap(),
            base: base.clone(),
            answers,
            holder,
            issuer,
        };
        let service = [("CredentialService".to_string(), format!("{base}/cs"))];
        let holder = world.holder.did_document(&service);
        world.serve("/holder/did.json", holder.to_string());
        let issuer = world.issuer.did_document(&[]);
        world.serve("/issuer/did.json", issuer.to_string());
        let token = json!({"access_token": sign(&own, &json!({"iss": OWN_DID}))});
        world.serve("/sts", token.to_string());
        world.serve_list(world.list());
        world
    }

    fn serve(&self, path: &str, answer: String) {
        self.answers
            .lock()
            .unwrap()
            .insert(path.to_string(), answer);
    }

    fn serve_list(&self, list: Value) {
        self.serve("/list", sign(&self.issuer, &list));
    }

    /// The issuer's list, with nothing revoked.
    fn list(&self) -> Value {
        json!({
            "@context": [VC2],
            "type": ["VerifiableCredential", "BitstringStatusListCredential"],
            "issuer": self.issuer.own_did,
            "validUntil": "2999-01-01T00:00:00Z",
            "credentialSubject": {
                "type": "BitstringStatusList",
                "statusPurpose": "revocation",
                "encodedList": encoded_list(LIST_BITS, None),
            },
        })
    }

    /// A VC 2.0 credential for the holder: number 9 of the list.
    fn vc(&self) -> Value {
        json!({
            "@context": [VC2],
            "type": ["VerifiableCredential", "MembershipCredential"],
            "issuer": self.issuer.own_did,
            "validFrom": "2026-01-01T00:00:00Z",
            "credentialSubject": {"id": self.holder.own_did, "memberOf": "test"},
            "credentialStatus": {
                "type": "BitstringStatusListEntry",
                "statusPurpose": "revocation",
                "statusListIndex": "9",
                "statusListCredential": format!("{}/list", self.base),
            },
            "exp": now_secs() + 300,
        })
    }

    fn envelope(vc: &str) -> Value {
        json!({
            "@context": VC2,
            "id": format!("data:application/vc+jwt,{vc}"),
            "type": "EnvelopedVerifiableCredential",
        })
    }

    /// `claims` with those every presentation of the holder has.
    fn vp(&self, claims: Value) -> Value {
        let mut vp = json!({
            "iss": self.holder.own_did,
            "aud": OWN_DID,
            "iat": now_secs(),
            "exp": now_secs() + 300,
        });
        let all = vp.as_object_mut().unwrap();
        all.extend(claims.as_object().unwrap().clone());
        vp
    }

    fn vp2(&self, credentials: Value) -> Value {
        self.vp(json!({
            "@context": [VC2],
            "type": ["VerifiablePresentation"],
            "holder": self.holder.own_did,
            "verifiableCredential": credentials,
        }))
    }

    /// EDC's hub wraps the presentation in another JWT by default.
    fn wrap(&self, vp: &str) -> Value {
        self.vp(json!({
            "@context": [VC2],
            "type": "EnvelopedVerifiablePresentation",
            "id": format!("data:application/vp+jwt,{vp}"),
        }))
    }

    /// What our verifier says of a holder that presents `presentations`.
    async fn present(&self, presentations: &[String]) -> Result<usize, DcpError> {
        let answer = json!({
            "@context": ["https://w3id.org/dspace-dcp/v1.0/dcp.jsonld"],
            "type": "PresentationResponseMessage",
            "presentation": presentations,
        });
        self.serve("/cs/presentations/query", answer.to_string());
        let token = json!({
            "iss": self.holder.own_did,
            "sub": self.holder.own_did,
            "aud": OWN_DID,
            "token": "access-token",
            "exp": now_secs() + 300,
            "jti": uuid::Uuid::new_v4().to_string(),
        });
        let token = format!("Bearer {}", sign(&self.holder, &token));
        let verified = self.dcp.verify_self_issued_token(Some(&token)).await?;
        let scopes = [DEFAULT_REQUIRED_SCOPE.to_string()];
        let credentials = self.dcp.verify_credentials(&verified, &scopes).await?;
        Ok(credentials.len())
    }

    async fn present_vc(&self, vc: &Value) -> Result<usize, DcpError> {
        let vc = Self::envelope(&sign(&self.issuer, vc));
        let vp = sign(&self.holder, &self.vp2(json!([vc])));
        self.present(&[vp]).await
    }
}

#[tokio::test]
async fn a_vc_2_0_credential_is_accepted_plain_or_wrapped_as_edc_does() {
    let w = World::new().await;
    let vc = World::envelope(&sign(&w.issuer, &w.vc()));
    let vp = sign(&w.holder, &w.vp2(json!([vc])));
    assert_eq!(w.present(std::slice::from_ref(&vp)).await.unwrap(), 1);
    let wrapped = sign(&w.holder, &w.wrap(&vp));
    assert_eq!(w.present(&[wrapped]).await.unwrap(), 1);
}

#[tokio::test]
async fn a_malformed_vc_2_0_presentation_is_refused() {
    let w = World::new().await;
    let jws = sign(&w.issuer, &w.vc());
    let good = w.vp2(json!([World::envelope(&jws)]));
    let vp = sign(&w.holder, &good);
    let with = |name: &str, value: Value| {
        let mut vp = good.clone();
        vp[name] = value;
        vp
    };
    let mut other_media_type = World::envelope(&jws);
    other_media_type["id"] = json!(format!("data:application/jwt,{jws}"));
    let forger = DcpKeyPair::generate(w.holder.own_did.clone());
    let forged = sign_jws(&good, &forger.signing_key(), &w.holder.own_key_id);
    let elsewhere = sign(&w.holder, &with("aud", json!("did:web:other.example")));
    for (why, presentation) in [
        (
            "a bare credential",
            with("verifiableCredential", json!([jws])),
        ),
        (
            "not a VC in the envelope",
            with("verifiableCredential", json!([other_media_type])),
        ),
        ("both data models", with("vp", json!({}))),
        (
            "another holder",
            with("holder", json!("did:web:other.example")),
        ),
        ("not a presentation", with("type", json!("Something"))),
        ("a forged presentation in a good wrapper", w.wrap(&forged)),
        ("one made for another verifier", w.wrap(&elsewhere)),
        ("two wrappers", w.wrap(&sign(&w.holder, &w.wrap(&vp)))),
    ] {
        let refused = w.present(&[sign(&w.holder, &presentation)]).await;
        assert!(
            matches!(refused, Err(DcpError::InvalidPresentation(_))),
            "{why}: {refused:?}"
        );
    }
}

#[tokio::test]
async fn the_claims_of_a_vc_2_0_credential_are_checked() {
    let w = World::new().await;
    let with = |name: &str, value: Value| {
        let mut vc = w.vc();
        vc[name] = value;
        vc
    };
    let subject = |subject: Value| with("credentialSubject", subject);
    type Expected = fn(&DcpError) -> bool;
    let invalid: Expected = |e| matches!(e, DcpError::InvalidCredential(_));
    let expired: Expected = |e| matches!(e, DcpError::CredentialExpired);
    let foreign: Expected = |e| matches!(e, DcpError::CredentialSubjectMismatch);
    let me = json!({"id": w.holder.own_did});
    for (why, vc, expected) in [
        ("both data models", with("vc", json!({})), invalid),
        (
            "another iss",
            with("iss", json!("did:web:other.example")),
            invalid,
        ),
        (
            "not valid yet",
            with("validFrom", json!("2999-01-01T00:00:00Z")),
            invalid,
        ),
        ("a malformed date", with("validUntil", json!(4)), invalid),
        (
            "past its end",
            with("validUntil", json!("2026-01-02T00:00:00Z")),
            expired,
        ),
        ("expired", with("exp", json!(1)), expired),
        ("no subject", subject(json!({"memberOf": "test"})), foreign),
        (
            "one of two subjects",
            subject(json!([me, {"a": 1}])),
            foreign,
        ),
    ] {
        let refused = w.present_vc(&vc).await.expect_err(why);
        assert!(expected(&refused), "{why}: {refused:?}");
    }
}

#[tokio::test]
async fn a_revoked_credential_is_refused() {
    let w = World::new().await;
    let mut list = w.list();
    list["credentialSubject"]["encodedList"] = json!(encoded_list(LIST_BITS, Some(9)));
    w.serve_list(list.clone());
    let refused = w.present_vc(&w.vc()).await;
    assert!(
        matches!(refused, Err(DcpError::CredentialRevoked(_))),
        "{refused:?}"
    );
    // Someone else's.
    list["credentialSubject"]["encodedList"] = json!(encoded_list(LIST_BITS, Some(8)));
    w.serve_list(list);
    assert_eq!(w.present_vc(&w.vc()).await.unwrap(), 1);

    // Any of several entries counts; a credential without one can't be revoked.
    let mut vc = w.vc();
    let mut second = vc["credentialStatus"].clone();
    second["statusListIndex"] = json!(8);
    vc["credentialStatus"] = json!([vc["credentialStatus"], second]);
    let refused = w.present_vc(&vc).await;
    assert!(matches!(refused, Err(DcpError::CredentialRevoked(_))));
    vc.as_object_mut().unwrap().remove("credentialStatus");
    assert_eq!(w.present_vc(&vc).await.unwrap(), 1);
}

/// As in EDC: a credential whose status can't be determined is refused.
#[tokio::test]
async fn a_credential_whose_status_is_unknown_is_refused() {
    let w = World::new().await;
    let entry = |name: &str, value: Value| {
        let mut vc = w.vc();
        vc["credentialStatus"][name] = value;
        vc
    };
    for (why, vc) in [
        ("an unknown type", entry("type", json!("SomeStatus"))),
        (
            "an index that isn't one",
            entry("statusListIndex", json!("-1")),
        ),
        (
            "an index outside the list",
            entry("statusListIndex", json!(LIST_BITS.to_string())),
        ),
        (
            "another purpose",
            entry("statusPurpose", json!("suspension")),
        ),
        ("no purpose", entry("statusPurpose", Value::Null)),
        ("several bits", entry("statusSize", json!(2))),
        (
            "no such list",
            entry("statusListCredential", json!(format!("{}/none", w.base))),
        ),
        (
            "a list on a host we may not contact",
            entry(
                "statusListCredential",
                json!(format!("{}/list", w.base.replace("127.0.0.1", "localhost"))),
            ),
        ),
    ] {
        let refused = w.present_vc(&vc).await;
        assert!(
            matches!(refused, Err(DcpError::CredentialStatus(_))),
            "{why}: {refused:?}"
        );
    }

    let list = |name: &str, value: Value| {
        let mut list = w.list();
        list[name] = value;
        list
    };
    let subject = |name: &str, value: Value| {
        let mut list = w.list();
        list["credentialSubject"][name] = value;
        sign(&w.issuer, &list)
    };
    let forger = DcpKeyPair::generate(w.issuer.own_did.clone());
    let forged = sign_jws(&w.list(), &forger.signing_key(), &w.issuer.own_key_id);
    let holder = &w.holder;
    for (why, served) in [
        ("not a JWT", "{}".to_string()),
        ("signed with another key", forged),
        (
            "of an issuer we don't trust",
            sign(holder, &list("issuer", json!(holder.own_did))),
        ),
        (
            "past its end",
            sign(
                &w.issuer,
                &list("validUntil", json!("2026-01-02T00:00:00Z")),
            ),
        ),
        ("not compressed", subject("encodedList", json!("uAAAA"))),
        (
            "shorter than the specification allows",
            subject("encodedList", json!(encoded_list(1024, None))),
        ),
        (
            "larger than we read",
            subject("encodedList", json!(encoded_list(1 << 28, None))),
        ),
        (
            "for another purpose",
            subject("statusPurpose", json!("suspension")),
        ),
    ] {
        w.serve("/list", served);
        let refused = w.present_vc(&w.vc()).await;
        assert!(
            matches!(refused, Err(DcpError::CredentialStatus(_))),
            "{why}: {refused:?}"
        );
    }
}

/// The same holder and issuer in VC 1.1, whose status list is a
/// `StatusList2021`.
fn vc_1_1_presentation(w: &World) -> String {
    let vc = sign(
        &w.issuer,
        &json!({
            "iss": w.issuer.own_did,
            "sub": w.holder.own_did,
            "nbf": now_secs(),
            "exp": now_secs() + 300,
            "vc": {
                "@context": ["https://www.w3.org/2018/credentials/v1"],
                "type": ["VerifiableCredential", "MembershipCredential"],
                "credentialSubject": {"id": w.holder.own_did, "memberOf": "test"},
                "credentialStatus": {
                    "type": "StatusList2021Entry",
                    "statusPurpose": "revocation",
                    "statusListIndex": "9",
                    "statusListCredential": format!("{}/list", w.base),
                },
            },
        }),
    );
    sign(
        &w.holder,
        &w.vp(json!({"vp": {
            "@context": ["https://www.w3.org/2018/credentials/v1"],
            "type": ["VerifiablePresentation"],
            "verifiableCredential": [vc],
        }})),
    )
}

#[cfg(feature = "vc11")]
#[tokio::test]
async fn vc_1_1_is_accepted_next_to_vc_2_0_until_revoked() {
    use base64::engine::general_purpose::STANDARD;

    let w = World::new().await;
    let list = |set| {
        let url_safe = encoded_list(LIST_BITS, set);
        let gzip = URL_SAFE_NO_PAD.decode(&url_safe[1..]).unwrap();
        json!({
            "iss": w.issuer.own_did,
            "nbf": now_secs(),
            "vc": {
                "@context": ["https://www.w3.org/2018/credentials/v1"],
                "type": ["VerifiableCredential", "StatusList2021Credential"],
                "issuer": w.issuer.own_did,
                "credentialSubject": {
                    "type": "StatusList2021",
                    "statusPurpose": "revocation",
                    // Plain base64 here, as StatusList2021 says.
                    "encodedList": STANDARD.encode(gzip),
                },
            },
        })
    };
    w.serve_list(list(None));
    let old = vc_1_1_presentation(&w);
    assert_eq!(w.present(std::slice::from_ref(&old)).await.unwrap(), 1);

    // A presentation for each data model.
    let mut vc = w.vc();
    vc.as_object_mut().unwrap().remove("credentialStatus");
    let new = World::envelope(&sign(&w.issuer, &vc));
    let new = sign(&w.holder, &w.vp2(json!([new])));
    assert_eq!(w.present(&[old.clone(), new]).await.unwrap(), 2);

    // Not both in one, as DCP says.
    let old_vc = dcp_core::decode_jws_unverified(&old).unwrap().2;
    let old_vc = old_vc["vp"]["verifiableCredential"][0].as_str().unwrap();
    let mixed = sign(&w.holder, &w.vp2(json!([World::envelope(old_vc)])));
    let refused = w.present(&[mixed]).await;
    assert!(
        matches!(refused, Err(DcpError::InvalidPresentation(_))),
        "{refused:?}"
    );

    w.serve_list(list(Some(9)));
    let refused = w.present(&[old]).await;
    assert!(
        matches!(refused, Err(DcpError::CredentialRevoked(_))),
        "{refused:?}"
    );
}

#[cfg(not(feature = "vc11"))]
#[tokio::test]
async fn without_the_feature_vc_1_1_is_refused() {
    let w = World::new().await;
    let refused = w.present(&[vc_1_1_presentation(&w)]).await;
    assert!(
        matches!(refused, Err(DcpError::InvalidPresentation(_))),
        "{refused:?}"
    );
}
