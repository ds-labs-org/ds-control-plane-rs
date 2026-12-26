//! Credentials a caller may do without (feature `optional-credentials`): they
//! are asked for where an access policy or an offer is applied, and one that is missing or
//! no good only means that no policy is met by it.

use super::catalog_access::{ORDERS, allow_if, protect, sees, test, with_orders_and};
use super::*;
use control_plane_http::settings::Settings;

const AUDITOR: &str = "AuditorCredential";

/// The settings kept in `dir`, and their key.
fn kept_in(dir: &std::path::Path) -> anyhow::Result<Settings> {
    std::fs::create_dir_all(dir)?;
    let key = dir.join("key");
    std::fs::write(&key, [7; 32])?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
    }
    Settings::open(dir, key)
}

/// A control plane that shows [`ORDERS`] to auditors, and asks for that
/// credential.
async fn for_auditors(trusted: &[&Issuer], store: &std::path::Path) -> ControlPlane {
    let cp = with_orders_and(trusted, |c| c.settings = Some(kept_in(store).unwrap())).await;
    protect(
        &cp,
        allow_if(json!([test("credentialType", "eq", AUDITOR)])),
    )
    .await;
    ask_for(&cp, json!([AUDITOR])).await;
    cp
}

async fn put(cp: &ControlPlane, types: Value) -> (u16, Value) {
    let body = json!({"credentialTypes": types});
    manage(cp, "PUT", "/optional-credentials", body).await
}

async fn ask_for(cp: &ControlPlane, types: Value) {
    let (status, body) = put(cp, types.clone()).await;
    assert_eq!(
        (status, body),
        (200, json!({"credentialTypes": types.clone()}))
    );
}

/// A member that also holds, and grants, an [`AUDITOR`] credential of `issuer`.
async fn auditor(member_of: &Issuer, issuer: &Issuer) -> Consumer {
    let auditor = Consumer::with_credential(member_of, MEMBERSHIP).await;
    let vc = issuer.issue(auditor.did(), AUDITOR);
    auditor.credentials.lock().unwrap().push(vc);
    auditor.granted.lock().unwrap().push(AUDITOR.to_string());
    auditor
}

#[tokio::test]
async fn only_who_shows_the_credential_sees_the_dataset_and_no_one_is_turned_away() {
    let (issuer, chamber) = (Issuer::start().await, Issuer::start().await);
    let dir = tempfile::tempdir().unwrap();
    let cp = for_auditors(&[&issuer, &chamber], dir.path()).await;

    let auditor = auditor(&issuer, &chamber).await;
    assert!(sees(&cp, &auditor).await);
    // `sees` checks that the catalog answers.
    let member = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    assert!(!sees(&cp, &member).await);
    // Held, but its token doesn't let this connector read it.
    auditor.granted.lock().unwrap().pop();
    assert!(!sees(&cp, &auditor).await);

    // Changed without a restart.
    auditor.granted.lock().unwrap().push(AUDITOR.to_string());
    ask_for(&cp, json!([])).await;
    assert!(!sees(&cp, &auditor).await);
}

#[tokio::test]
async fn one_that_is_no_good_counts_as_missing() {
    let (issuer, chamber) = (Issuer::start().await, Issuer::start().await);
    let unknown = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let cp = for_auditors(&[&issuer, &chamber], dir.path()).await;

    assert!(!sees(&cp, &auditor(&issuer, &unknown).await).await);
    let revoked = auditor(&issuer, &chamber).await;
    assert!(sees(&cp, &revoked).await);
    chamber.revoked.lock().unwrap()[1] = 0b0100_0000;
    assert!(!sees(&cp, &revoked).await);

    // A presentation this build can't read comes from asking for more.
    let now = now_secs();
    let strange = json!({"iss": revoked.did(), "aud": cp.did, "iat": now, "exp": now + 300});
    let strange = revoked.sign(&strange);
    revoked
        .other_presentations
        .lock()
        .unwrap()
        .push(json!(strange));
    assert!(!sees(&cp, &revoked).await);
}

#[tokio::test]
async fn a_required_one_that_is_no_good_is_still_refused() {
    let (issuer, chamber) = (Issuer::start().await, Issuer::start().await);
    let dir = tempfile::tempdir().unwrap();
    let cp = for_auditors(&[&issuer, &chamber], dir.path()).await;
    let auditor = auditor(&issuer, &chamber).await;
    issuer.revoked.lock().unwrap()[1] = 0b0100_0000;
    let request = Some(catalog_request());
    let (status, _) = cp.dsp(&auditor, "POST", "/catalog/request", request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Nor does an optional type make up for a required one: one credential
    // of both types is held to the stricter rule.
    let caller = Consumer::start().await;
    let vc = chamber.issue_types(caller.did(), &[MEMBERSHIP, AUDITOR]);
    caller.credentials.lock().unwrap().push(vc);
    chamber.revoked.lock().unwrap()[1] = 0b0100_0000;
    let request = Some(catalog_request());
    let (status, _) = cp.dsp(&caller, "POST", "/catalog/request", request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// The status of an answer where optional credentials are not asked for.
async fn elsewhere(cp: &ControlPlane, caller: &Consumer) -> StatusCode {
    cp.dsp(caller, "GET", "/negotiations/urn:uuid:p1", None)
        .await
        .0
}

/// EDC's hub sends JSON-LD credentials in a presentation of their own, a JSON
/// object.
#[tokio::test]
async fn a_presentation_that_is_not_a_jwt_is_left_out() {
    let (issuer, chamber) = (Issuer::start().await, Issuer::start().await);
    let dir = tempfile::tempdir().unwrap();
    let cp = for_auditors(&[&issuer, &chamber], dir.path()).await;
    let auditor = auditor(&issuer, &chamber).await;
    let ld = json!({"type": "VerifiablePresentation", "proof": {}});
    auditor.other_presentations.lock().unwrap().push(ld);
    assert!(sees(&cp, &auditor).await);
    assert_eq!(elsewhere(&cp, &auditor).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_credential_that_is_not_a_jwt_is_left_out() {
    let (issuer, chamber) = (Issuer::start().await, Issuer::start().await);
    let dir = tempfile::tempdir().unwrap();
    let cp = for_auditors(&[&issuer, &chamber], dir.path()).await;
    let auditor = auditor(&issuer, &chamber).await;
    let ld = json!({"type": ["VerifiableCredential", AUDITOR], "proof": {}});
    auditor.other_credentials.lock().unwrap().push(ld);
    assert!(sees(&cp, &auditor).await);
    assert_eq!(elsewhere(&cp, &auditor).await, StatusCode::UNAUTHORIZED);
}

/// Callers give up after 10 s: an optional credential that can't be checked in
/// time counts as missing, and the others still count.
#[tokio::test]
async fn a_silent_issuer_of_an_optional_credential_locks_no_one_out() {
    let (issuer, chamber) = (Issuer::start().await, Issuer::start().await);
    let slow = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let cp = for_auditors(&[&issuer, &chamber, &slow], dir.path()).await;
    chamber.faults.silent_list.store(true, Ordering::SeqCst);
    slow.faults.silent_document.store(true, Ordering::SeqCst);

    let caller = auditor(&issuer, &chamber).await;
    let other = slow.issue(caller.did(), AUDITOR);
    caller.credentials.lock().unwrap().push(other);
    let catalog = || async {
        let asked = std::time::Instant::now();
        let request = Some(catalog_request());
        let (status, body) = cp.dsp(&caller, "POST", "/catalog/request", request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(asked.elapsed() < Duration::from_secs(8));
        body.to_string().contains(ORDERS)
    };
    assert!(!catalog().await);
    let good = issuer.issue(caller.did(), AUDITOR);
    caller.credentials.lock().unwrap().push(good);
    assert!(catalog().await);
}

/// A caller can send any number of credentials that claim an optional type and
/// a trusted issuer: they must not become as many requests.
#[tokio::test]
async fn each_issuer_is_asked_once_and_only_so_many_are_checked() {
    let (issuer, chamber) = (Issuer::start().await, Issuer::start().await);
    let down = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let cp = for_auditors(&[&issuer, &chamber, &down], dir.path()).await;
    down.faults.down.store(true, Ordering::SeqCst);
    let caller = auditor(&issuer, &chamber).await;
    let good = caller.credentials.lock().unwrap().pop().unwrap();
    let request = || async {
        let request = Some(catalog_request());
        let (status, body) = cp.dsp(&caller, "POST", "/catalog/request", request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body.to_string().contains(ORDERS)
    };
    let fetches = |i: &Issuer| {
        let faults = &i.faults;
        let documents = faults.document_fetches.swap(0, Ordering::SeqCst);
        (documents, faults.list_fetches.swap(0, Ordering::SeqCst))
    };
    let send = |others: &[String], last: &str| {
        let membership = caller.credentials.lock().unwrap()[0].clone();
        let all = [&[membership], others, &[last.to_string()]].concat();
        *caller.credentials.lock().unwrap() = all;
    };

    // 49 that are no good, and one that is.
    let forged: Vec<String> = [&chamber, &down]
        .iter()
        .flat_map(|named| {
            let vc = named.issue(caller.did(), AUDITOR);
            let (_, _, claims) = decode_jws_unverified(&vc).unwrap();
            let forged = sign_jws(&claims, &caller.key.signing_key(), &named.key.own_key_id);
            vec![forged; 25]
        })
        .take(49)
        .collect();
    fetches(&chamber);
    send(&forged, &good);
    assert!(request().await);
    assert_eq!(fetches(&chamber), (1, 1));
    assert_eq!(fetches(&down), (1, 0));

    // Past the cap, even a good one is left out.
    let one_more = [&forged[..], &forged[..1]].concat();
    send(&one_more, &good);
    assert!(!request().await);

    // Several good ones share a list.
    let more = [(); 3].map(|()| chamber.issue(caller.did(), AUDITOR));
    fetches(&chamber);
    send(&more, &good);
    assert!(request().await);
    assert_eq!(fetches(&chamber), (1, 1));
}

/// An offer may ask for one too, and its agreement again at the transfer.
#[tokio::test]
async fn an_offer_and_its_transfers_may_need_it() {
    let (issuer, chamber) = (Issuer::start().await, Issuer::start().await);
    let dir = tempfile::tempdir().unwrap();
    let cp = ControlPlane::start_with(&[&issuer, &chamber], |c| {
        c.settings = Some(kept_in(dir.path()).unwrap());
        c.management = Some(ManagementConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            token: MANAGEMENT_TOKEN.to_string(),
        });
    })
    .await;
    ask_for(&cp, json!([AUDITOR])).await;
    let auditor = auditor(&issuer, &chamber).await;
    let right = format!("{AUDITOR}@{}", chamber.did());
    let permission = json!([{"action": "use", "constraint": [test("credential", "eq", right)]}]);
    let seed = control_plane_http::state::SEED_DATASET_ID;
    let mut dataset = cp.graph.dataset(seed).unwrap().unwrap();
    dataset.has_policy[0].permission = serde_json::from_value(permission.clone()).unwrap();

    // The agreement, made before the offer had the condition, is given it.
    let (provider_pid, agreement) = finalized_agreement(&cp, &auditor).await;
    let mut negotiation = cp.graph.negotiation(&provider_pid).unwrap().unwrap();
    negotiation.agreement.as_mut().unwrap().permission =
        serde_json::from_value(permission.clone()).unwrap();
    cp.graph.put_negotiation(&negotiation).unwrap();
    cp.graph.put_dataset(&dataset).unwrap();

    let mut offer = contract_request("urn:uuid:c2", None);
    offer["offer"]["permission"] = permission;
    let transfer = transfer_request("urn:uuid:t1", agreement["@id"].as_str().unwrap());
    for (shown, refused) in [(true, None), (false, Some((400, 403)))] {
        if !shown {
            auditor.granted.lock().unwrap().pop();
        }
        let (asked, sent) = refused.unwrap_or((201, 201));
        for (path, body, expected) in [
            ("/negotiations/request", &offer, asked),
            ("/transfers/request", &transfer, sent),
        ] {
            let (status, body) = cp.dsp(&auditor, "POST", path, Some(body.clone())).await;
            assert_eq!(status.as_u16(), expected, "{path}, shown: {shown}: {body}");
        }
    }
}

/// Nothing is asked that isn't used.
#[tokio::test]
async fn it_is_asked_for_only_where_a_policy_or_an_offer_is_applied() {
    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let cp = for_auditors(&[&issuer], dir.path()).await;
    let member = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    let get = "GET";
    for (method, path, body, expected) in [
        ("POST", "/catalog/request", Some(catalog_request()), true),
        (get, &*format!("/catalog/datasets/{ORDERS}"), None, true),
        (
            "POST",
            "/negotiations/request",
            Some(contract_request("urn:uuid:c1", None)),
            true,
        ),
        (
            "POST",
            "/negotiations/urn:uuid:p1/request",
            Some(contract_request("urn:uuid:c1", None)),
            true,
        ),
        (get, "/negotiations/urn:uuid:p1", None, false),
        (
            "POST",
            "/transfers/request",
            Some(transfer_request("urn:uuid:c1", "urn:uuid:a1")),
            true,
        ),
        (get, "/transfers/urn:uuid:p1", None, false),
    ] {
        member.queries.lock().unwrap().clear();
        cp.dsp(&member, method, path, body).await;
        let queries = member.queries.lock().unwrap().clone();
        assert_eq!(queries.len(), 1, "{path}");
        let asked = queries[0]["scope"].to_string().contains(AUDITOR);
        assert_eq!(asked, expected, "{method} {path}");
    }
}

#[tokio::test]
async fn the_setting_is_checked_and_kept() {
    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().to_path_buf();
    let cp = for_auditors(&[&issuer], &store).await;
    for wrong in [
        json!([MEMBERSHIP]),
        json!(["VerifiableCredential"]),
        json!([""]),
        json!(["a:b"]),
        json!(["a b"]),
    ] {
        let (status, body) = put(&cp, wrong.clone()).await;
        assert_eq!(status, 400, "{wrong}: {body}");
    }
    // EDC's hub refuses a query of more than 100 scopes: too long a list would
    // turn every caller away.
    let many: Vec<String> = (0..51).map(|n| format!("Credential{n}")).collect();
    assert_eq!(put(&cp, json!(many)).await.0, 400);
    let path = "/optional-credentials";
    let (status, _) = manage(&cp, "PUT", path, json!({"types": []})).await;
    assert!((400..500).contains(&status), "{status}");
    ask_for(&cp, json!([AUDITOR, "BankCredential"])).await;
    ask_for(&cp, json!(["BankCredential", "InsurerCredential"])).await;
    let kept = json!({"credentialTypes": ["BankCredential", "InsurerCredential"]});
    assert_eq!(
        manage(&cp, "GET", path, json!({})).await,
        (200, kept.clone())
    );

    // As a restart would find it.
    let copy = dir.path().join("copy");
    std::fs::create_dir(&copy).unwrap();
    for part in ["store", "secrets"] {
        copy_dir(&store.join(part), &copy.join(part));
    }
    let restarted =
        with_orders_and(&[&issuer], |c| c.settings = Some(kept_in(&copy).unwrap())).await;
    assert_eq!(
        manage(&restarted, "GET", path, json!({})).await,
        (200, kept)
    );
}

fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let to = to.join(entry.file_name());
        match entry.file_type().unwrap().is_dir() {
            true => copy_dir(&entry.path(), &to),
            false => drop(std::fs::copy(entry.path(), to).unwrap()),
        }
    }
}

/// One that would be required and optional is a mistake: refuse to start.
#[tokio::test]
async fn a_stored_setting_that_became_required_stops_the_start() {
    let issuer = Issuer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let hub = Consumer::start().await;
    let config = |scopes: &[&str]| {
        let mut dcp = dcp_config(&hub, &[&issuer]);
        let scope = |ty: &&str| format!("org.eclipse.dspace.dcp.vc.type:{ty}:read");
        dcp.required_scopes = scopes.iter().map(scope).collect();
        anyhow::Ok(Config {
            port: 0,
            dcp: Some(dcp),
            settings: Some(kept_in(dir.path())?),
            management: Some(ManagementConfig {
                bind: "127.0.0.1:0".parse().unwrap(),
                token: MANAGEMENT_TOKEN.to_string(),
            }),
            ..Config::default()
        })
    };
    let app = control_plane_http::build(config(&[MEMBERSHIP]).unwrap()).await;
    let (listener, router) = app.unwrap().management.unwrap();
    let url = format!(
        "http://{}/management/v1/optional-credentials",
        listener.local_addr().unwrap()
    );
    let server = tokio::spawn(async move { axum::serve(listener, router).await });
    let put = reqwest::Client::new()
        .put(url)
        .bearer_auth(MANAGEMENT_TOKEN)
        .json(&json!({"credentialTypes": [AUDITOR]}));
    assert_eq!(put.send().await.unwrap().status(), 200);
    server.abort();
    let _ = server.await;

    let mut refused = String::new();
    // The connection just served may hold the store a moment longer.
    for _ in 0..50 {
        refused = match config(&[MEMBERSHIP, AUDITOR]) {
            Ok(config) => match control_plane_http::build(config).await {
                Ok(_) => panic!("started"),
                Err(e) => format!("{e:#}"),
            },
            Err(held) => format!("{held:#}"),
        };
        if refused.contains(AUDITOR) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{refused}");
}

#[tokio::test]
async fn without_a_store_there_is_nowhere_to_keep_it() {
    let issuer = Issuer::start().await;
    let cp = with_orders_and(&[&issuer], |_| {}).await;
    let (status, body) = put(&cp, json!([AUDITOR])).await;
    assert_eq!(status, 409);
    assert!(body.to_string().contains("CONFIG_STORE_PATH"), "{body}");
    let none = json!({"credentialTypes": []});
    let path = "/optional-credentials";
    assert_eq!(manage(&cp, "GET", path, json!({})).await, (200, none));
}
