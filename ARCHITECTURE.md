# Architecture

- **Status:** Bootstrap, real endpoints wired and TCK-tested (see "TCK
  conformance snapshot" below). Not a full implementation.
- **Date:** 2026-09-19

This file records the scope of this project's bootstrap: what it
implements for real, what it stubs, and what it deliberately leaves out,
plus a real, date-stamped conformance run against the official Eclipse
Dataspace TCK.

## What Dataspace Protocol (DSP) is

DSP ([spec](https://eclipse-dataspace-protocol-base.github.io/DataspaceProtocol),
current TCK-supported version `2025-1`) is the wire protocol that lets
independent dataspace participants — Connectors — discover each other's
data offers, negotiate a usage policy, and drive a data transfer, without
either side needing to run the same software. It defines four protocol
surfaces, all covered by the [eclipse-dataspacetck/dsp-tck](https://github.com/eclipse-dataspacetck/dsp-tck)
conformance suite:

- **Metadata**: an unauthenticated `/.well-known/dspace-version` endpoint
  every Connector must expose, so a counter-party can discover which DSP
  version(s)/bindings it speaks (TCK group `MET`).
- **Catalog protocol**: how a Consumer requests a Provider's `Catalog`
  (datasets, their ODRL policies, and how to obtain them) (TCK group `CAT`).
- **Contract negotiation protocol**: the state machine by which a Consumer
  and Provider agree on a policy for a dataset, ending in a signed
  `Agreement` (TCK groups `CN` provider, `CN_C` consumer).
- **Transfer process protocol**: the state machine that starts, suspends,
  completes, or terminates the actual data movement coordinated by the
  control plane (the data plane itself is out of scope of DSP) (TCK groups
  `TP` provider, `TP_C` consumer).

This project implements a **connector control plane**: the message
handling and state machines behind those four surfaces. It is not a data
plane, but can drive separate ones, such as sibling project
[`ds-sql-dps-rs`](https://github.com/ds-labs-org/ds-sql-dps-rs): see "Data
Plane Signaling" below. It is not a DCP Credential Service. It is a DCP
verifier: see "DCP authentication" below.

## Scope

### Implemented for real

- **Metadata** (`crates/control-plane-http/src/metadata.rs`): the
  `/.well-known/dspace-version` endpoint, returning a real
  `VersionResponse` with one `2025-1`/`HTTPS` entry. This is the one
  surface expected to pass its whole TCK group outright — see "TCK
  conformance snapshot".
- **Wire message shapes** (`crates/control-plane-core`): real,
  spec-correct JSON envelopes for every message type in all four
  protocols — `@context`/`@type` plus the exact property names and
  nesting the spec's own `artifacts/src/main/resources/**/example/*.json`
  fixtures show (fetched from the
  [`eclipse-dataspace-protocol-base/DataspaceProtocol`](https://github.com/eclipse-dataspace-protocol-base/DataspaceProtocol)
  repo while building this project) — not placeholder JSON blobs invented
  from the prose alone.
- **`ContractNegotiation` and `TransferProcess` state machines**
  (`crates/control-plane-core/src/{negotiation,transfer}.rs`): real
  transition validation (`is_valid_transition`), rejecting an
  out-of-sequence state change rather than silently accepting it. See each
  module's doc comment for an honesty note: the spec's normative state
  diagrams are rendered PNG images in the spec repo, not machine-readable
  source, so the transition graphs here are reconstructed from the spec's
  *prose* description of each state and message type. If that
  reconstruction turns out to disagree with the diagram on some edge, that
  is a documented risk of this bootstrap, not a silent guess.
- **Catalog protocol HTTP surface** (`crates/control-plane-http/src/catalog.rs`):
  `POST {dsp}/catalog/request` and `GET {dsp}/catalog/datasets/:id`,
  serving the datasets in the settings graph (see "Contreforts: settings
  and runtime persistence"), each a real DCAT/ODRL-shaped
  `Dataset`/`Offer`/`Distribution`/`DataService`.
- **Contract negotiation HTTP surface, Provider role**
  (`crates/control-plane-http/src/negotiation.rs`): all six Provider path
  bindings (`GET .../:providerPid`, `POST .../request`,
  `POST .../:providerPid/request`, `.../events`,
  `.../agreement/verification`, `.../termination`), each driving the real
  state machine and returning a real `ContractNegotiationError` with an
  appropriate HTTP status (400 for an invalid transition, 404 for an
  unknown `providerPid`) rather than a bare status code.
- **Transfer process HTTP surface, Provider role**
  (`crates/control-plane-http/src/transfer.rs`): all six Provider path
  bindings (`GET .../:providerPid`, `POST .../request`, `.../start`,
  `.../completion`, `.../termination`, `.../suspension`), same real
  state-machine-plus-error-body treatment. `POST .../transfers/request`
  is a 400 `TransferError` unless its `agreementId` names an agreement
  this connector has finalized (see "Negotiation progression").
- **Negotiation progression** (2026-10-16): the Provider moves a
  negotiation on by itself. After a `ContractRequestMessage` that carries
  a `callbackAddress`, it builds an `Agreement` from the offer (its rules,
  its `target`, this connector's `agent_id` as assigner), stores it,
  moves to `AGREED` and only then sends the `ContractAgreementMessage` to
  `{callbackAddress}/negotiations/:consumerPid/agreement` (the pid
  percent-encoded as one segment; a request whose `callbackAddress` is not
  a plain `http(s)` URL without query or fragment, or whose `consumerPid`
  is `.` or `..`, is a 400). A consumer
  `ACCEPTED` event does the same. After the Consumer's verification it
  moves to `FINALIZED` and sends the `FINALIZED` event to
  `.../:consumerPid/events`. An agreement grants transfers only once its
  negotiation is `FINALIZED` (`ControlPlaneGraph::agreement`). The
  Agreement can reach the Consumer before it has processed the ACK of its
  request, so a failed delivery is tried again after 0.2, 0.4 and 0.8 s
  while the negotiation is still `AGREED`. If the
  agreement still cannot be delivered the Provider terminates the negotiation,
  unless the Consumer has verified it meanwhile (it is no longer
  `AGREED`), and sends a best-effort `ContractNegotiationTerminationMessage` to
  `.../:consumerPid/termination` (the Consumer may have stored the
  Agreement despite the failure, e.g. after a timeout); a later Consumer
  termination of it is a 200, not an error. Without a
  `callbackAddress` the negotiation stays `REQUESTED`. A Consumer may
  repeat its verification: the reply is a 200, and a negotiation still
  `VERIFIED` is finalized then. At startup the Provider resumes its own
  steps that a restart or a crash cut short (`negotiation::resume`): it
  agrees to `REQUESTED`/`ACCEPTED` negotiations with a `callbackAddress`,
  sends an `AGREED` negotiation's Agreement again (terminating as above
  if that fails), and finalizes `VERIFIED` ones. Callbacks
  (`crates/control-plane-http/src/callback.rs`) never follow redirects and
  give up after 10 s. The callback address is whatever the requester
  sent; with DCP on that requester is authenticated, and each callback
  carries a token the Consumer can verify (see "DCP authentication").

- **Consumer role** (2026-12-24, `consumer.rs`, `management.rs`):
  negotiations and transfers this connector asks other participants for,
  and all the Consumer callback bindings. See "The consumer role".

### Stubbed

- **Answer to an offer**: yes or no. The Provider agrees to an offer that the
  dataset publishes and whose conditions the caller meets (see "Which offers
  the Provider agrees to"), and refuses any other. Offers with a term that the model
  cannot hold (anything but the three kinds of rules, their `action` and `constraint`,
  and who offers it to whom) are refused
  with a 400 `ContractNegotiationError` rather than agreed without them,
  as are offers with neither a `permission` nor a `prohibition`, which
  the DSP Offer and Agreement schemas require. It never counter-offers and never terminates on its
  own except when an agreement cannot be delivered. Since it never sends
  an Offer, a Consumer counter-request (`POST
  /negotiations/:providerPid/request`) is refused with a 400
  `ContractNegotiationError`: the spec allows one only from `OFFERED`.
- **Agreement assignee with DCP off**: without DCP the Consumer has no
  verified participant id, so the Agreement's `assignee` is its
  `consumerPid` and nothing binds an agreement to a participant: anyone
  who learns a finalized agreement id can open a transfer under it. With
  DCP on, the `assignee` is the authenticated DID and only that
  participant can use it (see "DCP authentication").
- **Other properties of a dataset** (2026-12-29): a dataset can say more of
  itself in a vocabulary that isn't
  the catalog's. DCAT allows such properties. They are stored as text on the
  dataset's node and published as they are. The name must be a full IRI
  (`http`, `https` or `urn`) and the value a text, because JSON-LD drops or
  changes the rest. A term of DCAT, Dublin Core, ODRL, RDF, DSP or this
  project's own vocabulary is refused: `dscp:accessPolicy` would change who
  sees the dataset. What can't be published is refused, not dropped.
- **The service behind a dataset** (2026-12-29): what a data plane offers is
  described as DCAT has it. The dataset has a `dcterms:relation` to a
  `dcat:DataService`, which says `dcat:servesDataset` this dataset and has a
  `dcat:endpointDescription`. That is a resource, not a text: it has a
  `dcterms:conformsTo` (the version of OpenAPI) and the text itself in Gaia-X's
  `formalDescription`. This isn't the `accessService` of a distribution. The
  Dataspace Protocol keeps that one for the endpoint where a contract is
  negotiated, and every dataset of the connector shares it. The service has no
  `endpointURL`: a consumer gets the address with its access. It is parsed by
  the JSON-LD parser of Oxigraph, so any spelling with full IRIs or the
  prefixes `dcat`, `dct` and `dcterms` is accepted, and published with full
  IRIs. A service with anything more or less is refused.
- **Catalog seeding**: a fresh settings graph is seeded with exactly one
  dataset id (`urn:uuid:control-plane-rs-seed-dataset`); more can be added
  only through the Contreforts connector (the management API is for the
  consumer role and for access policies). `crates/control-plane-http/tests/dsp.tck.properties`
  uses the TCK's own documented `CAT_<NN>_DATASETID` per-test override to
  point `CAT:01-01`/`CAT:01-02` at this fixed id, which is what lets the
  whole `CAT` group pass — see "TCK conformance snapshot". The TCK's
  analogous `CN_<NN>_DATASETID`/`CN_<NN>_OFFERID` overrides are not
  similarly leveraged, since `CN`'s failures are not about dataset-id
  matching (see "Negotiation progression" above).

### Out of scope for this pass

- **JSON-LD processing**: messages are read/written as plain, hand-built
  JSON matching the shape the real `2025-1` context would compact *to* —
  there is no JSON-LD expansion/compaction library in the loop. The TCK
  itself does perform real JSON-LD processing against the live context
  document, which is how e.g. a bare `"REQUESTED"` string in this
  project's response is correctly resolved by the TCK to
  `https://w3id.org/dspace/2025/1/REQUESTED` — see the conformance run
  below.
- **ODRL logical constraint groups** (`odrl:and`/`odrl:or`/`odrl:xone`/`odrl:andSequence`)
  — only the flat, atomic `leftOperand`/`operator`/`rightOperand` shape is
  modeled.
- **Pagination, filtering, compression** on the catalog endpoint.
- **Authentication with DCP off** (the default, and how the DSP TCK runs,
  since the TCK cannot mint DCP tokens): the `Authorization` header is
  ignored and startup logs a warning that the DSP endpoints are
  unauthenticated. With DCP on, see "DCP authentication" for what is
  checked and its known gaps.

## DCP authentication

**2026-10-24.** With `DCP_DID` set (see README for the `DCP_*`
settings), the control plane authenticates the counterparty of every
DSP request with the [Decentralized Claims Protocol](https://github.com/eclipse-dataspace-dcp/decentralized-claims-protocol),
as a verifier, and interoperates with
[`ds-identity-hub-rs`](https://github.com/ds-labs-org/ds-identity-hub-rs)
as the Consumer's Credential Service. The verifier lives in
`crates/control-plane-dcp` (no axum), ported from the hub's `auth.rs`,
`outbound.rs`, `validation.rs` and `SeenJtiCache`, on `ds-dcp-core-rs`
pinned at the hub's rev (`5a6cf32`). `control-plane-graph`'s
`sha2 = "0.11"` guard gives `spareval` the version that it needs: the tests
also bring `sha2` 0.10, through `testcontainers`.

**What a request must carry.** `Authorization: Bearer <SI token>`, a
Self-Issued ID Token the Consumer signed (ES256) with a key of its
`did:web` DID. `Dcp::verify_self_issued_token` checks, in this order: the
DID's host is on the outbound allow-list (before anything is fetched),
the resolved DID document has the `kid`'s key and lists it under
`capabilityInvocation`, the signature, `iss == sub`, `aud` names the
control plane's DID (a string or a list), `exp`, `nbf`/`iat` not in the
future (30 s leeway), and `jti`, which is required (the hub accepts a
token without one; replay protection needs it) and refused when seen
before (a capped cache of 16384). Its `token` claim, the Consumer's
access token for its own Credential Service, is required too.

**Credentials.** `Dcp::verify_credentials` takes the `CredentialService`
endpoint from the Consumer's DID document (on the allow-list, `https`
unless `DCP_INSECURE_HTTP`), and sends `POST {endpoint}/presentations/query`
with `Authorization: Bearer <an SI token of this participant>` (`iss` =
`sub` = its DID, `aud` the Consumer's DID, the Consumer's access token
forwarded as is as `token`) and a `PresentationQueryMessage` with the
required `scope`. The message carries `type`, not `@type` as
`dcp_core::PresentationQueryMessage` serializes it: the hub's
`presentation_query` requires `type`, so the body is built here. The
answer (at most 1 MiB, no redirects, 10 s timeout) must hold at least one
JWT VP, and every one is checked: signed by a key of the Consumer's DID
document, `iss` the Consumer, `aud` the control plane, not expired, its
`holder` (if any) the Consumer. Every JWT VC in it is checked too, and
one failing fails the request: its issuer (`issuer`, agreeing with
`iss`) on `DCP_TRUSTED_ISSUERS` before its DID is resolved (an
empty list trusts nobody), its signature by a key of the issuer's DID
document, its subject (`sub` and `credentialSubject.id`) the Consumer,
not expired (`exp`, `validUntil`, `expirationDate`), already valid (`nbf`,
`validFrom`, `issuanceDate`), and not revoked (below). Each required scope
`org.eclipse.dspace.dcp.vc.type:<Type>[:<suffix>]` needs a verified
credential of type `<Type>`. The hosts of trusted issuers are added to
`DCP_ALLOWED_HOSTS`; counterparties' hosts must be listed.

**Data models** (2026-12-25). Both DCP profiles are accepted, each
presentation holding credentials of its own data model only:

- `vc20-bssl/jwt`, VC Data Model 2.0: the JWT's payload is the credential or
  presentation, and a presentation holds each credential as an
  `EnvelopedVerifiableCredential`. EDC's hub by default puts the presentation
  in a second signed JWT, an `EnvelopedVerifiablePresentation`; both JWTs are
  then checked in full.
- `vc11-sl2021/jwt`, VC 1.1 (`vc`/`vp` claims): legacy, behind the `vc11` Cargo
  feature, on by default. Without it these are refused, and so are
  `StatusList2021` entries.

**Revocation** (2026-12-25, `src/status.rs`). Each `credentialStatus` entry
(`BitstringStatusListEntry` or `StatusList2021Entry`) is looked up in the list
it names. The list is a credential too: from a trusted issuer, signed, valid
now, and for the same purpose. Its URL must be `https` (unless
`DCP_INSECURE_HTTP`) on an allowed host, which the trusted issuers' hosts are.
Any set bit refuses the credential, whatever the purpose. As in EDC, so does a
status that can't be determined: a list that can't be read, an unknown entry
type, a `statusSize` other than 1, an index outside the list, a Bitstring list
under 131072 bits. A list is read up to 4 MiB, and 8 MiB decompressed. So
**while an issuer's list is unreachable, holders of its credentials are
refused**, as they already were while its DID document was. A credential
without a `credentialStatus` can't be revoked, and is accepted.

**Where it applies.** A route layer (`crates/control-plane-http/src/auth.rs`)
on every catalog, negotiation and transfer route runs both checks before
the body is read; a failure is a 401 with the protocol's own error body
(`CatalogError`, `ContractNegotiationError` with the path's
`providerPid` or a minted one, `TransferError`) and
`WWW-Authenticate: Bearer`. `/.well-known/dspace-version` is public. If
this participant's own token service fails, the caller can't be checked:
that is a 503, so that it tries again.

**Its own tokens** (2026-12-24, `crates/control-plane-dcp/src/sts.rs`). A
participant has one DID, whose key and credentials are in its identity hub.
The control plane has no key: it asks the hub's token service for each
token, with a client id and a secret. Until this date it had a DID and a key
of its own, and so no credentials; nobody with DCP on could accept its
requests.

- Every message it sends, callbacks to a Consumer included, carries a new
  token with an access token to the credentials in `DCP_PRESENTED_SCOPES`.
- The query for a counterparty's credentials passes on the access token that
  counterparty sent.
- A token of another DID than `DCP_DID` is refused here, with a message that
  names both.
- If the token service fails, the message is tried again for up to 8
  seconds, like one the other side answers with a 503.

This follows EDC 1.0.0, read at its `v1.0.0` tag:

| | EDC Connector |
|---|---|
| The token's issuer must be the holder of the presentation | `DcpIdentityService.java:176`, `215-226` |
| A message without an access token is refused, whichever it is | `DcpCoreExtension.java:211` |
| The control plane has a token URL, a client id and a secret | `StsRemoteClientExtension.java:37-42` |
| The form it sends | `RemoteSecureTokenService.java:37-86` |
| 503 when its own token can't be had | `DefaultPresentationRequestService.java:65-70`, `ProtocolTokenValidatorImpl.java:79-83` |
| The agreement's `assigner` is the DID in the provider's token | `ContractValidationServiceImpl.java:136` |

EDC can also sign in the control plane, with a key from its vault
(`SignatureSecureTokenService`), still as the participant's one DID. That is
not offered here: the key would be in two places.

**Binding.** The authenticated DID is stored on the negotiation and on
the transfer (`dscp:participantDid` in the runtime graph). The
Agreement's `assignee` is that DID, its `assigner` this participant's. Every later message on a negotiation
(GET, events, verification, counter-request, termination) and on a
transfer (GET, start, completion, suspension, termination) must come
from the same participant, checked inside the same store write, or it is
a 403 that does not disclose the owner's `consumerPid`. A transfer
request needs a finalized agreement whose `assignee` is the caller: 403
`TransferError` otherwise (400 as before when there is no finalized
agreement with that id). A record made with DCP off is bound to no one,
so once DCP is on nobody may use it. Callbacks to the Consumer carry
`Authorization: Bearer <SI token of this participant, aud the
counterparty's DID>`, fresh per request, also when `negotiation::resume`
sends them after a restart. With DCP off none of this applies and
behaviour is as before.

**Tests.** `crates/control-plane-dcp/src/tests.rs` (token checks against
a stand-in did:web server, outbound policy, jti cache, token service,
credential claim checks) and `crates/control-plane-http/tests/dcp_auth.rs`
(stand-in consumer DID, Credential Service checking the control plane's
token as the hub does, callback receiver and issuers on loopback: each
401 case, the full flow to FINALIZED and a 201 transfer, the 403s for
another participant, callbacks' tokens, resume, DCP off, and two control
planes negotiating with each other). One more test there, not in CI, does the
last with two real `ds-identity-hub-rs` processes (see its doc); it needs a
hub whose token service signs as the participant.

**Known gaps.** A transfer with EDC has not been run with DCP on (the
negotiation has, see "Exchanges with EDC 1.0.0"). A Consumer here checks who
the Provider is, not its credentials. Only `did:web`. Only JWT VCs and VPs, no Linked Data proofs. Only `scope`, no
`presentationDefinition`. No trust registry: a
trusted issuer is trusted for every credential type. A DID document's
`id` is not compared with the DID (`dcp_core::DidDocument` does not read
it), and VP/VC keys need only be in `verificationMethod`, not under
`assertionMethod`. Nothing is kept between requests: each DSP request resolves
the Consumer's DID, queries its Credential Service, and resolves the DID and
fetches the status list of each credential's issuer, each once (so a revocation
counts from the next request; EDC caches lists), and each message sent asks for
a token. The
jti cache is in memory and capped, so it forgets on restart.

## Who sees a dataset

**2026-12-25.** The Cargo feature `catalog-access-policy`, off by default
(`access.rs`; the README has the policy format). `ds-odrl-engine-rs` decides
and no rule is written here: this control plane checks the policy, says who
asks and applies the answer, and everything but "allow" hides the dataset.

- **A build choice, not a setting**, so a deployment can't turn it off by
  mistake. The other direction is guarded at startup: a build without it
  refuses a store that holds access policies.
- **Checked when written and again when used.** The engine takes a constraint on
  an operand it isn't given as not met, which would silently undo a prohibition.
  So every operand of the profile is always given, and any other term is an
  error. It runs with `behaviour: closed`: open, a policy without a permission
  would allow.
- **Read by the engine's own adapter** (2026-12-29, `policies.rs`), as the offers
  are: `ingest_policy_strict` refuses what the engine would apply otherwise than it
  is written. What this control plane adds is in `conditions.rs`. An access policy
  may be written in any of JSON-LD's ways, such as those of the editor
  `ds-prose-rs`; what is stored is what was read.
- **An action of its own, `access`**: ODRL has none for being shown an asset.
  `read` and `use` would be rights to its data if the policy were ever taken for
  an offer. Tractus-X makes the same split.
- **Negotiation too**, first request and counter-request. Otherwise a dataset
  that is hidden could be had by whoever learns its id. A transfer needs only
  its agreement.
- **The store** has each policy as a `dscp:AccessPolicy` node, which a dataset
  points at with `dscp:accessPolicy`. Pushing the dataset again keeps the link,
  removing it drops it. The Contreforts connector shows neither.
- **Not covered**: whether the caller is a service or an agent, its persona or
  its tool (no credential defines them yet).

### Optional credentials

**2026-12-26.** Feature `optional-credentials`, off by default; it brings
`catalog-access-policy`. The verifier's part is in `control-plane-dcp`
(`Dcp::authenticate_asking`), the setting's in
`crates/control-plane-http/src/optional.rs`.

- **One query.** The required and optional scopes go in the same
  `PresentationQueryMessage`. A Credential Service answers with what the access
  token grants and leaves the rest out, so asking for more refuses no one (EDC's
  hub 1.0.0 and `ds-identity-hub-rs` both do).
- **What is left out**: a credential that fails a check and claims an optional
  type and no required one, and, when optional types are asked, a presentation or
  credential that isn't a JWT and a presentation of a data model this build
  doesn't support (a hub sends one per data model or format, so asking for more
  can bring one). Any other failure still refuses the caller.
- **Bounded**, since a caller chooses what it sends and gives up after 10 s:
  optional credentials are checked after the others, 10 at a time, with 3 s for
  all and 50 at most.
- **Only where it is used.** The catalog and contract request routes have a layer
  of their own (`auth::authenticate_for_access`), as has the transfer request,
  where the conditions of the agreement are judged; the others ask for the
  required scopes only.
- **No rule in favour of lacking a credential.** A caller can always leave one
  out, so `conditions.rs` refuses, in policies and offers, a permission on not having it and a prohibition on
  having it.
- **The list** is kept with the settings (see "Where the settings are"), one entry
  per type.
- **EDC as a provider** refuses a caller lacking any type it asks for. Doing the
  same there takes an extension.

## Which offers the Provider agrees to

**2026-12-26.** `offers.rs`; the README says what an operator needs to know.
`ds-odrl-engine-rs` decides whether conditions are met, on the same operands as
the access policies (`conditions.rs`, which is why the engine is no longer
optional).

- **The offer sent is compared with the published ones**, and only the
  published terms can end in an agreement. Ids must be equal, rules may be in
  another order, `odrl:` prefixes don't count. Nor does the way an operand is
  written: EDC sends `["x"]` back as `"x"`, and `true` as `"true"`.
- **Terms the model can't hold are not published**: `push` and `update` refuse
  an offer with an `assignee`, a `duty` or any other key that would be left out,
  since the offer published would be another one.
- **Every action the permissions name must be allowed**, since agreeing gives
  them all, and there must be one. Actions are declared with those that ODRL
  includes them in (`display` in `play`, then `use`), so that a prohibition of
  `use` also forbids `read`. The other way round it doesn't: "use, but don't
  distribute" is agreed to, and the prohibition is for the data plane to apply.
- **What can't be checked is refused**: an unknown operand, an operator or a
  value that doesn't fit, any obligation, and conditions about the caller with
  DCP off, where "not this participant" would be true of everyone. A published
  offer refused for this is logged as a warning, since no one can have it.
- **`OFFER_TERMS_CHECKED_LATER`** names the exceptions. In a permission, such a
  constraint is taken as met and those beside it are still judged. A
  prohibition with one is not applied at all here: it can't be said to apply
  yet. Naming a term that is judged here stops the startup.
- **A refusal is the answer to the request** (400), before anything is stored,
  so there is no negotiation to terminate. The consumer is told which check
  failed, not the claims it was judged on.
- **A transfer request is judged again**, on the rules of its agreement: a date
  may have passed, or a credential been lost.

Known gaps: a transfer that is resumed is not judged again; negotiations that
were already open when this version is first started are agreed to as before;
an offer that tests a credential type no caller is asked for is not noticed at
the start, as an access policy is.

## The consumer role

**2026-12-24.** Two sides meet in `consumer.rs`:

- **This participant's own systems** use the management API
  (`management.rs`), on a listener of its own (`MANAGEMENT_BIND`) that
  always needs the `MANAGEMENT_TOKEN`: who holds it decides what this
  participant agrees to, and can read tokens for others' data. It is not
  EDC's management API.
- **The provider** answers at `{dsp}/callback`, the `callbackAddress` of
  every request. With DCP on, only the provider a process was started with
  is heard. It needs a valid token but no credentials: this participant
  chose it by its DID.

| Management API (`/management/v1`) | |
|---|---|
| `POST /catalog` | `{providerId, providerAddress}`: the provider's catalog, as it sends it. |
| `POST /negotiations` | `{providerId, providerAddress, offer, autoVerify}`; 201 with the `id`, this side's `consumerPid`. The provider is asked in the background. |
| `GET /negotiations`, `/negotiations/:id` | State, offers, agreement and, in `error`, why it ended or why the last step failed. |
| `POST /negotiations/:id/{accept,request,verify,terminate}` | Accept the provider's counter-offer, answer it with another (`{offer}`), verify the agreement, give up. |
| `POST /transfers` | `{agreementId, format}`, under an agreement obtained here. |
| `GET /transfers`, `/transfers/:id` | |
| `GET /transfers/:id/data-address` | Where to fetch the data, with its token, while the transfer is `STARTED` and no data plane has it. |
| `POST /transfers/:id/{suspend,resume,complete,terminate}` | |

A command answers 409 if the state does not allow it and 502 if the
provider did not take it. The change is stored before the message leaves,
since a provider may act on it before its HTTP response is back, and undone
on a 502. Only a termination stands whatever the provider answers. A 503 is
not a refusal but "not yet": the message is sent again, for up to 8 s.
A provider may repeat its messages too: one that is already taken is a 200.

**An agreement is verified only if it is what was asked for**: the same
dataset and the same permissions, prohibitions and obligations as the offer
requested or accepted last, in any order; with DCP on, granted to this
connector's DID. Any other ends the negotiation, and so does one with terms
the model can't hold. A matching one is verified at once, unless the
negotiation was started with `autoVerify: false`. A counter-offer always
waits for a decision.

**The two roles are separate in the store.** Consumer records have types of
their own (`dscp:ConsumerNegotiation`, `dscp:ConsumerTransfer`), so an
agreement obtained from another participant never grants a transfer from
this one. The Contreforts connector only shows the provider's.

**Data.** With signaling on, a registered data plane must serve the
`format`. It is asked to `prepare` before the provider is asked for
anything, told `started` with the address the provider sends, and then
follows the transfer. For a push transfer its reply to `prepare` says where
the data must go. Without signaling the caller fetches the data itself: the
address is kept in memory only, so after a restart the transfer has to be
suspended and resumed to get another.

**After a restart**, a request the provider had not answered is given up
(repeating it could make two), an agreement still to be verified is
verified, and an acceptance or a verification that may not have left is sent
again.

Known gaps: with DCP on see "DCP authentication", Known gaps; a provider
can't start a negotiation with its own offer; a caller finds out by asking,
nothing notifies it.

## Data Plane Signaling

**2026-12-24.** With `SIGNALING_BIND` set, the control plane runs the data
flow of each transfer on a registered data plane, per
[Data Plane Signaling](https://eclipse-dataplane-signaling.github.io/dataplane-signaling/HEAD/)
`1.0-RC4`. This section is about the provider side; for the consumer's see
"The consumer role". `flow.rs` sends the signals and `signaling.rs`
serves the endpoints data planes call, on a listener of its own that
always needs the `SIGNALING_TOKEN`.

| DSP | Data plane | Then |
|---|---|---|
| `TransferRequestMessage` | `POST /dataflows/start` | `200 STARTED`: the transfer is `STARTED` and the consumer is sent a `TransferStartMessage` with the `DataAddress`. `202 STARTING`: the same once the data plane calls `.../dataflow/started`. Otherwise: `TERMINATED`, and the consumer is told. |
| suspension | `.../suspend` | `SUSPENDED` once the data plane has done it; if it fails, 502 and no change. |
| start (from `SUSPENDED`) | `.../resume` | `STARTED`, and the consumer is sent the new `DataAddress`, if any; if it fails, 502 and no change. |
| completion | `.../completed` | `COMPLETED` at once; the signal follows. If the data plane refuses it, the flow is terminated instead. |
| termination | `.../terminate` | `TERMINATED` at once; the signal follows. |
| (sent to the consumer) | calls `.../dataflow/completed` | `COMPLETED`, and the consumer is told. |
| | calls `.../dataflow/errored` | Logged only: the specification forbids a state change and telling the consumer. |

**A flow must not outlive its transfer**, because its address gives access
to data. The signal that ends a flow is repeated until the data plane takes
it (0.2 s, doubling up to a minute), also for a transfer that ended while
its flow was starting. How far each flow is (`dscp:flowProgress`:
`STARTING`, `ACCEPTED`, `OPEN`, `CLOSED`) is stored with the transfer, so a
restart picks this up. A data plane with flows that are not `CLOSED` can't
be unregistered (409), and eviction takes those transfers last.

Addresses are not stored, since they usually hold a token. So a transfer
whose consumer had not received its address when the process stopped is
terminated at the next start, unless the data plane is still `STARTING` it.

A transfer request must carry a usable `callbackAddress` and a `format`
that is a `profile` of a registered data plane (400 otherwise). If several
serve it, always the same one is used: there is no load balancing.

Known gaps:

- **Calls to data planes are not authenticated.** A registration that asks
  for it (`authorization`) is refused with a 400 rather than ignored.
  Protect the data planes' signaling endpoints on the network.
- **One token for all data planes**: any of them can report on, or read the
  agreement of, another's flows.
- **Policies are evaluated when the transfer is requested**, not when it is
  resumed or while its flow runs.
- An address sent after a resume is not sent again if the process stops
  before the consumer has it; the consumer can suspend and resume again.
- `ds-sql-dps-rs` as of this writing registers in an older format (register
  it by hand, with `/api/v1` at the end of its endpoint), refuses to
  suspend, and **keeps serving data after `completed`** (it revokes its
  token only on a termination; a fix is on its way there).

## Contreforts: settings and runtime persistence

**2026-10-14:** the catalog and all negotiation/transfer-process state moved
off `Mutex<HashMap<...>>` and into an RDF store built on
[Contreforts](https://github.com/contreforts-ai), following the pattern
`ds-sql-dps-rs` and `ds-identity-hub-rs` already use, at the same pinned
upstream commit, so all three connectors are directly comparable.

**Vendoring:** `vendor/contreforts-core` is a git submodule pinned to
`95a49404a60024a5b432b17f7a7c299a3dac9c3f` (upstream publishes no tags),
and a workspace member that inherits `version`/`edition` from the root
`Cargo.toml`, as its manifest expects. Clone with
`git clone --recurse-submodules`, or run `git submodule update --init`
in an existing checkout; `.github/workflows/ci.yml` checks it out with
`submodules: true`.

**The store (`crates/control-plane-graph`):** one embedded store
with two named graphs, split the way Contreforts' own `CONFIG_GRAPH`
separates configuration from synced data:

- **Settings graph** (`urn:ds-control-plane-rs:graph:settings`): the
  connector's identity (`dspace:participantId`, base URL, DSP path, catalog
  id, its own `dcat:DataService` and `dcat:endpointURL`) and every catalog
  dataset as a `dcat:Dataset` with its ODRL offers (`odrl:hasPolicy`),
  `dcat:Distribution`s and a `dcterms:modified` timestamp (a dataset
  stored before datasets were timestamped reads as modified at the Unix
  epoch). Datasets and data services are named by their own
  `@id` IRIs, so the graph is SPARQL-addressable by the same ids the
  catalog serves. Distributions point at their data service by IRI, so a
  new base URL rewrites one `dcat:endpointURL` triple, not every dataset.
- **Runtime graph** (`urn:ds-control-plane-rs:graph:runtime`): one node per
  contract negotiation and transfer process, named by its `providerPid`,
  typed `dspace:ContractNegotiation`/`dspace:TransferProcess`, with its
  state as the real DSP state IRI (`dspace:REQUESTED`, ...), the offer and
  agreement as ODRL nodes, the DCP-authenticated participant
  (`dscp:participantDid`, absent with DCP off), and a `dcterms:modified`
  timestamp.

Vocabulary is real DSP (`https://w3id.org/dspace/2025/1/`), DCAT, Dublin
Core and ODRL wherever a term exists, plus this project's own
`https://ds42.org/ontologies/ds-control-plane-rs#` (`dscp:`) for connector
settings, `dscp:order` (array order, which plain RDF loses; same reason as
the siblings' `ds:order`) and `dscp:policyId`. A policy's `@id` is a
literal on a blank node rather than the node's IRI because offer ids come
from the counterparty, and two negotiations quoting one id must not share
a node. `rightOperand` is stored as an `rdf:JSON` literal so any JSON value
round-trips exactly.

Request input never reaches a SPARQL string: a `providerPid` or dataset id
from an HTTP path becomes a `NamedNode` (an invalid IRI is simply "not
found") matched with `quads_for_pattern`, and everything else a
counterparty sends is a plain literal. Each write replaces a record's node
and the blank nodes under it in one transaction, under a write lock, so
`update_negotiation`/`update_transfer` are atomic read-modify-writes.
Getters hold the same lock (an `RwLock`) for reading: the store takes a new
snapshot on every `quads_for_pattern`, and a record is decoded with many of
them, so an unguarded read racing a rewrite could list blank children that
are already gone and fail with `GraphError::Missing`. Reads run alongside
each other but wait for an in-flight write. Since every graph call
blocks, HTTP handlers make them through `AppState::with_graph`, which runs
them on Tokio's blocking pool: a handler waiting on the lock or on a
commit to disk never parks a worker thread, so requests that don't touch
the store are still served while it is busy.
Datasets, data services and the settings node share the settings graph, so
`put_dataset` and `put_settings` first check that no IRI they are about to
replace is the settings node or already typed as another kind of record
(a dataset id naming a data service, an `accessService` naming a dataset or
its own dataset): such a write fails with `GraphError::Conflict` (a
`Config` error through Contreforts) and nothing is written. A data service
node is shared by every distribution that names it, so `put_dataset` only
adds data services that do not exist yet and never rewrites one: a pushed
`accessService` whose `endpointURL` differs from the stored node (including
the connector's own, which only `put_settings` writes) or from another
distribution in the same push is a `GraphError::Conflict` too. A dataset
and its new data services are written in one transaction.

**Persistence:** set `GRAPH_STORE_PATH` (the variable Contreforts' own
`GraphConfig` reads) to a directory and the store is on disk:
the catalog, negotiations and transfer processes survive a restart
(`crates/control-plane-http/tests/persistence.rs` drives the real router,
restarts on the same directory and reads everything back, including
negotiations a restart caught in flight, which are resumed). Unset, the
store is in memory as before. Every write is synced to disk (fsync)
before it returns, so nothing is acknowledged to another participant that a
power loss could undo. If the sync fails (a full disk), the request fails and
readers don't see the change, but it may be there after a restart; the store
refuses writes until then. The storage is
[contreforts-oxdb](https://github.com/contreforts-ai/contreforts-oxdb), in pure
Rust, with its feature `keyed-hash` since counterparties write to it.
Only one process can hold a store directory open:
while the server runs, a separate process cannot open `GRAPH_STORE_PATH`
(and an in-memory store cannot be shared at all). Connector writes to a
running server therefore go through the server's own handle, `App::graph`
(`ControlPlaneConnector::new(app.graph.clone())` in-process, as
`crates/control-plane-http/tests/connector.rs` does), and the catalog
serves them at once; a separate driver process can only write while the
server is stopped.

**Damaged records:** writes reject id collisions, but a record can still
come back unreadable (an older release, a hand edit). List reads
(`datasets()`, `negotiations()`, `transfers()`, and so the catalog and
the Contreforts pulls) skip such a record with a `tracing::warn` instead
of failing; a lookup of that one record still returns the error. Startup
only counts records by `rdf:type` (for its log line and the seeding
check), so it neither decodes every record nor fails on a damaged one.

**What is settings and what is deployment:** the connector's identity
(`AGENT_ID`, `BASE_URL`, `DSP_PATH`) describes the deployment, so it comes
from the settings below and is rewritten into the settings graph on every
start. The catalog lives only in the settings graph: seeded once with the
default dataset when empty, then never overwritten by a restart.

**Where the settings are.** **2026-12-26.** `settings.rs` keeps them, secrets
included, with `contreforts-config`, as every component of the dataspace is to.

- **Two stores.** `CONFIG_STORE_PATH` has what an operator sets up;
  `GRAPH_STORE_PATH` has the catalog, its offers, the access policies and the
  runtime state. The second one is itself a setting.
- **One entry of the installation**, of the kind `ds-control-plane`, declared in
  `settings.ttl`. The three secrets are declared `contreforts:secret`, so
  `contreforts-config` encrypts them. The key can't be in the store it opens: its
  file is the other variable read at the start.
- **`config import` reads variables**, rather than a file with secrets in it that
  would stay around, and so takes the setup of earlier versions as it is. It
  checks the whole result before it writes, in one transaction.
- **A variable is never ignored silently**: one that differs from what is kept
  stops the start, and so does a store without settings.
- **The secret of the token service doesn't follow its address**: a new
  `DCP_STS_URL` needs the secret given again.
- One process at a time opens the store, so settings change while the connector
  is stopped. Only the optional credentials change while it runs, through
  the same open store.

**The connector (`crates/control-plane-contreforts`):** implements
`ContrefortsConnector` over the store with three kinds of its own,
declared in `src/declaration.ttl` with `contreforts:entityKind` so a
driver can resolve each back to its class:

| Kind | Graph | `pull`/`get` | `push`/`update` |
|---|---|---|---|
| `ds-control-plane-rs:dataset` | settings | yes, `since` filters on `dcterms:modified` | `push` adds a new catalog dataset (an existing id is a `Config` error); `update` replaces an existing one (an unknown id is `NotFound`) |
| `ds-control-plane-rs:contract-negotiation` | runtime | yes, `since` filters on `dcterms:modified` | unsupported |
| `ds-control-plane-rs:transfer-process` | runtime | yes, `since` filters on `dcterms:modified` | unsupported |

Datasets are writable because they are settings; negotiations and
transfers only change through the DSP protocol itself. The declaration is
checked against Contreforts' real SHACL meta-shapes and lints by
`tests/declaration_validates.rs`. As with the sibling projects, nothing
here has been run against a real Contreforts deployment
(`contreforts-product` is private).

**Bounded runtime graph:** anyone who can reach `negotiations/request` or
`transfers/request` adds a record, and with an on-disk store it stays there, so
the runtime graph is capped the way `ds-identity-hub-rs` caps its
equivalent structures: `put_negotiation`/`put_transfer` keep at most
`MAX_NEGOTIATIONS`/`MAX_TRANSFERS` (2048 each) and, inside the same write
lock, evict the least recently modified records (by `dcterms:modified`)
with every blank node under them. Each record is bounded too: an offer
from a counterparty may carry at most `MAX_RULES_PER_OFFER` (64) rules,
`MAX_CONSTRAINTS_PER_RULE` (32) constraints per rule and a
`MAX_OPERAND_BYTES` (4 KiB) `rightOperand`, or the request is a 400 and
nothing is written; every route takes at most `MAX_BODY_BYTES` (256 KiB)
of body (`crates/control-plane-http/tests/request_limits.rs`). A transfer's
`agreementId` must name an agreement finalized here, and an offer's
`target` a dataset this connector holds. Finalized negotiations hold the agreements transfers
depend on, so eviction removes every other negotiation first; the record
being written is never a candidate, so once every other negotiation is
finalized a new one evicts the oldest finalized one rather than itself.

### Moving the store of an earlier release

Since 2027-01-02 the server converts the encrypted secrets of its configuration when
it opens them, and older releases then refuse `CONFIG_STORE_PATH`. Copy that directory
before the update, with the server stopped: going back needs the copy.

Before 2026-12-28 the stores were on oxnative, and earlier `GRAPH_STORE_PATH` was
a RocksDB store. This release refuses these directories and leaves them as they
are. To keep their content, stop the server, then convert each one to a new
directory:

```bash
cargo install --locked --git https://github.com/contreforts-ai/contreforts-oxdb --rev 1b967e5d412983b86635f68a7d046eb6de20abe2 contreforts-oxdb-convert

contreforts-oxdb-convert config <CONFIG_STORE_PATH> <new directory> --key <CONFIG_STORE_KEY_FILE>
contreforts-oxdb-convert graph <GRAPH_STORE_PATH> <new directory>
```

The key file stays the same. Move the new directories to the place of the old
ones, or change both: `CONFIG_STORE_PATH` in the environment, and
`GRAPH_STORE_PATH` with `config import`.

For a RocksDB store, instead of the last command:

```bash
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/w" ghcr.io/oxigraph/oxigraph:0.5.8 \
  dump --location /w/old-store --file /w/store.nq
contreforts-oxdb-convert load store.nq <new directory>
```

## TCK conformance snapshot

**Real, not fabricated.** Run via `cargo test -p control-plane-http --test
dsp_tck -- --ignored --nocapture`, which boots a real, fully-booted
in-process instance of `control-plane-http` and runs the real, official
`eclipsedataspacetck/dsp-tck-runtime:1.0.3` container against it —
verified genuinely green by actually executing it (both by hand against a
manually-run server while developing the expected-failure list below, and
through the exact `cargo test` invocation that ships in this repo and
gates CI), not written blind and not asserting a target that was never
executed.

- **Date:** 2026-12-26
- **TCK image:** `eclipsedataspacetck/dsp-tck-runtime:1.0.3`, the version
  EDC 1.0.0 uses.
- **Scope run:** the TCK's whole `org.eclipse.dataspacetck.dsp.verification`
  package, both roles, with DCP and signaling off.
  `crates/control-plane-http/tests/dsp_tck.rs` asserts the exact set of
  failures (`EXPECTED_FAILURES`) and says why each entry fails.
- **Consumer tests:** the TCK starts them with a request to a URL of the
  tested connector, which is not part of the protocol. An adapter in the
  test takes it and drives the real management API, deciding what each
  scenario needs (accept, counter, terminate, wait).

**Result: 65 tests run, 43 passed, 22 failed, exactly the documented set.**
(12 passed before the consumer role.)

| Group | Total | Passed | Failed | Notes |
|-------|------:|-------:|-------:|-------|
| `MET` | 1 | 1 | 0 | Full pass, as expected — the metadata endpoint is fully implemented. |
| `CAT` | 3 | 3 | 0 | Full pass. `CAT:01-01`/`CAT:01-02` needed `dsp.tck.properties`'s `CAT_01_01_DATASETID`/`CAT_01_02_DATASETID` overrides pointed at this bootstrap's one real seed dataset id (the TCK's own documented mechanism for this — see its README, "Catalog protocol"); `CAT:01-03` (not-found) passes with the TCK's own random default id. |
| `CN` (provider) | 15 | 5 | 10 | `CN:01-04`, `CN:02-03` and `CN:03-01` follow the agree, verify, finalize path; `CN:02-02` passes because terminating an already terminated negotiation succeeds. `CN:02-01` passes only incidentally: the TCK consumer refuses the Agreement, so after its retries the provider terminates and sends a `ContractNegotiationTerminationMessage` — not a policy decision to terminate. The other 10 need the provider to counter-offer first, or to terminate on its own a negotiation about an offer it publishes, which this one never does. Every `CN` test asks for the seed dataset's offer, through the `CN_NN_NN_DATASETID` and `CN_NN_NN_OFFERID` of `dsp.tck.properties`. |
| `CN_C` (consumer) | 16 | 16 | 0 | Full pass. |
| `TP` (provider) | 15 | 3 | 12 | `TP:03-01`, `TP:03-02` (reactive negative scenarios) and `TP:02-05` (a reactive termination) pass; the rest require the provider to spontaneously push a `TransferStartMessage`, which this bootstrap never does. Every `TP` test sends `TP_NN_NN_AGREEMENTID` from `dsp.tck.properties`, an agreement `tests/dsp_tck.rs` stores as finalized before the run. |
| `TP_C` (consumer) | 15 | 15 | 0 | Full pass. The TCK itself disables `TP_C:02-04`. |
| **Total** | **65** | **43** | **22** | |

Two things worth recording about how this snapshot was actually produced,
not just its numbers:

- **A real bug was found and fixed while producing it.** The standalone
  `GET {dsp}/catalog/datasets/:id` response was initially missing its
  top-level `@context` — a `Dataset` nested inside a `Catalog` correctly
  omits one, but a standalone `Dataset` document is itself a JSON-LD
  document and needs one, per the spec's own `catalog/example/dataset.json`
  fixture. This made `CAT:01-02` fail schema validation even once the
  right dataset id was configured. Fixed by
  `control_plane_core::catalog::DatasetDocument`, a thin wrapper adding
  `@context` around the plain, `@context`-free `Dataset` type — verified
  by re-running the real TCK, not just by re-reading the code.
- **A TCK documentation trap, worked around rather than treated as a bug in
  this project.** The TCK's own README documents
  `dataspacetck.dsp.default.wait` with an example of "5000 (5 seconds)",
  but the TCK's actual source
  (`DspSystemLauncher.DEFAULT_WAIT_SECONDS = 15`,
  `AbstractAsyncPipeline.thenWait`'s `latch.await(waitTime, SECONDS)`)
  treats the configured value as **seconds**, not milliseconds. Taken at
  the README's word, a scenario this bootstrap can never satisfy (the
  provider spontaneously pushing a message) would time out after ~83
  minutes instead of failing promptly — `dsp.tck.properties` sets it to
  `5` (seconds) once this was traced to the TCK's source.

See `crates/control-plane-http/tests/dsp_tck.rs` for the exact,
already-known failure set this asserts and why each entry fails, and how
to reproduce this run yourself (`cargo test -p control-plane-http --test
dsp_tck -- --ignored --nocapture`; takes a little over two minutes).

## Exchanges with EDC 1.0.0

**2026-12-24.** `crates/control-plane-http/tests/edc_exchange.rs` runs this
control plane against EDC's own control plane, as released, over DSP with
DCP off. It needs EDC to be built first (see the file) and is not in CI yet.
All pass:

| Consumer | Provider | Exchange |
|---|---|---|
| this | EDC | catalog, negotiation of an offer found there, `FINALIZED` |
| this | EDC | counter-offer from EDC, accepted here, `FINALIZED` |
| this | EDC | transfers: started and completed by EDC; started, then suspended and terminated here |
| EDC | this | negotiation asked through EDC's management API, `FINALIZED` |
| EDC | this | transfer started with a data plane's address, completed by EDC |

It found two defects the TCK does not see, both fixed: EDC's 503 was taken
for a refusal, and an offer was answered without the negotiation in the
body, which EDC takes for a failed delivery.

**With DCP on** (2026-12-25), `edc_and_this_control_plane_negotiate_with_vc_2_0`
and `..._with_vc_1_1` in `dcp_auth.rs` run EDC's control plane as released on Maven Central
(`tests/edc-dcp-connector`), with no test extension and no proxy. Each side
has its own `ds-identity-hub-rs`, which holds its key and credentials and
signs its tokens; a third hub issues the credentials, whose revocation lists
both sides read. Without a credential each refuses the other; with one, each
negotiates as the consumer to `FINALIZED`, and the agreement names both DIDs.
Not in CI either.

It showed what EDC asks of a credential: a date (`validFrom`; in VC 1.1
`issuanceDate`, or the token's `nbf`), and a `credentialSubject` with at least one claim besides
its `id`. A credential without them is a 401.

Not covered: transfers with DCP on, EDC's data plane, resuming a transfer. EDC
refuses requests without an `Authorization` header and agreements whose
`assignee` is not its participant id. This control plane gives both only
with DCP on, so a proxy in the test adds them: **with DCP off the two do not
work together.**

## Continuous integration

`.github/workflows/ci.yml` runs three jobs on every push/PR to `main`:

- **`quality`** — `cargo fmt --all -- --check`, `cargo clippy --workspace
  --all-targets -- -D warnings`, `cargo test --workspace` (which does not
  run the `#[ignore]`d tests of `dsp_tck.rs`, `dps_tck.rs` and
  `edc_exchange.rs`). No Docker needed; this is the
  fast, always-on gate.
- **`dsp-tck`** — the DSP TCK conformance test described above, on
  `ubuntu-latest` (Docker preinstalled). Gating, not `allow-failure` — an
  exact-match assertion against a documented, narrowed scope lets this
  still catch real regressions even though the TCK container itself
  reports real failures on every run.
- **`dps-tck`** — the Data Plane Signaling TCK's control plane tests, both
  roles (`tests/dps_tck.rs`, version 1.3.3). All must pass.
