# Dataspace Protocol Connector Control Plane

*(repo/product: `ds-control-plane-rs`)*

A from-scratch Rust implementation of a Dataspace Protocol (DSP) **connector
control plane**: the metadata, catalog, contract-negotiation, and
transfer-process surfaces of a dataspace [=Connector=], as defined by the
[Dataspace Protocol Specification](https://eclipse-dataspace-protocol-base.github.io/DataspaceProtocol)
(current TCK-supported version: `2025-1`).

> "A [=Transfer Process=] involves two logical constructs, a control plane
> and a data plane. Serving as a coordinating layer, services on the
> *control plane* receive messages and manage the local state of the
> [=Transfer Process=] (same as for the [=Catalog Protocol=] and the
> [=Contract Negotiation Protocol=]). On the *data plane*, the actual
> transfer of data takes place using a wire protocol."
> — [`transfer.process.protocol.md`, "Control and Data Planes"](https://raw.githubusercontent.com/eclipse-dataspace-protocol-base/DataspaceProtocol/main/specifications/transfer/transfer.process.protocol.md)

This project implements the **control plane** side of that split: the
message-passing state machines and their HTTP surface. It does not
implement a data plane: it drives separate ones over Data Plane Signaling
(e.g. sibling project `ds-sql-dps-rs`). Nor is it a DCP Credential
Service. It is a DCP **verifier**: with DCP configured it
authenticates every DSP request (a Self-Issued ID Token plus credentials
fetched from the counterparty's Credential Service, e.g.
`ds-identity-hub-rs`) and binds agreements and transfers to the
authenticated participant.

## Scope

Both roles, provider and consumer. See [`ARCHITECTURE.md`](ARCHITECTURE.md)
for the full scope statement (implemented vs. stubbed vs. out of scope) and
a real, date-stamped Eclipse Dataspace TCK conformance snapshot.

- **Metadata**: the `/.well-known/dspace-version` endpoint — implemented in
  full.
- **Catalog**: `POST {dsp}/catalog/request`, `GET {dsp}/catalog/datasets/:id`
  — real DSP message shapes, datasets served from an RDF settings graph
  (seeded with one dataset), no filtering.
- **Contract negotiation**: the full Provider-role HTTP surface
  (`negotiations/request`, `.../request`, `.../events`,
  `.../agreement/verification`, `.../termination`) and a
  `ContractNegotiation` state machine matching the spec's state
  descriptions. Given a `callbackAddress`, the provider agrees to the
  request on its own, sends the Agreement, and finalizes once the
  consumer verifies.
- **Transfer process**: the full Provider-role HTTP surface (`transfers/request`,
  `.../start`, `.../completion`, `.../termination`, `.../suspension`) and a
  `TransferProcess` state machine matching the spec's state descriptions.
  A transfer needs an agreement this connector has finalized.
- **Data Plane Signaling** (`1.0-RC4`): optional. On, data
  planes register themselves, each transfer request starts a data flow on
  the one that serves its `format`, the consumer is sent the resulting
  `DataAddress`, and suspending, resuming or ending the transfer does the
  same to the flow. Off (the default), a transfer is only a state machine.
  See "Data Plane Signaling" in `ARCHITECTURE.md`.
- **Authentication (DCP)**: optional. Off (the default, and how the DSP
  TCK runs), the DSP endpoints are unauthenticated and the server logs a
  warning saying so. On, every catalog, negotiation and transfer request
  needs a valid token and valid credentials (401 otherwise), the
  Agreement's `assignee` is the counterparty's DID, and only that
  participant may act on its negotiations, agreements and transfers (403
  otherwise). See "DCP authentication" in `ARCHITECTURE.md`.
- **Who sees a dataset**: optional, a build with the Cargo feature
  `catalog-access-policy`. On, a caller is shown, and may negotiate, only the
  datasets whose access policy admits it. Off (the default), everyone sees
  every dataset. See "Who sees a dataset" below.
- **Which offers it agrees to**: as a provider, only those its datasets
  publish, with the same terms, and only if the caller meets their conditions.
  See "Which offers it agrees to" below.
- **Consumer role**: optional. A management API for this participant's own
  systems reads other participants' catalogs, negotiates with them and
  requests transfers. An agreement is verified only if it is what was asked
  for. With DCP on, its requests let the provider check this participant's
  credentials. See "The consumer role" in `ARCHITECTURE.md`.

## Layout

```
crates/
  control-plane-core/   Domain types: DCAT/ODRL-flavored catalog vocabulary,
                        the ContractNegotiation and TransferProcess state
                        machines, and their DSP wire message shapes.
  control-plane-graph/  RDF store: the settings graph (connector
                        identity, catalog datasets and ODRL offers) and the
                        runtime graph (negotiations, transfer processes),
                        in memory or on disk.
  control-plane-dcp/    DCP verifier: Self-Issued ID Token checks, the
                        presentation query to the counterparty's
                        Credential Service, the VP/VC and revocation checks, the
                        outbound host allow-list, and the control plane's
                        own did:web identity.
  control-plane-contreforts/
                        Contreforts connector over that store, with its
                        SHACL-validated declaration.ttl.
  control-plane-http/   axum HTTP server exposing the real DSP endpoint
                        paths on top of the store, and the
                        `ds-control-plane-rs` binary.
    tests/dsp_tck.rs    Runs the real, official Eclipse Dataspace TCK
                        (`eclipsedataspacetck/dsp-tck-runtime`) against an
                        in-process instance of this server.
vendor/
  contreforts-core/     Git submodule (pinned), as in ds-identity-hub-rs.
  contreforts-config/   Git submodule (pinned): keeps the settings.
```

## Building and testing

`vendor/contreforts-core` and `vendor/contreforts-config` are git submodules: clone with
`--recurse-submodules`, or run `git submodule update --init` first. It
needs Rust 1.90.

```bash
cargo build --workspace
cargo test --workspace
```

Running the server:

```bash
cargo run -p control-plane-http
# well-known metadata: http://localhost:8080/.well-known/dspace-version
# DSP endpoints:        http://localhost:8080/dsp/2025-1/...
```

It then runs with the default settings, in memory. To set it up, see below.

### Settings

[`contreforts-config`](https://github.com/contreforts-ai/contreforts-config)
keeps the settings, with the secrets encrypted. Only two environment variables
are read at the start:

| Variable | Meaning |
|---|---|
| `CONFIG_STORE_PATH` | The directory of the settings, one of its own. |
| `CONFIG_STORE_KEY_FILE` | The file with the key of the secrets: 32 random bytes, which only this program can read. Keep a copy away from the directory and its backups: without it the secrets are lost. |

The settings are given once, as variables of `config import`:

```sh
export CONFIG_STORE_PATH=/var/lib/control-plane/config CONFIG_STORE_KEY_FILE=/etc/control-plane/key
(umask 077; head -c 32 /dev/urandom > "$CONFIG_STORE_KEY_FILE")   # only once
BASE_URL=https://cp.example GRAPH_STORE_PATH=/var/lib/control-plane/graph ds-control-plane-rs config import
ds-control-plane-rs config show   # all but the secrets
ds-control-plane-rs               # start
```

- An import changes only the settings it is given, and removes those given empty
  (`DCP_ALLOWED_HOSTS= ds-control-plane-rs config import`). It is refused if the
  connector could not start with the result.
- Stop the connector first: it holds the store. A change applies at the next
  start.
- **Coming from an earlier version**: run `config import` once with the variables
  you have now, then remove them. The start is refused if one is set to something
  else than what is kept, or without `CONFIG_STORE_PATH`: ignored, it could leave
  the endpoints without authentication.
- To back up, stop the connector and copy the whole directory. The secrets stay
  encrypted in the copy.

The settings are `PORT` (default `8080`), `AGENT_ID`, `BASE_URL`, `DSP_PATH`
(default `/dsp/2025-1`), `GRAPH_STORE_PATH`, and those of the tables below.

`GRAPH_STORE_PATH` is a directory for the on-disk RDF store, so the catalog, its
offers and access policies, and every negotiation and transfer process survive a
restart. Unset, they are kept in memory. The directory must be
missing, empty, or already this store; any other is refused, so with a
volume mounted there (ext4 has a `lost+found`), use a subdirectory of it.

Releases before 2026-12-28 wrote that directory, and the one of the settings, with
another storage engine. Such a directory is refused, and left as it is: see ["Moving the
store of an earlier release"](ARCHITECTURE.md#moving-the-store-of-an-earlier-release).

DCP authentication is configured with:

| Setting | Meaning |
|---|---|
| `DCP_DID` | This participant's `did:web` DID: **the one of its identity hub**, which holds its key and credentials and serves its DID document. It also replaces `AGENT_ID` as the participant's identity in the catalog and in agreements. Unset: DCP is off and the DSP endpoints are unauthenticated. |
| `DCP_STS_URL` | The hub's token service, such as `https://hub.example.com/sts/token` (`ds-identity-hub-rs`, or EDC's Identity Hub). Required with `DCP_DID`, as are the next two. Use `https`, or a network only the two share: the secret is sent to it. |
| `DCP_STS_CLIENT_ID` | The client id the hub knows this control plane by. |
| `DCP_STS_CLIENT_SECRET` | Its secret. Whoever has it can act as this participant. A new `DCP_STS_URL` needs it given again. |
| `DCP_PRESENTED_SCOPES` | Which of this participant's own credentials the receiver of its messages may read, in the same form as the required scopes. Default: the required ones. |
| `DCP_TRUSTED_ISSUERS` | Comma-separated issuer DIDs whose credentials are accepted. Unset or empty trusts nobody, so every request is refused. |
| `DCP_REQUIRED_SCOPES` | Scopes the counterparty must present credentials for, comma- or space-separated, each `org.eclipse.dspace.dcp.vc.type:<Type>[:<suffix>]`. Default `org.eclipse.dspace.dcp.vc.type:MembershipCredential:read`. |
| `DCP_ALLOWED_HOSTS` | Comma-separated hosts the verifier may contact to resolve counterparty DIDs and query their Credential Services, and to read revocation lists (the trusted issuers' hosts are added). Unset allows none. |
| `DCP_INSECURE_HTTP` | `true` resolves `did:web` over `http` and accepts `http` Credential Services. Tests and local setups only. |

`DCP_KEY_FILE` is gone, and startup stops if that variable is still set: a control
plane with a key and a DID of its own has no credentials to show.

Credentials of VC Data Model 2.0 and 1.1 are accepted, unless revoked: the
control plane reads the list each credential names, and refuses it if it can't.
A list on another host than its issuer's needs that host in
`DCP_ALLOWED_HOSTS`. VC 1.1 is legacy, behind the `vc11` Cargo feature, on by
default; build with `-p control-plane-http --no-default-features` to refuse it.

Any other `DCP_*` setting without `DCP_DID`, or an unusable value, is refused by
`config import`, rather than silently running unauthenticated.

Data Plane Signaling is configured with:

| Setting | Meaning |
|---|---|
| `SIGNALING_BIND` | `address:port` of the signaling API for data planes (`/signaling/v1/...`), a listener of its own. Unset: signaling is off. Keep it off public networks. |
| `SIGNALING_TOKEN` | The bearer token data planes must present on it. Required with `SIGNALING_BIND`. |
| `SIGNALING_DATASPACE_CONTEXT` | `dataspaceContext` in the messages to data planes. Default `default`. |
| `SIGNALING_INSECURE_HTTP` | `true` accepts data planes whose endpoint is plain `http`. |

A data plane registers with:

```bash
curl -X PUT http://localhost:8081/signaling/v1/dataplanes \
  -H "Authorization: Bearer $SIGNALING_TOKEN" -H 'Content-Type: application/json' \
  -d '{"dataplaneId": "sql", "endpoint": "https://dataplane.example/api/v1", "profiles": ["HttpData-PULL"]}'
```

Turn DCP on along with signaling: without it, anyone who knows a finalized
agreement id can request its data.

The management API, for the consumer role, is configured with:

| Setting | Meaning |
|---|---|
| `MANAGEMENT_BIND` | `address:port` of the management API (`/management/v1/...`), a listener of its own. Unset: it is off, and this connector can't be asked to act as a consumer. Keep it off public networks. |
| `MANAGEMENT_TOKEN` | The bearer token its callers must present. Required with `MANAGEMENT_BIND`. |

`BASE_URL` must be where providers can reach this connector: they call back
there. To get data:

```bash
api=http://localhost:8082/management/v1
ask() { curl -s -H "Authorization: Bearer $MANAGEMENT_TOKEN" -H 'Content-Type: application/json' "$@"; }
ask $api/catalog -d '{"providerId": "did:web:p.example", "providerAddress": "https://p.example/dsp/2025-1"}'
# An offer of the catalog, with the dataset's id as its target:
ask $api/negotiations -d '{"providerId": "did:web:p.example", "providerAddress": "https://p.example/dsp/2025-1",
  "offer": {"@id": "offer-1", "@type": "Offer", "target": "dataset-1", "permission": [{"action": "use"}]}}'
ask $api/negotiations/$id                  # until FINALIZED; then agreement."@id"
ask $api/transfers -d '{"agreementId": "...", "format": "HttpData-PULL"}'
ask $api/transfers/$transfer/data-address  # once STARTED
```

### Who sees a dataset

```sh
cargo build --release -p control-plane-http --features catalog-access-policy
```

A dataset then needs an **access policy**, which is not its offer and is never
published. Without one, or if its policy can't be read or applied, it is hidden
from everyone, and so is every dataset with DCP off, since no caller is known.
A hidden dataset is answered like one that doesn't exist, in the catalog, by id
and in a negotiation. An agreement already obtained stays good.

Policies are written through the management API (ids percent-encoded):

```sh
curl -X PUT $api/access-policies/urn:uuid:sales-only -H "Authorization: Bearer $MANAGEMENT_TOKEN" -H 'Content-Type: application/json' -d '{
  "@type": "Set",
  "permission": [{"action": "access", "constraint": [
    {"leftOperand": "credential", "operator": "eq",
     "rightOperand": "MembershipCredential@did:web:issuer.example"},
    {"leftOperand": "participant", "operator": "isAnyOf",
     "rightOperand": ["did:web:crm.example", "did:web:bot.example"]}]}]}'
curl -X PUT $api/datasets/urn:uuid:orders/access-policy -H "Authorization: Bearer $MANAGEMENT_TOKEN" -H 'Content-Type: application/json' -d '{"policyId": "urn:uuid:sales-only"}'
```

One permission whose constraints are all met is enough; a prohibition wins. The
action is always `access`: `read` and `use` are rights to the data, and refused
here. The operands are:

| Operand | What it holds | Operators |
|---|---|---|
| `participant` | the caller's DID | `eq`, `neq`, `isAnyOf`, `isAllOf`, `isNoneOf` |
| `credential` | each of its credentials, as `<type>@<issuer DID>` | the same |
| `credentialType`, `credentialIssuer` | the same, apart: tested together, they may come from two credentials | the same |
| `dateTime` | now | `lt`, `lteq`, `gt`, `gteq` |

Anything else in a policy is refused with a 400, so that none is weaker than it
reads. So is an empty list, which could be taken for "no condition": leave
`constraint` out to show a dataset to everyone. The answer gives every reason and
its place, from the reader of `ds-odrl-engine-rs`. The only credentials known are those of `DCP_REQUIRED_SCOPES`, which every
caller must have, and the optional ones below. A policy that tests another type
is accepted, with a warning in the log.

A caller chooses which credentials it shows, so no rule may favour whoever lacks
one. On the three credential operands, a permission takes `eq`, `isAnyOf` and
`isAllOf` only, and a prohibition `neq` and `isNoneOf` only ("prohibited unless
it has..."). Others are refused, and one already stored hides its datasets.

A build without the feature refuses to start on a store that holds access
policies.

### Which offers it agrees to

A contract request is accepted if:

- its dataset exists (404 otherwise);
- the dataset has an offer with the same `@id` and the same rules, in any order;
- it permits something, and the caller meets the conditions for every action it
  permits. A prohibition wins over a permission for the same action, or for one
  that ODRL includes in it: a prohibition of `use` is also one of `read`.
  A prohibition of less than what is permitted ("use, but don't distribute") doesn't
  stop the agreement, which keeps it. This control plane doesn't enforce it: your
  data planes do, or you.

Anything else is a 400 that says which of these failed, and nothing is stored.
There are no counter-offers. The conditions of an agreement are checked again
when a transfer is requested (403 if they are no longer met).

The conditions that can be checked are on `participant`, `credential`,
`credentialType`, `credentialIssuer` and `dateTime`, with or without the `odrl:`
prefix, and with the operators an access policy may use (see above: no rule may
favour who lacks a credential). The first four need DCP. A credential type that
callers aren't asked for is never met.

**An offer with any other condition, or with an obligation, is refused**, until
you name the term in `OFFER_TERMS_CHECKED_LATER`, a list separated by commas:

```sh
OFFER_TERMS_CHECKED_LATER=purpose,delete ds-control-plane-rs config import
```

The offer is then accepted and the agreement keeps the condition. A prohibition
with such a condition is not applied at all here, whatever its other ones. This control
plane never checks it: name only what your data planes, or you, do check. The
terms are constraints' `leftOperand`s and obligations' `action`s.

### Credentials a caller may do without

```sh
cargo build --release -p control-plane-http --features optional-credentials
```

This includes `catalog-access-policy`. Callers are then asked for more
credentials than the required ones, for access policies and offers to test. Whoever doesn't
show one is not turned away: they only don't see the datasets that need it.

The list is kept with the settings, so it needs `CONFIG_STORE_PATH`, and is written
through the management API. It applies from the next request on:

```sh
curl -X PUT $api/optional-credentials -H "Authorization: Bearer $MANAGEMENT_TOKEN" -H 'Content-Type: application/json' -d '{"credentialTypes": ["AuditorCredential"]}'
```

- They are asked only where an access policy or an offer applies: the catalog, a
  dataset by id, a contract request and a transfer request. The required ones are asked everywhere.
- One that is revoked, expired, from an issuer that isn't trusted, not a JWT, or
  whose status can't be read counts as missing, with a line in the log. A
  required one is still refused.
- They have 3 s in all to be checked, and 50 per request at most are: the rest
  count as missing.
- `DCP_TRUSTED_ISSUERS` is one list: an issuer added for an optional type is
  trusted for the required types too. So a policy should name the issuer too
  (the `credential` operand, `Type@issuer`), not the type alone.
- **The caller must let this connector read it.** Its access token names the
  types it grants: `DCP_PRESENTED_SCOPES` for this control plane as a caller, the
  default scopes for EDC. One that isn't granted looks like one it doesn't have.
- A type can't be both required and optional. The list has 50 types at most,
  since EDC's hub refuses a query of more than 100 scopes by default.

A build without the feature refuses to start if there is one in the list.

### Exchanges with EDC 1.0.0

`tests/edc_exchange.rs` runs this control plane against EDC's, each in both
roles. The file says how to build EDC for it; see "Exchanges with EDC
1.0.0" in `ARCHITECTURE.md` for what it covers.

### Data Plane Signaling TCK conformance

`cargo test -p control-plane-http --test dps_tck -- --ignored --nocapture`
runs the official TCK (`eclipsedataspacetck/dps-tck-runtime:1.3.3`, needs
Docker). All its control plane tests pass, provider (`CP_P`) and consumer
(`CP_C`).

### Dataspace Protocol TCK conformance

`crates/control-plane-http/tests/dsp_tck.rs` runs the real, official
[Eclipse Dataspace TCK](https://github.com/eclipse-dataspacetck/dsp-tck)
(`eclipsedataspacetck/dsp-tck-runtime` Docker image) against a real,
in-process instance of this server — not a mock, and not a
reimplementation of the TCK's own assertions. It is `#[ignore]`d by default
(requires Docker) so plain `cargo test` and the fast CI job stay
Docker-free. The TCK cannot mint DCP tokens, so it runs with DCP off:

```bash
cargo test -p control-plane-http --test dsp_tck -- --ignored --nocapture
```

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for the exact, real pass/fail
counts from an actual run, and why this bootstrap's documented scope
implies a specific, asserted set of expected TCK failures rather than a
100%-pass claim.

## License

Apache-2.0. See [LICENSE](LICENSE).
