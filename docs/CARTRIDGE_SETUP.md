# Declarative cartridge setup

A mounted workbench can declare services in `workbench.toml`. Settings → Services shows them before any local account exists. An operator supplies only the named credential fields and may explicitly allow the listed broker skills. The existing Workstation account storage and kernel skill permissions remain authoritative. No model call or arbitrary setup UI code is involved.

```toml
[workbench]
id = "team-tools"
role = "toolbox"

[toolbox]
broker_skills = ["tracker", "workstation"]

[setup.services.jira]
title = "Team Jira"
description = "Search issue history"
domain = "tracker"
provider = "jira_dc"
base_url = "https://jira.example.org"
auth_type = "bearer"
skills = ["tracker", "workstation"]
ping_skill = "workstation"
mode = "read_only"

[setup.services.jira.fields.token]
label = "Personal access token"
type = "secret"
required = true
```

All declared skills must exist and be declared brokers. Domain/provider and credentials must be recognized by the cartridge's existing Workstation adapters. Supported built-in credential types: bearer (token), basic (username/password), rocketchat (user_id/token), header (token plus fixed manifest `header`). Field labels may be customized; input keys and secret masking cannot be changed. `ping_skill` is optional and must be listed in `skills`; it implements the existing `ping --account <account>` card protocol. Initial mode is always read-only; the declared mode is a recommendation, grant higher modes separately using existing account controls.

The service receives a stable local account and auth_ref `setup-<id>`; several skills may use the same local account. Do not commit `workstation.toml` or `.creds/`; a Git cartridge must ignore both. Credentials remain write-only, mode 0600, in existing local storage. Connecting never sends credentials to a model. A saved credential is not proof of a working connection: run the optional read-only test after operator approval. Directory and account permissions are unchanged by this feature.

Clients use `GET /api/v1/security`: each workbench adds `setup_services` and `setup_error`. Each descriptor has a revision, fields, status and fixed endpoint; submit the observed revision and only credential fields to `POST /api/v1/workbenches/<wb>/setup/<id>`. Set `confirm_brokers:true` only after showing explicit broker consent, or use action `grant` with that confirmation after connecting. Action `disconnect` deletes the account and its unshared credential. A changed endpoint/provider/auth type requires disconnect and fresh credential; no automatic migration or credential forwarding. Metadata-only updates preserve compatible accounts and keys. In a trusted Git cartridge, sync returns a revision-specific approval preview before applying upstream changes; confirm that exact revision. Existing cartridges with no setup declaration retain the old setup flow.

The standard Workstation types remain backwards compatible. Interactive authentication is described below. Live corporate services must be acceptance-tested in their authorized environment.

## Interactive authentication (stage 2)

The same `setup.services` namespace now supports three built-in mechanisms.
Unlike Workstation accounts, these are direct trusted toolbox brokers; they
are not mapped to generic Bearer/Basic headers. The service ID is the stable
credential reference. The following example uses only fictitious endpoints:

```toml
[setup.services.kibana]
provider = "kibana"
base_url = "https://search.example.invalid"
auth_type = "browser_sso"
skills = ["kibana"]
probe_index = "authorized-empty-probe"

[setup.services.office]
provider = "backoffice"
base_url = "https://office.example.invalid"
auth_type = "backoffice_session"
skills = ["office", "tracer"]
tracer_skill = "tracer"
tracer_origins = ["https://trace.example.invalid"]

[setup.services.analytics]
provider = "looker_api_4"
base_url = "https://analytics-api.example.invalid/api/4.0"
web_origin = "https://analytics.example.invalid"
auth_type = "looker_client_credentials"
skills = ["analytics"]
```

- **Browser SSO:** no operator fields. The node must have its existing paired
  BrowserSkill daemon and browser extension. Core resolves the trusted `bsk`
  executable from its PATH (or node-only `EVI_BSK_EXECUTABLE`) and the node user
  home. The user signs in in that browser. The connect/test uses a scoped,
  non-focused session, fresh observation and same-origin, match-none search
  at the developer-selected index; only success/failure crosses IPC.
  `.creds/kibana.json` contains `bsk` and `home` references, never cookies.
- **Backoffice:** only username/password are entered. Core sends the nested
  JSON login, checks `/api/me` and a usable cookie, then atomically persists the
  jar at `.creds/office-session.cookies` (0600). The record
  `.creds/office.json` provides the absolute `session_file` reference. No
  username/password is retained. Failed login leaves an earlier jar intact.
  The cartridge's existing client must accept this Core-owned path; don't use
  an arbitrary operator-supplied path. Tracer tests read `/api/config` through
  the jar, then only use allowlisted HTTPS origins for separate trace requests
  with no cookies or auth headers. Each skill can be granted/revoked
  independently. Revoking a skill preserves the shared session; disconnecting
  the service revokes all its skills and removes the jar.
- **Looker:** `client_id` and `client_secret` are the only fields.
  `.creds/analytics.json` references `.creds/analytics-client.json`
  via `credentials_file`. The built-in test form-encodes API 4.0 login,
  issues a one-row dashboard metadata request with `Authorization: token ...`,
  then DELETEs the API logout endpoint even on query failure. A logout-only
  failure is a failed test. Temporary tokens are never written to disk.

The node uses its own credentials directories; none of these files are
distributed with the cartridge. Keep `.creds/` ignored. The developer picks
the probe index, service IDs, endpoint(s) and broker slugs, not the operator.
For each special service, `GET /security` returns `special_auth:true`,
`status`, and `tested_skills` (last successful check, not a liveness promise).
A special `connect` verifies credentials before saving. `grant`, `revoke`,
and `test` require one `skill` value from the declared list; granting requires
`confirm_brokers:true`. A group `disconnect` explicitly disconnects all its
skills. The secret inputs are never returned in API receipts. Expired sessions
detected during checks require reconnecting. The common broker entry point
enforces the saved identity binding for special declarations. Changed endpoint
or mechanism requires disconnect/reconnect. This is not per-file isolation:
a trusted host broker can access the workbench's private area; permissions
control which broker entrypoints can run. Business operation authorization is
still enforced by the trusted cartridge and remote service.

These are authentication protocols, not a replacement for the cartridge's
business adapters. The supplied reference must be adapted to read the stable
Core-generated references instead of terminal-based setup. A synthetic
offline verification does not establish access to a corporate network.

### Reuse an existing Backoffice session

Services offers **Use existing session** and **Sign in with password**. The first
sends only `{"revision":"…","action":"reuse_session"}`. Core can reuse its own
local session or adopt the existing private Netscape cookie jar already
referenced by the cartridge's local `.creds/<service-id>.json` legacy
`session_file`. It accepts no credential value, path, cookie text or broker
grant from this API action. The existing session is validated against the
declared fixed HTTPS `/api/me` and copied into the managed jar, retaining only
nonexpired, origin-matching cookies. The old file is not modified or deleted.
A password login remains available when the previous session is absent or
expired. It persists only its verified jar; the previous grants remain separate.

This reuses the cookie file already managed by the operator's cartridge; it
does not extract browser cookies or search unrelated profiles. A browser-only
session without a configured local jar is not automatically imported.

Local expiry is checked during status reads and before broker execution.
A Backoffice authentication rejection during the Tracer discovery call also
marks the shared session expired; a distinct downstream Tracer failure does
not. A trusted business adapter should return exit code **77** exclusively
when Backoffice authentication is required (not for arbitrary permission or
Tracer errors). The common broker entry point then records expiry of that
connection generation and returns a fixed instruction to reconnect in
Settings → Services. Both clients expose the reauthorization choice; no model
receives credentials. A late error for a replaced session is ignored.
