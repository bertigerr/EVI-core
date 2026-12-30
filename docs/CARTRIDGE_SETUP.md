# Declarative cartridge setup (v1)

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

SSO, session-token sharing, OAuth/client-credentials and generic custom domains are planned later; they are not silently treated as bearer tokens. Live corporate services must be acceptance-tested in their authorized environment.
