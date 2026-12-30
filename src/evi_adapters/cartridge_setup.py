"""Declarative, operator-only onboarding for mounted Workstation cartridges.

The manifest describes fields, not executable UI code. The existing account
store and skill policy remain the authority for credentials and permissions.
"""
from __future__ import annotations

import hashlib
import json
import re
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from evi.config import WorkbenchManifest
from evi_adapters import cartridge_auth
from evi_adapters import workbench_sdk as sdk

_FIELDS = {
    "bearer": (("token", "Personal access token", True),),
    "basic": (("username", "Username", False), ("password", "Password / token", True)),
    "rocketchat": (("user_id", "User ID", False), ("token", "Personal access token", True)),
    "header": (("token", "API key", True),),
    **cartridge_auth.FIELDS,
}


def _text(raw: Mapping[str, Any], key: str, default: str = "", limit: int = 256) -> str:
    val = raw.get(key, default)
    if not isinstance(val, str) or not val.strip() or len(val) > limit or any(ord(c) < 32 for c in val):
        raise ValueError(f"Invalid cartridge service {key}")
    return val.strip()


def declarations(root: Path) -> list[dict[str, Any]]:
    manifest = root / "workbench.toml"
    if not manifest.is_file():
        return []
    mf = WorkbenchManifest.load(root)
    raw = tomllib.loads(manifest.read_text(encoding="utf-8"))
    setup = raw.get("setup", {})
    if not isinstance(setup, dict):
        raise ValueError("setup must be a table")
    services = setup.get("services", {})
    if not isinstance(services, dict):
        raise ValueError("setup.services must be a table")
    if len(services) > 64:
        raise ValueError("Too many cartridge services")
    if services and (mf.role != "toolbox" or mf.secrets_dir != ".creds"):
        raise ValueError("Service setup requires a toolbox with the default .creds directory")
    result: list[dict[str, Any]] = []
    for sid, spec in sorted(services.items()):
        if not isinstance(spec, dict) or not sdk._WS_ACCOUNT_ID_RE.fullmatch("setup-" + sid):
            raise ValueError("Invalid cartridge service declaration")
        auth = _text(spec, "auth_type", limit=32)
        special = auth in cartridge_auth.FIELDS
        domain = _text(spec, "domain", "service" if special else "", limit=24)
        provider = _text(spec, "provider", limit=64)
        if (not special and domain not in sdk._WS_DOMAINS) or not sdk._WS_PROVIDER_RE.fullmatch(provider):
            raise ValueError("Unsupported cartridge service domain or provider")
        if auth not in _FIELDS:
            raise ValueError(f"Unsupported auth type for {sid}; check supported authentication types")
        url = sdk._validate_ws_base_url(_text(spec, "base_url", limit=1024), allow_insecure_http=False)
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.query or parts.fragment:
            raise ValueError("Cartridge service requires a fixed HTTPS base URL without query/fragment")
        mode = _text(spec, "mode", "read_only", 24)
        if mode not in sdk._WS_MODES:
            raise ValueError("Invalid requested service mode")
        slugs = spec.get("skills")
        if (
            not isinstance(slugs, list) or not slugs
            or not all(isinstance(s, str) and s in mf.declared_broker_skills for s in slugs)
            or len(set(slugs)) != len(slugs)
        ):
            raise ValueError("Service skills must be distinct declared broker skills")
        if any(not (root / "skills" / s / "SKILL.md").is_file() for s in slugs):
            raise ValueError("Service refers to a missing skill")
        ping = spec.get("ping_skill", "")
        if not isinstance(ping, str) or (ping and ping not in slugs):
            raise ValueError("ping_skill must be one of the declared service skills")
        labels = spec.get("fields", {})
        allowed = {f[0] for f in _FIELDS[auth]}
        if not isinstance(labels, dict) or set(labels) - allowed:
            raise ValueError("Unexpected credential field in cartridge manifest")
        fields: list[dict[str, Any]] = []
        for key, label, secret in _FIELDS[auth]:
            custom = labels.get(key, {})
            if not isinstance(custom, dict) or set(custom) - {"label", "type", "required"}:
                raise ValueError("Credential field may only declare label, type and required")
            if custom.get("type", "secret" if secret else "text") != ("secret" if secret else "text"):
                raise ValueError("Credential field cannot change its built-in type")
            if custom.get("required", True) is not True:
                raise ValueError("Credential field must be required")
            fields.append({"key": key, "label": _text(custom, "label", label), "secret": secret})
        descriptor: dict[str, Any] = {
            "id": sid, "account": "setup-" + sid, "title": _text(spec, "title", sid),
            "description": _text(spec, "description", "Connect this service", 512),
            "domain": domain, "provider": provider, "base_url": url,
            "auth_type": auth, "skills": slugs, "requested_mode": mode, "ping_skill": ping,
            "fields": fields,
        }
        if special:
            if mode != "read_only":
                raise ValueError("Special authentication supports read-only setup")
            descriptor["special_auth"] = True
            descriptor["credential_ref"] = sid
            if auth == "browser_sso":
                if parts.path not in ("", "/"):
                    raise ValueError("Browser SSO requires an HTTPS origin")
                descriptor["probe_index"] = _text(spec, "probe_index", limit=256)
                descriptor["base_url"] = f"{parts.scheme}://{parts.netloc}"
            elif auth == "backoffice_session":
                if parts.path not in ("", "/"):
                    raise ValueError("Backoffice requires an HTTPS origin")
                descriptor["base_url"] = f"{parts.scheme}://{parts.netloc}"
                tracer = spec.get("tracer_skill", "")
                origins = spec.get("tracer_origins", [])
                if not isinstance(tracer, str) or (tracer and tracer not in slugs):
                    raise ValueError("Invalid Tracer skill")
                if not isinstance(origins, list) or not all(isinstance(o, str) for o in origins):
                    raise ValueError("Invalid Tracer origins")
                for origin in origins:
                    u = urlsplit(sdk._validate_ws_base_url(origin, allow_insecure_http=False))
                    if u.scheme != "https" or origin != f"https://{u.netloc}":
                        raise ValueError("Tracer must use fixed HTTPS origins")
                if tracer and not origins:
                    raise ValueError("Tracer requires allowed origins")
                descriptor.update(tracer_skill=tracer, tracer_origins=origins)
            elif auth == "looker_client_credentials":
                if not parts.path.rstrip("/").endswith("/api/4.0"):
                    raise ValueError("Looker requires the API 4.0 base URL")
                descriptor["base_url"] = url.rstrip("/")
                if "web_origin" in spec:
                    web = urlsplit(_text(spec, "web_origin", limit=1024))
                    if (web.scheme != "https" or not web.hostname or web.username or web.password
                            or web.path or web.query or web.fragment):
                        raise ValueError("Invalid Looker dashboard origin")
                    descriptor["web_origin"] = f"https://{web.netloc}"
        if auth == "header":
            header = _text(spec, "header", limit=128)
            if not re.fullmatch(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+", header):
                raise ValueError("Invalid fixed credential header")
            descriptor["header"] = header
        descriptor["revision"] = hashlib.sha256(
            json.dumps(descriptor, sort_keys=True).encode()
        ).hexdigest()
        result.append(descriptor)
    special_names = [name for d in result if d.get("special_auth")
                     for name in (d["credential_ref"], d["credential_ref"] + "-client")]
    if len(set(special_names)) != len(special_names) or set(special_names) & {d["account"] for d in result}:
        raise ValueError("Overlapping cartridge credential references")
    special_skills = [slug for d in result if d.get("special_auth") for slug in d["skills"]]
    if len(set(special_skills)) != len(special_skills):
        raise ValueError("A special-auth broker can belong to only one service")
    return result


def compatible(desc: Mapping[str, Any], account: Mapping[str, Any], root: Path) -> bool:
    if not (all(account.get(k) == desc[k] for k in ("domain", "provider", "base_url")) and (
        account.get("auth_ref") == desc["account"]
        and not account.get("allow_insecure_http")
        and account.get("credential_type") in ("", desc["auth_type"])
    )):
        return False
    if desc["auth_type"] == "header" and account.get("has_credential"):
        try:
            path = root / ".creds" / f'{desc["account"]}.json'
            if path.is_symlink():
                return False
            stored = json.loads(path.read_text(encoding="utf-8"))
            return isinstance(stored, dict) and stored.get("header") == desc["header"]
        except (OSError, ValueError):
            return False
    return True


def snapshot(root: Path, accounts: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], str]:
    try:
        descriptions = declarations(root)
    except (OSError, ValueError):
        return [], "Invalid cartridge setup manifest. Ask the cartridge maintainer to validate workbench.toml."
    for d in descriptions:
        if d.get("special_auth"):
            d["status"], d["tested_skills"] = cartridge_auth.status(root, d)
            continue
        account = next((a for a in accounts if a["id"] == d["account"]), None)
        d["status"] = (
            "not_connected" if account is None else
            "changed" if not compatible(d, account, root) else
            "disabled" if not account.get("enabled") else
            "configured" if account.get("has_credential") and not account.get("credential_issue")
            else "credentials_required"
        )
    return descriptions, ""


def credentials(desc: Mapping[str, Any], value: object) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError("Credential fields are required")
    keys = {f["key"] for f in desc["fields"]}
    if set(value) != keys:
        raise ValueError("Unexpected or missing credential field")
    result: dict[str, Any] = {"type": desc["auth_type"]}
    for key in keys:
        token = value[key]
        if not isinstance(token, str) or not token.strip() or len(token) > 16384:
            raise ValueError("Credential fields must not be empty")
        if any(c in token for c in "\r\n\0"):
            raise ValueError("Invalid credential field")
        result[key] = token if desc.get("special_auth") and key == "password" else token.strip()
    if desc["auth_type"] == "header":
        result["header"] = desc["header"]
    return result


def check_local_storage(root: Path, account: str, *, suffix: str = ".json") -> None:
    """Do not write secrets/config that a Git checkout would track."""
    if not (root / ".git").exists():
        return
    tracked = sdk._run_git(["ls-files", "--", "workstation.toml", ".creds"], cwd=root, timeout=10)
    if tracked.returncode != 0 or tracked.stdout.strip():
        raise ValueError("Cartridge repository must not track workstation.toml or .creds/")
    for name in ("workstation.toml", f".creds/{account}{suffix}"):
        p = sdk._run_git(["check-ignore", "-q", "--", name], cwd=root, timeout=10)
        if p.returncode != 0:
            raise ValueError("Cartridge repository must ignore workstation.toml and .creds/ before connecting")
