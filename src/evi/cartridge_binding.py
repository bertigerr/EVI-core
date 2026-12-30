"""Model-independent identity check at the common broker execution boundary."""
from __future__ import annotations

import hashlib
import json
import re
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from evi.secrets import read_private_file_bytes

SPECIAL_TYPES = frozenset({"browser_sso", "backoffice_session", "looker_client_credentials"})


def identity(desc: Mapping[str, Any]) -> str:
    fields = ("auth_type", "provider", "base_url", "credential_ref", "skills",
              "tracer_origins", "probe_index", "web_origin", "tracer_skill")
    return hashlib.sha256(json.dumps({k: desc.get(k) for k in fields}, sort_keys=True).encode()).hexdigest()


def verify_skill(root: Path, slug: str) -> None:
    """Never start a managed broker with missing, expired or repointed credentials."""
    manifest = root / "workbench.toml"
    if not manifest.is_file():
        return
    try:
        raw = tomllib.loads(manifest.read_text(encoding="utf-8"))
        services = raw.get("setup", {}).get("services", {})
        for sid, spec in services.items():
            auth = spec.get("auth_type")
            if auth not in SPECIAL_TYPES or slug not in spec.get("skills", []):
                continue
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", sid):
                raise ValueError
            url = str(spec["base_url"]).strip().rstrip("/")
            u = urlsplit(url)
            if u.scheme != "https" or not u.hostname or u.username or u.password or u.query or u.fragment:
                raise ValueError
            if auth in {"browser_sso", "backoffice_session"}:
                if u.path:
                    raise ValueError
                url = f"https://{u.netloc}"
            desc = {"auth_type": auth, "provider": str(spec["provider"]).strip(), "base_url": url,
                    "credential_ref": sid, "skills": spec["skills"]}
            if auth == "browser_sso":
                desc["probe_index"] = str(spec["probe_index"]).strip()
            elif auth == "backoffice_session":
                desc.update(tracer_skill=spec.get("tracer_skill", ""), tracer_origins=spec.get("tracer_origins", []))
            elif "web_origin" in spec:
                desc["web_origin"] = str(spec["web_origin"]).strip()
            state = json.loads(read_private_file_bytes(root / ".creds" / f"{sid}.json", strict=True))
            if state.get("binding") != identity(desc) or state.get("expired"):
                raise ValueError
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        raise ValueError("Cartridge authentication missing, expired or changed. Reconnect in Services.") from None
