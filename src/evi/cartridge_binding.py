"""Model-independent identity check at the common broker execution boundary."""
from __future__ import annotations

import hashlib
import io
import json
import re
import tomllib
from collections.abc import Mapping
from http.cookiejar import MozillaCookieJar
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from urllib.request import Request

from evi.config import atomic_write_text
from evi.secrets import read_private_file_bytes

SPECIAL_TYPES = frozenset({"browser_sso", "backoffice_session", "looker_client_credentials"})


def identity(desc: Mapping[str, Any]) -> str:
    fields = ("auth_type", "provider", "base_url", "credential_ref", "skills",
              "tracer_origins", "probe_index", "web_origin", "tracer_skill")
    return hashlib.sha256(json.dumps({k: desc.get(k) for k in fields}, sort_keys=True).encode()).hexdigest()


def load_session_jar(path: Path, origin: str) -> MozillaCookieJar:
    """Load only cookies scoped to the declared Backoffice origin."""
    jar = MozillaCookieJar()
    try:
        raw = read_private_file_bytes(path, strict=True).decode("utf-8")
        jar._really_load(io.StringIO(raw), str(path), True, False)  # type: ignore[attr-defined]
        host = urlsplit(origin).hostname or ""
        for cookie in list(jar):
            domain = cookie.domain.lstrip(".").lower()
            match = host == domain or (cookie.domain_specified and host.endswith("." + domain))
            if not match or cookie.is_expired():
                jar.clear(cookie.domain, cookie.path, cookie.name)
        request = Request(origin + "/api/me")  # noqa: S310 - fixed HTTPS origin
        jar.add_cookie_header(request)
        if not request.get_header("Cookie"):
            raise ValueError
        return jar
    except (OSError, ValueError):
        raise ValueError("Backoffice session missing or expired; sign in again in Services.") from None


def verify_skill(root: Path, slug: str) -> tuple[Path, str] | None:
    """Never start a managed broker with missing, expired or repointed credentials."""
    manifest = root / "workbench.toml"
    if not manifest.is_file():
        return None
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
            if auth == "backoffice_session":
                load_session_jar(root / ".creds" / f"{sid}-session.cookies", url)
                return root / ".creds" / f"{sid}.json", str(state.get("connection_id", state["binding"]))
        return None
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        raise ValueError("Cartridge authentication missing, expired or changed. Reconnect in Services.") from None


# A trusted broker uses this exit status only when the shared BOF authentication
# (not its separate downstream Tracer endpoint) rejected the current session.
AUTH_REQUIRED_EXIT = 77


def mark_session_expired(connection: tuple[Path, str]) -> None:
    path, generation = connection
    try:
        state = json.loads(read_private_file_bytes(path, strict=True))
        if str(state.get("connection_id", state.get("binding"))) != generation:
            return  # The pilot already reauthenticated while the skill ran.
        state.update(expired=True, tested_skills=[])
        atomic_write_text(path, json.dumps(state) + "\n", mode=0o600)
    except (OSError, ValueError, TypeError, AttributeError):
        # The user may have disconnected during the invocation.
        return
