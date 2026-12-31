"""Built-in interactive authentication for trusted toolbox services.

No cartridge-supplied executable is invoked during setup. The node's existing
BrowserSkill CLI is the sole browser dependency. Network responses never
become UI receipts or logs.
"""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import uuid
from collections.abc import Mapping
from contextlib import contextmanager
from http.client import HTTPException
from http.cookiejar import MozillaCookieJar
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPCookieProcessor, HTTPRedirectHandler, Request, build_opener

from evi.cartridge_binding import identity as identity
from evi.cartridge_binding import load_session_jar
from evi.config import atomic_write_text
from evi.secrets import read_private_file_bytes

FIELDS = {
    "browser_sso": (),
    "backoffice_session": (("username", "Username", False), ("password", "Password", True)),
    "looker_client_credentials": (("client_id", "Client ID", False), ("client_secret", "Client secret", True)),
}


class AuthError(ValueError):
    """Fixed, safe operator-facing error."""
    def __init__(self, message: str, *, expired: bool = False):
        super().__init__(message)
        self.expired = expired


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def request(url: str, *, method: str = "GET", data: bytes | None = None,
            headers: dict[str, str] | None = None, jar: MozillaCookieJar | None = None,
            response: bool = False) -> Any:
    from urllib.error import HTTPError
    if urlsplit(url).scheme != "https":
        raise AuthError("Authentication requires HTTPS")
    req = Request(url, data=data, method=method, headers={"Accept": "application/json", **(headers or {})})  # noqa: S310
    opener = build_opener(NoRedirect(), *([HTTPCookieProcessor(jar)] if jar is not None else []))
    try:
        with opener.open(req, timeout=15) as result:
            if result.status != 200 and not (method == "DELETE" and result.status == 204):
                raise AuthError("Unexpected authentication response")
            if response:
                raw = result.read(2_000_001)
                if len(raw) > 2_000_000:
                    raise AuthError("Authentication response exceeded limit")
                return json.loads(raw)
    except HTTPError as exc:
        exc.close()
        raise AuthError("Service access denied; check login and permissions" if exc.code in
                        {301, 302, 303, 307, 308, 401, 403} else f"Service returned HTTP {exc.code}",
                        expired=exc.code in {301, 302, 303, 307, 308, 401, 403}) from None
    except AuthError:
        raise
    except (OSError, HTTPException, ValueError):
        raise AuthError("Service unavailable or invalid response; check connectivity and login") from None
    return None


def path(root: Path, desc: Mapping[str, Any]) -> Path:
    return root / ".creds" / f'{desc["credential_ref"]}.json'


def read(root: Path, desc: Mapping[str, Any]) -> dict[str, Any]:
    try:
        value = json.loads(read_private_file_bytes(path(root, desc), strict=True))
        if isinstance(value, dict):
            return value
    except (OSError, ValueError):
        pass
    return {}


def write(root: Path, desc: Mapping[str, Any], value: Mapping[str, Any]) -> None:
    target = path(root, desc)
    if target.parent.is_symlink() or target.is_symlink():
        raise AuthError("Unsafe credential path")
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(target.parent, 0o700)
    atomic_write_text(target, json.dumps(value, ensure_ascii=False) + "\n", mode=0o600)


def session_path(root: Path, desc: Mapping[str, Any]) -> Path:
    return root / ".creds" / f'{desc["credential_ref"]}-session.cookies'


def key_path(root: Path, desc: Mapping[str, Any]) -> Path:
    return root / ".creds" / f'{desc["credential_ref"]}-client.json'


def _usable(jar: MozillaCookieJar, url: str) -> bool:
    # Let the standard cookie policy enforce origin, path, expiry and secure flags.
    req = Request(url + "/api/me")  # noqa: S310 - fixed manifest HTTPS base
    jar.add_cookie_header(req)
    return bool(req.get_header("Cookie"))


def load_jar(root: Path, desc: Mapping[str, Any]) -> MozillaCookieJar:
    try:
        return load_session_jar(session_path(root, desc), desc["base_url"])
    except ValueError:
        raise AuthError("Backoffice session missing or expired; sign in again in Services", expired=True) from None


def legacy_session(value: Mapping[str, Any]) -> bool:
    return set(value) == {"session_file"} and isinstance(value.get("session_file"), str)


def reuse_backoffice(root: Path, desc: Mapping[str, Any]) -> None:
    old = read(root, desc)
    if old.get("binding") == identity(desc):
        source = session_path(root, desc)
    elif legacy_session(old):
        # Already configured by the local operator. Never accept a path or cookies in the UI request.
        source = Path(old["session_file"])
    elif not old and not path(root, desc).exists():
        source = session_path(root, desc)
    else:
        raise AuthError("Service identity changed; disconnect before reconnecting")
    try:
        jar = load_session_jar(source, desc["base_url"])
        request(desc["base_url"] + "/api/me", jar=jar)
        if not _usable(jar, desc["base_url"]):
            raise AuthError("Session expired; sign in again in Services", expired=True)
    except ValueError as exc:
        if old.get("binding") == identity(desc) and getattr(exc, "expired", True):
            write(root, desc, {**old, "expired": True, "tested_skills": []})
        if isinstance(exc, AuthError):
            raise
        raise AuthError(
            "No usable existing Backoffice session; sign in with username and password", expired=True
        ) from None
    save_jar(root, desc, jar)
    save_connection(root, desc, {"session_file": str(session_path(root, desc).resolve())})


def save_jar(root: Path, desc: Mapping[str, Any], jar: MozillaCookieJar) -> None:
    p = session_path(root, desc)
    if p.parent.is_symlink() or p.is_symlink():
        raise AuthError("Unsafe session path")
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(p.parent, 0o700)
    with tempfile.NamedTemporaryFile(dir=p.parent, delete=False) as f:
        temp = Path(f.name)
    try:
        jar.save(str(temp), ignore_discard=True, ignore_expires=False)
        if temp.stat().st_size > 65536:
            raise AuthError("Session exceeded storage limit")
        os.chmod(temp, 0o600)
        os.replace(temp, p)
    finally:
        temp.unlink(missing_ok=True)


def login_backoffice(root: Path, desc: Mapping[str, Any], fields: Mapping[str, Any]) -> dict[str, Any]:
    base = desc["base_url"]
    jar = MozillaCookieJar()
    request(base + "/api/login", method="POST", jar=jar,
            data=json.dumps({"login": {"_username": fields["username"], "_password": fields["password"]}}).encode(),
            headers={"Content-Type": "application/json; charset=utf-8"})
    request(base + "/api/me", jar=jar)
    if not _usable(jar, base):
        raise AuthError("Login did not return a usable session")
    save_jar(root, desc, jar)
    return {"session_file": str(session_path(root, desc).resolve())}


@contextmanager
def looker_session(base: str, fields: Mapping[str, Any]) -> Any:
    reply = request(base + "/login", method="POST",
                    data=urlencode({k: fields[k] for k in ("client_id", "client_secret")}).encode("ascii"),
                    headers={"Content-Type": "application/x-www-form-urlencoded"}, response=True)
    token = reply.get("access_token") if isinstance(reply, dict) else None
    if not isinstance(token, str) or not token or not token.isascii() or not token.isprintable() or " " in token:
        raise AuthError("Looker login failed; check API credentials")
    headers = {"Authorization": "token " + token}
    completed = False
    try:
        yield headers
        completed = True
    finally:
        try:
            request(base + "/logout", method="DELETE", headers=headers)
        except AuthError:
            if completed:
                raise AuthError("Looker logout failed") from None


def probe_looker(desc: Mapping[str, Any], fields: Mapping[str, Any]) -> None:
    base = desc["base_url"]
    with looker_session(base, fields) as headers:
        rows = request(base + "/dashboards/search?fields=id&limit=1&offset=0&deleted=false",
                       headers=headers, response=True)
        if not isinstance(rows, list):
            raise AuthError("Invalid Looker dashboard response")


def probe_tracer(desc: Mapping[str, Any], jar: MozillaCookieJar) -> None:
    config = request(desc["base_url"] + "/api/config", jar=jar, response=True)
    if not isinstance(config, dict):
        raise AuthError("Invalid Tracer discovery response")
    origins = []
    for key in ("tracer_url", "tracer_secondary_url"):
        val = config.get(key)
        if val is None:
            continue
        if not isinstance(val, str):
            raise AuthError("Invalid Tracer origin")
        parsed = urlsplit(val)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        if origin not in desc["tracer_origins"]:
            raise AuthError("Tracer discovery returned an unapproved origin")
        origins.append(origin)
    if not origins:
        raise AuthError("No approved Tracer origin discovered")
    for origin in dict.fromkeys(origins):
        query = urlencode({"service": "all", "limit": 1, "start": 1, "end": 2})
        # Distinct request; never forward BOF cookies or auth headers.
        try:
            result = request(origin + "/api/traces?" + query, response=True)
        except AuthError as exc:
            # Tracer itself is not a consumer of the BOF cookie jar; a downstream
            # 401/403 does not invalidate the shared Backoffice session.
            raise AuthError(str(exc)) from None
        if not isinstance(result, dict) or result.get("errors") or not isinstance(result.get("data"), list):
            raise AuthError("Invalid Tracer response")


def browser_node() -> dict[str, str]:
    executable = shutil.which(os.environ.get("EVI_BSK_EXECUTABLE", "bsk"))
    if not executable:
        raise AuthError("Paired BrowserSkill CLI is unavailable on this node")
    return {"bsk": str(Path(executable).resolve()), "home": str(Path.home().resolve())}


def connect(root: Path, desc: Mapping[str, Any], fields: Mapping[str, Any]) -> None:
    old = read(root, desc)
    if old and old.get("binding") != identity(desc) and not (
        desc["auth_type"] == "backoffice_session" and legacy_session(old)
    ):
        raise AuthError("Service identity changed; disconnect before reconnecting")
    if path(root, desc).exists() and not old:
        raise AuthError("Existing unmanaged credential; resolve it before connecting")
    auth = desc["auth_type"]
    if not old and (key_path(root, desc).exists() or key_path(root, desc).is_symlink()
                    or (auth != "backoffice_session" and session_path(root, desc).exists())):
        raise AuthError("Existing unmanaged credential material; resolve it before connecting")
    if auth == "browser_sso":
        from evi_adapters.cartridge_browser import probe
        references = browser_node()
        probe(desc, references)
    elif auth == "backoffice_session":
        references = login_backoffice(root, desc, fields)
    else:
        probe_looker(desc, fields)
        target = key_path(root, desc)
        if target.is_symlink() or target.parent.is_symlink():
            raise AuthError("Unsafe credential path")
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(target.parent, 0o700)
        atomic_write_text(target, json.dumps({k: fields[k] for k in ("client_id", "client_secret")}), mode=0o600)
        references = {"credentials_file": str(target.resolve())}
    save_connection(root, desc, references)


def save_connection(root: Path, desc: Mapping[str, Any], references: Mapping[str, Any]) -> None:
    tested = [s for s in desc["skills"] if s != desc.get("tracer_skill")]
    write(root, desc, {**references, "binding": identity(desc), "type": desc["auth_type"],
                        "tested_skills": tested, "expired": False, "skills": desc["skills"],
                        "connection_id": uuid.uuid4().hex})


def status(root: Path, desc: Mapping[str, Any]) -> tuple[str, list[str]]:
    value = read(root, desc)
    if not value:
        if (desc["auth_type"] == "backoffice_session" and not path(root, desc).exists()
                and session_path(root, desc).exists()):
            try:
                load_jar(root, desc)
                return "session_available", []
            except AuthError:
                return "expired", []
        return ("changed" if path(root, desc).exists() else "not_connected", [])
    if desc["auth_type"] == "backoffice_session" and legacy_session(value):
        try:
            load_session_jar(Path(value["session_file"]), desc["base_url"])
            return "session_available", []
        except ValueError:
            return "expired", []
    if value.get("binding") != identity(desc):
        return "changed", []
    if value.get("expired"):
        return "expired", []
    try:
        if desc["auth_type"] == "backoffice_session":
            load_jar(root, desc)
        elif desc["auth_type"] == "looker_client_credentials":
            read_private_file_bytes(key_path(root, desc), strict=True)
        else:
            browser_node()
    except AuthError as exc:
        return ("expired" if exc.expired else "credentials_required"), []
    except (OSError, ValueError):
        return "credentials_required", []
    return "configured", list(value.get("tested_skills", []))


def test(root: Path, desc: Mapping[str, Any], skill: str) -> None:
    state = read(root, desc)
    if status(root, desc)[0] != "configured":
        raise AuthError("Connect the service before testing")
    try:
        if desc["auth_type"] == "browser_sso":
            from evi_adapters.cartridge_browser import probe
            probe(desc, browser_node())
        elif desc["auth_type"] == "backoffice_session":
            jar = load_jar(root, desc)
            if skill == desc.get("tracer_skill"):
                probe_tracer(desc, jar)
            else:
                request(desc["base_url"] + "/api/me", jar=jar)
        else:
            try:
                fields = json.loads(read_private_file_bytes(key_path(root, desc), strict=True))
                if not isinstance(fields, dict) or not all(
                    isinstance(fields.get(k), str) for k in ("client_id", "client_secret")
                ):
                    raise ValueError
            except (OSError, ValueError):
                raise AuthError("Looker API credentials required") from None
            probe_looker(desc, fields)
    except AuthError as exc:
        state["tested_skills"] = [s for s in state.get("tested_skills", []) if s != skill]
        if exc.expired:
            state["expired"] = True
        write(root, desc, state)
        raise
    state["tested_skills"] = sorted(set(state.get("tested_skills", [])) | {skill})
    write(root, desc, state)


def disconnect(root: Path, desc: Mapping[str, Any]) -> None:
    value = read(root, desc)
    if not value:
        raise AuthError("No readable connection to disconnect")
    if "binding" not in value:
        # Legacy reference files can be explicitly detached via UI. Do not follow
        # their paths or delete anything in the operator's previous config.
        known = ({"session_file"}, {"credentials_file"}, {"bsk", "home"})
        if set(value) not in known:
            raise AuthError("Existing unmanaged credential cannot be safely disconnected")
        path(root, desc).unlink()
        return
    # Use the old stored mechanism, not the new declaration's mechanism.
    for p in (path(root, desc), session_path(root, desc), key_path(root, desc)):
        if p.is_file() and not p.is_symlink():
            p.unlink()
