from __future__ import annotations

import io
import json
import socket
import subprocess
import sys
from http.cookiejar import Cookie, MozillaCookieJar
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import pytest
from test_ui_security_access import _make_workstation_wb, _req

from evi.cartridge_binding import mark_session_expired, verify_skill
from evi.config import init_evi_home, mount_workbench
from evi.sandbox import load_workbench_credentials
from evi_adapters import cartridge_auth, cartridge_browser
from evi_adapters.runtime import open_runtime
from evi_adapters.ui_http import serve_ui

DECL = """
[setup.services.bof]
provider = "backoffice"
base_url = "https://office.example.invalid"
auth_type = "backoffice_session"
skills = ["tracker", "wiki"]
tracer_skill = "wiki"
tracer_origins = ["https://trace.example.invalid"]

[setup.services.kibana]
provider = "kibana"
base_url = "https://kibana.example.invalid"
auth_type = "browser_sso"
skills = ["chat"]
probe_index = "test-empty"

[setup.services.looker]
provider = "looker_api_4"
base_url = "https://looker.example.invalid/api/4.0"
auth_type = "looker_client_credentials"
skills = ["mail"]
"""


class Reply(io.BytesIO):
    status = 200


def cookie() -> Cookie:
    return Cookie(0, "session", "synthetic-cookie-only", None, False, "office.example.invalid",
                  False, False, "/", True, True, None, True, None, None, {}, False)


def test_special_auth_http(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    getaddrinfo = socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, *a, **k: getaddrinfo(host, *a, **k)
                        if host == "127.0.0.1" else pytest.fail("External network forbidden"))
    home = init_evi_home(tmp_path / "home").home
    wb = _make_workstation_wb(tmp_path, "team")
    manifest = wb / "workbench.toml"
    original = manifest.read_text()
    # Declare the four distinct test skills in the installed toolbox.
    import re
    original = re.sub(r"broker_skills = \[[^\n]*\]", 'broker_skills = ["tracker", "wiki", "chat", "mail"]', original)
    for slug in ("tracker", "wiki", "chat", "mail"):
        p = wb / "skills" / slug
        p.mkdir(parents=True, exist_ok=True)
        if not (p / "SKILL.md").exists():
            (p / "SKILL.md").write_text(f"---\nname: {slug}\ndescription: Fixture skill\n---\nFixture")
    manifest.write_text(original + DECL)
    mount_workbench(home, wb)
    wire: list[tuple[str, str, bytes | None, Any, Any]] = []
    reject = False
    reject_discovery = False
    reject_tracer = False

    def fake_open(*handlers: Any) -> Any:
        jar = next((h.cookiejar for h in handlers if hasattr(h, "cookiejar")), None)
        assert any(isinstance(h, cartridge_auth.NoRedirect) for h in handlers)

        class Opener:
            def open(self, req: Any, **kwargs: Any) -> Reply:
                wire.append((req.get_method(), req.full_url, req.data, req.get_header("Authorization"), jar))
                if req.full_url.endswith("/api/login"):
                    if reject:
                        from urllib.error import HTTPError
                        raise HTTPError(req.full_url, 401, "no", {}, None)
                    assert jar is not None
                    jar.set_cookie(cookie())
                if req.full_url.endswith("/api/config"):
                    if reject_discovery:
                        from urllib.error import HTTPError
                        raise HTTPError(req.full_url, 401, "no", {}, None)
                    return Reply(b'{"tracer_url":"https://trace.example.invalid"}')
                if "/api/traces?" in req.full_url:
                    assert jar is None and req.get_header("Authorization") is None
                    if reject_tracer:
                        from urllib.error import HTTPError
                        raise HTTPError(req.full_url, 401, "no", {}, None)
                    return Reply(b'{"data":[]}')
                if req.full_url.endswith("/api/4.0/login"):
                    return Reply(b'{"access_token":"synthetic-temporary-token"}')
                if "/dashboards/search?" in req.full_url:
                    return Reply(b'[]')
                return Reply(b'')
        return Opener()

    monkeypatch.setattr(cartridge_auth, "build_opener", fake_open)
    calls: list[list[str]] = []

    def fake_bsk(args: list[str], **kwargs: Any) -> Any:
        calls.append(args)
        response: dict[str, Any] = {}
        if "start" in args:
            response = {"session_id": "session-demo"}
        elif "sync" in args:
            response = {"context_id": "context-demo", "observation_id": "observation-demo"}
        elif "evaluate" in args:
            assert "credentials: 'same-origin'" in args[-1] and "test-empty" in args[-1]
            response = {"ok": True, "value": {"data": True}}
        return subprocess.CompletedProcess(args, 0, json.dumps(response), "")

    monkeypatch.setattr(cartridge_auth, "browser_node", lambda: {"bsk": sys.executable, "home": str(tmp_path)})
    from types import SimpleNamespace
    monkeypatch.setattr(cartridge_browser, "subprocess", SimpleNamespace(
        run=fake_bsk, TimeoutExpired=subprocess.TimeoutExpired))
    with open_runtime(home, owner="service") as rt, serve_ui(rt, port=0) as (port, tok, tick):
        token = tok.read_text().strip()

        def service(sid: str) -> dict[str, Any]:
            code, result = _req(port, token, "GET", "/api/v1/security")
            assert code == 200
            return next(s for s in result["workbenches"][0]["setup_services"] if s["id"] == sid)

        def post(sid: str, **body: Any) -> tuple[int, dict[str, Any]]:
            desc = service(sid)
            result = _req(port, token, "POST", f"/api/v1/workbenches/team/setup/{sid}",
                          {"revision": desc["revision"], **body})
            for secret in ("synthetic-password", "synthetic-cookie-only", "fixture+&secret",
                           "synthetic-temporary-token"):
                assert secret not in json.dumps(result)
            rt.pump()
            tick()
            return result

        assert service("bof")["status"] == "not_connected"
        legacy = tmp_path / "legacy.cookies"
        jar = MozillaCookieJar()
        jar.set_cookie(cookie())
        other = cookie()
        other.domain = "other.invalid"
        other.name = "foreign"
        other.value = "unrelated-secret"
        jar.set_cookie(other)
        jar.save(str(legacy), ignore_discard=True, ignore_expires=False)
        legacy.chmod(0o600)
        legacy_before = legacy.read_bytes()
        (wb / ".creds").mkdir(mode=0o700, exist_ok=True)
        reference = wb / ".creds/bof.json"
        reference.write_text(json.dumps({"session_file": str(legacy)}))
        reference.chmod(0o600)
        assert service("bof")["status"] == "session_available"
        assert post("bof", action="reuse_session", credential={"session_file": str(legacy)})[0] == 400
        assert post("bof", action="reuse_session")[0] == 200
        assert len(wire) == 1 and wire[0][0] == "GET" and wire[0][1].endswith("/api/me")
        assert "unrelated-secret" not in (wb / ".creds/bof-session.cookies").read_text()
        assert legacy.read_bytes() == legacy_before
        old_connection = verify_skill(wb, "tracker")
        assert old_connection is not None
        assert post("bof", action="disconnect")[0] == 200
        assert legacy.read_bytes() == legacy_before
        wire.clear()
        with pytest.raises(ValueError, match="Reconnect"):
            verify_skill(wb, "tracker")
        assert post("bof", credential={"username": "pilot", "password": "synthetic-password"},
                    confirm_brokers=True)[0] == 400
        assert post("bof", credential={"username": "pilot", "password": "synthetic-password"})[0] == 200
        assert json.loads(wire[0][2] or b"") == {"login": {"_username": "pilot", "_password": "synthetic-password"}}
        assert wire[1][1].endswith("/api/me")
        verify_skill(wb, "tracker")
        verify_skill(wb, "wiki")
        mark_session_expired(old_connection)  # late failure from a superseded invocation
        assert service("bof")["status"] == "configured"
        jar_path = wb / ".creds/bof-session.cookies"
        initial = jar_path.read_bytes()
        assert b"synthetic-password" not in initial and jar_path.stat().st_mode & 0o777 == 0o600
        assert "synthetic-password" not in (wb / ".creds/bof.json").read_text()
        env, values = load_workbench_credentials(wb / ".creds")
        assert "synthetic-cookie-only" in values and "EVI_CRED_BOF_SESSION" not in env
        reject = True
        assert post("bof", credential={"username": "pilot", "password": "bad"})[0] == 400
        assert jar_path.read_bytes() == initial
        reject = False
        code, result = post("bof", action="grant", skill="wiki", confirm_brokers=True)
        assert code == 200 and result["security"]["security"]["broker_skills"] == ["team/wiki"]
        assert post("bof", action="test", skill="tracker")[0] == 400
        assert post("bof", action="test", skill="wiki")[0] == 200
        assert set(service("bof")["tested_skills"]) == {"tracker", "wiki"}
        assert wire[-2][4] is not None and wire[-1][4] is None
        reject_tracer = True
        assert post("bof", action="test", skill="wiki")[0] == 400
        assert service("bof")["status"] == "configured"
        reject_tracer = False
        reject_discovery = True
        assert post("bof", action="test", skill="wiki")[0] == 400
        assert service("bof")["status"] == "expired"
        reject_discovery = False
        assert post("bof", credential={"username": "pilot", "password": "synthetic-password"})[0] == 200
        assert service("bof")["status"] == "configured"
        # Actual broker exit-status path sets shared state to expired, not merely a UI label.
        (wb / "skills/wiki/scripts").mkdir(exist_ok=True)
        (wb / "skills/wiki/scripts/run.py").write_text("raise SystemExit(77)\n")
        code, result = _req(port, token, "POST", "/api/v1/skills/run", {"workbench": "team", "skill": "wiki"})
        assert code == 200 and result["exit_code"] == 77 and "Settings" in result["output"]
        assert service("bof")["status"] == "expired"
        assert post("bof", credential={"username": "pilot", "password": "synthetic-password"})[0] == 200
        assert service("bof")["status"] == "configured"
        assert post("bof", action="grant", skill="tracker", confirm_brokers=True)[0] == 200
        assert post("bof", action="revoke", skill="wiki")[0] == 200
        assert jar_path.exists()
        assert post("looker", credential={"client_id": "pilot", "client_secret": "fixture+&secret"})[0] == 200
        login, query, logout = wire[-3:]
        assert parse_qs((login[2] or b"").decode())["client_secret"] == ["fixture+&secret"]
        assert query[3] == logout[3] == "token synthetic-temporary-token" and logout[0] == "DELETE"
        assert "synthetic-temporary-token" not in (wb / ".creds/looker-client.json").read_text()
        assert post("kibana", credential={})[0] == 200
        assert any("--no-focus" in c for c in calls)
        assert calls[-1][-3:] == ["session", "stop", "session-demo"]
        assert set(json.loads((wb / ".creds/kibana.json").read_text())) == {
            "type", "binding", "bsk", "home", "tested_skills", "expired", "skills", "connection_id"}
        manifest.write_text(original + DECL.replace("office.example.invalid", "new.example.invalid"))
        assert service("bof")["status"] == "changed"
        with pytest.raises(ValueError, match="Reconnect"):
            verify_skill(wb, "tracker")
        assert post("bof", credential={"username": "pilot", "password": "bad"})[0] == 400
        assert post("bof", action="disconnect")[0] == 200
        assert not jar_path.exists()


def test_looker_cleanup_and_tracer_origin(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []
    def fail(url: str, **kwargs: Any) -> Any:
        calls.append((url, kwargs))
        if url.endswith("/login"):
            return {"access_token": "fixture-token"}
        if url.endswith("/logout"):
            raise cartridge_auth.AuthError("logout error")
        raise cartridge_auth.AuthError("query error")
    monkeypatch.setattr(cartridge_auth, "request", fail)
    desc = {"base_url": "https://test.invalid/api/4.0"}
    with pytest.raises(cartridge_auth.AuthError, match="query error"):
        cartridge_auth.probe_looker(desc, {"client_id": "id", "client_secret": "secret"})
    assert calls[-1][1]["method"] == "DELETE"
    with (pytest.raises(cartridge_auth.AuthError, match="logout failed"),
          cartridge_auth.looker_session(desc["base_url"], {"client_id": "id", "client_secret": "secret"})):
        pass
    monkeypatch.setattr(cartridge_auth, "request", lambda *a, **kw: {"tracer_url": "https://unapproved.invalid"})
    with pytest.raises(cartridge_auth.AuthError, match="unapproved origin"):
        cartridge_auth.probe_tracer({"base_url": "https://office.invalid",
                                     "tracer_origins": ["https://trace.invalid"]}, MozillaCookieJar())


def test_browser_probe_js() -> None:
    import shutil
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js is unavailable")
    js = cartridge_browser.fetch_script({"base_url": "https://kibana.example.invalid", "probe_index": "empty-index"})
    program = """
const assert = require("node:assert/strict");
const probe = () => """ + js + """;
(async () => {
    let calls = 0;
    global.location = {origin: "https://other.invalid"};
    global.fetch = async (url, opts) => {
        calls++;
        assert.equal(url, "https://kibana.example.invalid/internal/search/es");
        assert.equal(opts.credentials, "same-origin");
        assert.equal(opts.redirect, "manual");
        assert.equal(JSON.parse(opts.body).params.index, "empty-index");
        if (calls === 1) return {type:"opaqueredirect"};
        return Response.json({hits:{hits:[]}, unrelated:"not returned"});
    };
    assert.deepEqual(await probe(), {failure:"origin"});
    assert.equal(calls, 0);
    location.origin = "https://kibana.example.invalid";
    assert.deepEqual(await probe(), {failure:"login"});
    assert.deepEqual(await probe(), {data:true});
})().catch(err => {console.error(err); process.exitCode = 1;});
"""
    subprocess.run([node, "-e", program], check=True)
