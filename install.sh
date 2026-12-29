#!/bin/sh
# One-command installer for EVI (CLI + Web UI + single-command launcher `evi-app`) on Linux / WSL2.
set -eu

download_file() {
    url=$1
    dest=$2
    token=${GITHUB_TOKEN:-${GH_TOKEN:-}}
    if [ -n "$token" ]; then
        curl -fsSL -H "Authorization: Bearer $token" "$url" -o "$dest"
    else
        curl -fsSL "$url" -o "$dest"
    fi
}

ensure_bwrap() {
    if command -v bwrap >/dev/null 2>&1; then
        return 0
    fi
    if [ "${EVI_NO_SUDO:-0}" = "1" ] || ! command -v apt-get >/dev/null 2>&1; then
        printf 'Note: bubblewrap (bwrap) is not installed; sandboxed skills/workers need: sudo apt-get install -y bubblewrap\n' >&2
        return 0
    fi
    if [ "$(id -u)" -eq 0 ]; then
        echo 'Installing bubblewrap sandbox...'
        apt-get update -qq && apt-get install -y -qq bubblewrap || true
        return 0
    fi
    if command -v sudo >/dev/null 2>&1; then
        if sudo -n true 2>/dev/null; then
            echo 'Installing bubblewrap sandbox...'
            sudo -n apt-get update -qq && sudo -n apt-get install -y -qq bubblewrap || true
            return 0
        fi
        if [ -r /dev/tty ] && [ -w /dev/tty ]; then
            echo 'Installing bubblewrap sandbox (may ask for your Linux/WSL password)...'
            (sudo apt-get update -qq && sudo apt-get install -y -qq bubblewrap) </dev/tty || \
                printf 'Note: skipped bubblewrap install. Install later with: sudo apt-get install -y bubblewrap\n' >&2
            return 0
        fi
    fi
    printf 'Note: bubblewrap (bwrap) not found. Install later with: sudo apt-get install -y bubblewrap\n' >&2
}

write_evi_app_launcher() {
    launcher=$1
    cat > "$launcher" <<'LAUNCHER'
#!/bin/sh
# Single-command launcher for EVI: starts full EVI (`evi-app-agent up --ui` when installed,
# or `evi up --ui` with --core) + EVI-ui Active Space and opens the browser.
set -eu

action="start"
profile_flag=""
home_dir=""
workspace_dir=""
agent_mode=""
core_mode=""
api_port=""
explicit_api_port=""
ui_port=""
open_flag="--open"
verbose_flag=""

while [ $# -gt 0 ]; do
    case "$1" in
        start|stop|restart|status) action=$1; shift ;;
        --stop) action="stop"; shift ;;
        --restart) action="restart"; shift ;;
        --status) action="status"; shift ;;
        --personal|--work)
            if [ -n "$profile_flag" ] && [ "$profile_flag" != "$1" ]; then
                echo "Error: --personal and --work cannot be combined." >&2
                exit 2
            fi
            profile_flag=$1; shift ;;
        --agent) agent_mode=1; shift ;;
        --core) core_mode=1; shift ;;
        --home)
            [ $# -ge 2 ] || { echo "Missing value for --home" >&2; exit 2; }
            home_dir=$2; shift 2 ;;
        --workspace)
            [ $# -ge 2 ] || { echo "Missing value for --workspace" >&2; exit 2; }
            workspace_dir=$2; shift 2 ;;
        --api-port)
            [ $# -ge 2 ] || { echo "Missing value for --api-port" >&2; exit 2; }
            api_port=$2; explicit_api_port=1; shift 2 ;;
        --ui-port)
            [ $# -ge 2 ] || { echo "Missing value for --ui-port" >&2; exit 2; }
            ui_port=$2; shift 2 ;;
        --no-open) open_flag=""; shift ;;
        --verbose) verbose_flag="--verbose"; shift ;;
        -h|--help)
            cat <<'EOF'
Usage: evi [start|stop|restart|status] [--personal | --work | --home DIR]
           [--workspace DIR] [--core | --agent] [--api-port PORT] [--ui-port PORT]
           [--no-open] [--verbose]

Starts the full local EVI runtime (`evi-app-agent up --ui` when installed, or bare
`evi up --ui` with --core) and the Active Space web UI together, opens the browser
automatically (including Windows browser from WSL2), and stops both cleanly on Ctrl+C
or terminal close (SIGHUP). Re-running `evi` / `evi-app` safely replaces any previous
background EVI service or paused (Ctrl+Z) session for the same profile.
EOF
            exit 0 ;;
        *)
            echo "Unknown option: $1 (try evi-app --help)" >&2
            exit 2 ;;
    esac
done

if [ -n "$profile_flag" ] && [ -n "$home_dir" ]; then
    echo "Error: --home cannot be combined with --personal or --work." >&2
    exit 2
fi
if [ -n "$core_mode" ] && [ -n "$agent_mode" ]; then
    echo "Error: --core and --agent cannot be combined." >&2
    exit 2
fi

bin_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ -n "$core_mode" ]; then
    evi_bin="$bin_dir/evi"
    if [ ! -x "$evi_bin" ]; then
        evi_bin=$(command -v evi || true)
    fi
    if [ -z "$evi_bin" ] || [ ! -x "$evi_bin" ]; then
        echo "Error: evi binary not found. Re-run the installer." >&2
        exit 1
    fi
elif [ -n "$agent_mode" ]; then
    evi_bin="${EVI_BIN:-$bin_dir/evi-app-agent}"
    if [ ! -x "$evi_bin" ]; then
        evi_bin=$(command -v evi-app-agent || true)
    fi
    if [ -z "$evi_bin" ] || [ ! -x "$evi_bin" ]; then
        echo "Error: evi-app-agent not found. Re-run the installer without --skip-agent." >&2
        exit 1
    fi
elif [ -n "${EVI_BIN:-}" ]; then
    evi_bin="$EVI_BIN"
    if [ ! -x "$evi_bin" ]; then
        echo "Error: EVI_BIN is not executable: $evi_bin" >&2
        exit 1
    fi
elif [ -x "$bin_dir/evi-app-agent" ]; then
    evi_bin="$bin_dir/evi-app-agent"
else
    evi_bin="$bin_dir/evi"
    if [ ! -x "$evi_bin" ]; then
        evi_bin=$(command -v evi || true)
    fi
    if [ -z "$evi_bin" ] || [ ! -x "$evi_bin" ]; then
        echo "Error: evi binary not found. Re-run the installer." >&2
        exit 1
    fi
fi
if [ -n "$workspace_dir" ]; then
    case "$(basename -- "$evi_bin")" in
        *agent*) ;;
        *)
            echo "Error: --workspace requires EVI-agent (omit --core or reinstall without --skip-agent)." >&2
            exit 2 ;;
    esac
fi
evi_py="${EVI_PYTHON:-$HOME/.local/share/evi/tools/evi-core/bin/python}"
ui_dir="${EVI_UI_DIR:-$HOME/.local/share/evi/ui}"
if [ ! -x "$evi_py" ]; then
    evi_py=$(command -v python3 || true)
fi
if [ -z "$evi_py" ] || [ ! -x "$evi_py" ]; then
    echo "Error: Python 3.12+ runtime not found." >&2
    exit 1
fi
if [ "$action" != "stop" ] && [ "$action" != "status" ] && [ ! -f "$ui_dir/serve.py" ]; then
    echo "Error: EVI-ui not found in $ui_dir. Re-run the installer without EVI_SKIP_UI=1." >&2
    exit 1
fi

# Resolve target profile, EVI_HOME, and default loopback ports.
resolved_profile="personal"
if [ "$profile_flag" = "--work" ]; then
    resolved_profile="work"
elif [ -z "$profile_flag" ] && [ -z "$home_dir" ] && [ -z "${EVI_HOME:-}" ]; then
    resolved_profile=$("$evi_py" -c "from evi.config import get_default_node; print(get_default_node())" 2>/dev/null || echo "personal")
fi
if [ -z "$api_port" ]; then
    if [ "$resolved_profile" = "work" ]; then api_port=7701; else api_port=7700; fi
fi
if [ -z "$ui_port" ]; then
    if [ "$resolved_profile" = "work" ]; then ui_port=8788; else ui_port=8787; fi
fi
resolved_home=$("$evi_py" -c '
import os, sys
from pathlib import Path
from evi.config import get_default_node, node_profile_home, resolve_evi_home
home_arg, prof_flag = sys.argv[1], sys.argv[2]
if home_arg:
    print(Path(home_arg).expanduser().resolve())
elif prof_flag == "--work":
    print(node_profile_home("work"))
elif prof_flag == "--personal":
    print(node_profile_home("personal"))
elif os.environ.get("EVI_HOME", "").strip():
    print(resolve_evi_home(None))
else:
    print(node_profile_home(get_default_node()))
' "$home_dir" "$profile_flag")

# Manage lifecycle of previous EVI processes belonging strictly to resolved_home / target ports.
manage_existing() {
    mode=$1
    "$evi_py" - "$mode" "$resolved_home" "$api_port" "$ui_port" "$$" <<'PY'
import fcntl, json, os, signal, socket, sys, time
from pathlib import Path

mode = sys.argv[1]
home = Path(sys.argv[2])
# Reject invalid launch settings before touching a running session.
def parse_port(option, value):
    try:
        port = int(value)
    except ValueError:
        port = 0
    if not value.isascii() or not value.isdecimal() or not 1 <= port <= 65535:
        print(f"Error: {option} must be in 1..65535", file=sys.stderr)
        raise SystemExit(2)
    return port

api_port = parse_port("--api-port", sys.argv[3])
ui_port = parse_port("--ui-port", sys.argv[4])
if api_port == ui_port:
    print("Error: --api-port and --ui-port must be different.", file=sys.stderr)
    raise SystemExit(2)
self_pid = int(sys.argv[5])
runtime = home / "runtime"
my_uid = os.getuid()
ignore_pids = {self_pid, os.getpid(), os.getppid()}

def _port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), 0.15):
            return True
    except OSError:
        return False

def _proc_info(pid: int) -> tuple[str, list[str]] | None:
    if pid <= 1 or pid in ignore_pids:
        return None
    pdir = Path(f"/proc/{pid}")
    try:
        if pdir.stat().st_uid != my_uid:
            return None
        stat_text = (pdir / "stat").read_text(encoding="utf-8", errors="ignore")
        rparen = stat_text.rfind(")")
        state = stat_text[rparen + 2 : rparen + 3] if rparen != -1 else "?"
        if state == "Z":
            return None
        raw_cmd = (pdir / "cmdline").read_bytes()
        parts = [p.decode("utf-8", errors="ignore") for p in raw_cmd.split(b"\x00") if p]
        return state, parts
    except OSError:
        return None

def _is_evi_cmd(parts: list[str]) -> bool:
    joined = " ".join(parts)
    if "evi-app" in joined or "evi-agent" in joined or "evi_agent" in joined or "evi_adapters" in joined:
        return True
    if parts and "evi-core" in parts[0]:
        return True
    if any(Path(p).name in {"evi", "evi-app", "evi-agent", "evi-app-agent"} for p in parts[:2]):
        return True
    if "serve.py" in joined and ("evi" in joined or "EVI-ui" in joined):
        return True
    return False

def _read_lock_owner() -> tuple[bool, int | None, str]:
    lock_path = runtime / "kernel.lock"
    if not lock_path.is_file() or lock_path.is_symlink():
        return False, None, ""
    held = False
    try:
        with lock_path.open("r", encoding="utf-8") as fh:
            try:
                fcntl.flock(fh, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                held = True
    except OSError:
        return False, None, ""
    if not held:
        return False, None, ""
    try:
        data = json.loads(lock_path.read_text(encoding="utf-8"))
        pid = int(data.get("pid") or 0) or None
        owner = str(data.get("owner") or "")
        return True, pid, owner
    except Exception:
        return True, None, ""

def _read_json_pids(path: Path) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    if not path.is_file() or path.is_symlink():
        return out
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return out
    if isinstance(data, dict):
        for key in ("pid", "ui_pid", "core_pid", "launcher_pid"):
            val = data.get(key)
            if isinstance(val, int) and val > 1:
                out.append((val, f"{path.name}:{key}"))
    return out

def _find_legacy_ui_pids(target_port: int) -> list[tuple[int, str]]:
    found: list[tuple[int, str]] = []
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return found
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        info = _proc_info(pid)
        if not info:
            continue
        _, parts = info
        joined = " ".join(parts)
        if "serve.py" not in joined or ("evi" not in joined and "EVI-ui" not in joined):
            continue
        # Match explicit --port <target_port>, or default port 8787 when --port is omitted.
        port_val = 8787
        for idx, tok in enumerate(parts):
            if tok == "--port" and idx + 1 < len(parts) and parts[idx + 1].isdigit():
                port_val = int(parts[idx + 1])
            elif tok.startswith("--port=") and tok[7:].isdigit():
                port_val = int(tok[7:])
        if port_val == target_port:
            found.append((pid, f"legacy-ui:{target_port}"))
    return found

def _collect_targets() -> tuple[list[tuple[int, str, str]], tuple[int, str] | None]:
    targets: dict[int, tuple[str, str]] = {}
    active_chat: tuple[int, str] | None = None
    held, lock_pid, lock_owner = _read_lock_owner()
    if held and lock_pid:
        info = _proc_info(lock_pid)
        if info and _is_evi_cmd(info[1]):
            state = info[0]
            if lock_owner == "cli:chat" and state != "T":
                active_chat = (lock_pid, state)
            targets[lock_pid] = (lock_owner or "core", state)
    for pf in (runtime / "ui.pid", runtime / "evi-app.pid"):
        for pid, role in _read_json_pids(pf):
            info = _proc_info(pid)
            if info and _is_evi_cmd(info[1]) and pid not in targets:
                targets[pid] = (role, info[0])
    if _port_open(ui_port):
        for pid, role in _find_legacy_ui_pids(ui_port):
            info = _proc_info(pid)
            if info and pid not in targets:
                targets[pid] = (role, info[0])
    return [(pid, role, state) for pid, (role, state) in targets.items()], active_chat

targets, active_chat = _collect_targets()

if mode == "status":
    if not targets:
        print(f"EVI is stopped for {home} (ports {api_port}/{ui_port}).")
        raise SystemExit(1)
    print(f"EVI is running for {home}:")
    for pid, role, state in targets:
        extra = " [paused via Ctrl+Z]" if state == "T" else ""
        print(f"  pid={pid} role={role} state={state}{extra}")
    raise SystemExit(0)

if mode == "start" and active_chat is not None:
    chat_pid, _ = active_chat
    print(
        f"Error: active EVI terminal chat is using {home} (pid {chat_pid}). "
        "Exit it with /exit, or run: evi-app restart",
        file=sys.stderr,
    )
    raise SystemExit(1)

if targets:
    for pid, role, state in targets:
        note = " (paused)" if state == "T" else ""
        print(f"Stopping previous EVI process (pid {pid}, {role}{note})...", flush=True)
        try:
            os.kill(pid, signal.SIGTERM)
            if state == "T":
                os.kill(pid, signal.SIGCONT)
        except OSError:
            pass
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        alive = [pid for pid, _, _ in targets if _proc_info(pid) is not None]
        if not alive:
            break
        time.sleep(0.1)
    survivors = [pid for pid, _, _ in targets if _proc_info(pid) is not None]
    for pid in survivors:
        try:
            os.kill(pid, signal.SIGCONT)
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    if survivors:
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            if not any(_proc_info(pid) is not None for pid in survivors):
                break
            time.sleep(0.05)

# Clean up stale PID files and wait briefly for lock/ports to release.
for stale in (runtime / "evi-app.pid", runtime / "ui.pid"):
    if stale.is_file() and not stale.is_symlink():
        try:
            stale.unlink(missing_ok=True)
        except OSError:
            pass

if mode == "stop":
    if targets:
        print(f"Stopped EVI for {home}.")
    else:
        print(f"EVI is not running for {home}.")
    raise SystemExit(0)

wait_deadline = time.monotonic() + 2.0
while time.monotonic() < wait_deadline:
    held, _, _ = _read_lock_owner()
    if not held and not _port_open(api_port) and not _port_open(ui_port):
        break
    time.sleep(0.1)

held, lock_pid, lock_owner = _read_lock_owner()
if held:
    print(
        f"Error: {home} is still locked (pid={lock_pid}, owner={lock_owner}). "
        "Run `evi-app stop` and try again.",
        file=sys.stderr,
    )
    raise SystemExit(1)
if _port_open(api_port):
    print(
        f"Error: loopback port 127.0.0.1:{api_port} is in use by another process. "
        f"Try: evi-app --api-port {api_port + 10}",
        file=sys.stderr,
    )
    raise SystemExit(1)
if _port_open(ui_port):
    print(
        f"Error: loopback port 127.0.0.1:{ui_port} is in use by another process. "
        f"Try: evi-app --ui-port {ui_port + 10}",
        file=sys.stderr,
    )
    raise SystemExit(1)
PY
}

if [ "$action" = "status" ]; then
    manage_existing status
    exit $?
fi
if [ "$action" = "stop" ]; then
    manage_existing stop
    exit $?
fi

manage_existing "$action"

core_pid=""
ui_pid=""
pid_file="$resolved_home/runtime/evi-app.pid"
write_pid_file() {
    mkdir -p "$resolved_home/runtime"
    chmod 700 "$resolved_home/runtime" 2>/dev/null || true
    if [ ! -L "$pid_file" ]; then
        printf '{"launcher_pid": %s, "core_pid": %s, "ui_pid": %s}\n' \
            "$$" "${core_pid:-0}" "${ui_pid:-0}" > "$pid_file" 2>/dev/null || true
        chmod 600 "$pid_file" 2>/dev/null || true
    fi
}

stop_child() {
    p=$1
    [ -n "$p" ] || return 0
    kill -TERM "$p" 2>/dev/null || true
    kill -CONT "$p" 2>/dev/null || true
}

cleanup() {
    trap - INT TERM HUP QUIT EXIT
    stop_child "$ui_pid"
    stop_child "$core_pid"
    t=0
    while [ "$t" -lt 30 ]; do
        u_alive=0
        c_alive=0
        if [ -n "$ui_pid" ] && kill -0 "$ui_pid" 2>/dev/null; then u_alive=1; fi
        if [ -n "$core_pid" ] && kill -0 "$core_pid" 2>/dev/null; then c_alive=1; fi
        if [ "$u_alive" -eq 0 ] && [ "$c_alive" -eq 0 ]; then
            break
        fi
        sleep 0.1
        t=$((t + 1))
    done
    if [ -n "$ui_pid" ] && kill -0 "$ui_pid" 2>/dev/null; then
        kill -KILL "$ui_pid" 2>/dev/null || true
    fi
    if [ -n "$core_pid" ] && kill -0 "$core_pid" 2>/dev/null; then
        kill -KILL "$core_pid" 2>/dev/null || true
    fi
    if [ -f "$pid_file" ] && [ ! -L "$pid_file" ] && grep -q "\"launcher_pid\": $$" "$pid_file" 2>/dev/null; then
        rm -f "$pid_file" 2>/dev/null || true
    fi
    wait 2>/dev/null || true
}
trap cleanup INT TERM HUP QUIT EXIT

# On first launch of a standard profile (~/.evi or ~/.evi-work), mount bundled EVI-workstation
# WITHOUT approving broker skills (offline pdf-reader / doc-reader work immediately in bwrap;
# personal and work contours get separate workstation directories so .creds/ never mix).
"$evi_py" - "$resolved_home" "$resolved_profile" \
    "${EVI_WORKSTATION_DIR:-$HOME/.local/share/evi/workstation}" \
    "${EVI_WORKSTATION_WORK_DIR:-$HOME/.local/share/evi/workstation-work}" <<'PY' || true
import os, shutil, sys
from pathlib import Path
from evi.config import init_evi_home, mount_workbench, node_profile_home

home = Path(sys.argv[1]).resolve()
profile = sys.argv[2]
ws_personal = Path(sys.argv[3]).expanduser().resolve()
ws_work = Path(sys.argv[4]).expanduser().resolve()

if not (ws_personal / "workbench.toml").is_file():
    raise SystemExit(0)
if (home / "kernel.toml").exists():
    raise SystemExit(0)

std_personal = node_profile_home("personal")
std_work = node_profile_home("work")
if home == std_personal:
    target_ws = ws_personal
    init_profile = "personal"
elif home == std_work:
    target_ws = ws_work
    init_profile = "work"
else:
    raise SystemExit(0)

marker = home / "runtime" / ".workstation-bundled"
if marker.exists():
    raise SystemExit(0)

if target_ws != ws_personal and not (target_ws / "workbench.toml").is_file():
    target_ws.parent.mkdir(parents=True, exist_ok=True)
    tmp_ws = target_ws.with_name(f"{target_ws.name}.seed.{os.getpid()}")
    shutil.rmtree(tmp_ws, ignore_errors=True)
    tmp_ws.mkdir(parents=True, exist_ok=True)
    for name in ("workbench.toml", "workstation.example.toml", "README.md", "LICENSE"):
        src = ws_personal / name
        if src.is_file() and not src.is_symlink():
            shutil.copy2(src, tmp_ws / name)
    for sub in ("docs", "skills", "src"):
        src = ws_personal / sub
        if src.is_dir() and not src.is_symlink():
            shutil.copytree(src, tmp_ws / sub, symlinks=False)
    try:
        tmp_ws.rename(target_ws)
    except OSError:
        shutil.rmtree(tmp_ws, ignore_errors=True)

init_evi_home(home, profile=init_profile)
mount_workbench(home, target_ws)
marker.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write("1\n")
PY

# Start EVI-core (or EVI-agent) HTTP+SSE UI API.
set --
if [ -n "$profile_flag" ]; then set -- "$@" "$profile_flag"; fi
set -- "$@" up --ui --ui-port "$api_port"
if [ -n "$home_dir" ]; then set -- "$@" --home "$home_dir"; fi
if [ -n "$workspace_dir" ]; then set -- "$@" --workspace "$workspace_dir"; fi
if [ -n "$verbose_flag" ]; then set -- "$@" "$verbose_flag"; fi
"$evi_bin" "$@" &
core_pid=$!
write_pid_file

# Wait up to 15s for THIS core process to bind api_port and publish ui.token.
ready=0
i=0
while [ "$i" -lt 150 ]; do
    if ! kill -0 "$core_pid" 2>/dev/null; then
        echo "Error: EVI core exited before starting the UI API." >&2
        wait "$core_pid" || exit $?
        exit 1
    fi
    if [ -s "$resolved_home/runtime/ui.token" ] && \
       "$evi_py" -c "import socket, sys; s = socket.create_connection(('127.0.0.1', int(sys.argv[1])), 0.2); s.close()" "$api_port" 2>/dev/null; then
        ready=1
        break
    fi
    sleep 0.1
    i=$((i + 1))
done
if [ "$ready" -ne 1 ]; then
    echo "Error: timed out waiting for EVI API on 127.0.0.1:$api_port." >&2
    exit 1
fi

# Start EVI-ui Active Space on loopback.
set -- "$ui_dir/serve.py" --port "$ui_port"
if [ -n "$explicit_api_port" ] || [ -n "$home_dir" ]; then
    set -- "$@" --node "http://127.0.0.1:$api_port"
fi
if [ -n "$home_dir" ]; then
    set -- "$@" --evi-home "$home_dir"
elif [ -n "$profile_flag" ]; then
    set -- "$@" "$profile_flag"
fi
if [ -n "$open_flag" ]; then set -- "$@" "$open_flag"; fi
if [ -n "$verbose_flag" ]; then set -- "$@" "$verbose_flag"; fi

"$evi_py" "$@" &
ui_pid=$!
write_pid_file

# Wait briefly so an immediate UI bind error exits cleanly instead of printing "running".
ui_ready=0
j=0
while [ "$j" -lt 50 ]; do
    if ! kill -0 "$ui_pid" 2>/dev/null; then
        echo "Error: EVI-ui exited before starting on 127.0.0.1:$ui_port." >&2
        wait "$ui_pid" || exit $?
        exit 1
    fi
    if "$evi_py" -c "import socket, sys; s = socket.create_connection(('127.0.0.1', int(sys.argv[1])), 0.2); s.close()" "$ui_port" 2>/dev/null; then
        ui_ready=1
        break
    fi
    sleep 0.1
    j=$((j + 1))
done
if [ "$ui_ready" -ne 1 ]; then
    echo "Error: timed out waiting for EVI-ui on 127.0.0.1:$ui_port." >&2
    exit 1
fi

echo "EVI Active Space is running: http://127.0.0.1:$ui_port/  (Ctrl+C or 'evi-app stop' to stop)"
# Keep running until either child exits or a signal arrives.
while kill -0 "$core_pid" 2>/dev/null && kill -0 "$ui_pid" 2>/dev/null; do
    sleep 0.5
done
LAUNCHER
    chmod 755 "$launcher"
}

install_ui() {
    if [ "${EVI_SKIP_UI:-0}" = "1" ]; then
        return 0
    fi
    tmp_dir=$1
    ui_target="${EVI_UI_DIR:-$HOME/.local/share/evi/ui}"
    ui_archive="${EVI_UI_ARCHIVE:-}"
    ui_url="${EVI_UI_URL:-https://github.com/bertigerr/EVI-ui/archive/refs/heads/main.tar.gz}"

    if [ -z "$ui_archive" ]; then
        ui_archive="$tmp_dir/evi-ui.tar.gz"
        echo 'Downloading EVI-ui Active Space...'
        if ! download_file "$ui_url" "$ui_archive"; then
            printf 'Warning: could not download EVI-ui (%s). CLI `evi` is still installed.\n' "$ui_url" >&2
            return 0
        fi
    fi

    ui_stage="$tmp_dir/ui-stage"
    mkdir -p "$ui_stage"
    # Support both GitHub archive (single top-level folder) and flat bundle tarballs.
    tar -xzf "$ui_archive" -C "$ui_stage"
    src_dir="$ui_stage"
    if [ ! -f "$src_dir/serve.py" ]; then
        for d in "$ui_stage"/*; do
            if [ -d "$d" ] && [ -f "$d/serve.py" ]; then
                src_dir="$d"
                break
            fi
        done
    fi
    if [ ! -f "$src_dir/serve.py" ]; then
        printf 'Error: EVI-ui archive did not contain serve.py\n' >&2
        exit 1
    fi

    mkdir -p "$(dirname "$ui_target")"
    ui_next="${ui_target}.new.$$"
    ui_old="${ui_target}.old.$$"
    rm -rf "$ui_next" "$ui_old"
    cp -R "$src_dir" "$ui_next"
    if [ -e "$ui_target" ]; then
        mv "$ui_target" "$ui_old"
    fi
    mv "$ui_next" "$ui_target"
    rm -rf "$ui_old"
}

copy_workstation_tree() {
    src_dir=$1
    dest_dir=$2
    mkdir -p "$dest_dir"
    for item in workbench.toml workstation.example.toml README.md LICENSE; do
        if [ -f "$src_dir/$item" ] && [ ! -L "$src_dir/$item" ]; then
            cp -p "$src_dir/$item" "$dest_dir/$item"
        fi
    done
    for sub in docs skills src; do
        if [ -d "$src_dir/$sub" ] && [ ! -L "$src_dir/$sub" ]; then
            cp -R "$src_dir/$sub" "$dest_dir/$sub"
        fi
    done
}

sync_workstation_dir() {
    src_dir=$1
    ws_target=$2
    mkdir -p "$(dirname "$ws_target")"
    ws_next="${ws_target}.new.$$"
    ws_old="${ws_target}.old.$$"
    rm -rf "$ws_next" "$ws_old"
    copy_workstation_tree "$src_dir" "$ws_next"
    # Preserve user-owned workstation.toml, .creds/ (with strict permissions), and custom skills.
    if [ -d "$ws_target" ] && [ ! -L "$ws_target" ]; then
        if [ -f "$ws_target/workstation.toml" ] && [ ! -L "$ws_target/workstation.toml" ]; then
            cp -p "$ws_target/workstation.toml" "$ws_next/workstation.toml"
        fi
        if [ -d "$ws_target/.creds" ] && [ ! -L "$ws_target/.creds" ]; then
            cp -Rp "$ws_target/.creds" "$ws_next/.creds"
        fi
        if [ -d "$ws_target/skills" ] && [ ! -L "$ws_target/skills" ]; then
            for custom_skill in "$ws_target/skills"/*; do
                [ -e "$custom_skill" ] || continue
                base_skill=$(basename "$custom_skill")
                if [ ! -e "$ws_next/skills/$base_skill" ]; then
                    cp -Rp "$custom_skill" "$ws_next/skills/$base_skill"
                fi
            done
        fi
        mv "$ws_target" "$ws_old"
    fi
    mv "$ws_next" "$ws_target"
    rm -rf "$ws_old"
}

install_workstation() {
    if [ "${EVI_SKIP_WORKSTATION:-0}" = "1" ]; then
        return 0
    fi
    tmp_dir=$1
    ws_target="${EVI_WORKSTATION_DIR:-$HOME/.local/share/evi/workstation}"
    ws_work_target="${EVI_WORKSTATION_WORK_DIR:-$HOME/.local/share/evi/workstation-work}"
    ws_archive="${EVI_WORKSTATION_ARCHIVE:-}"
    ws_url="${EVI_WORKSTATION_URL:-https://github.com/bertigerr/EVI-workstation/archive/refs/heads/main.tar.gz}"

    if [ -z "$ws_archive" ]; then
        ws_archive="$tmp_dir/evi-workstation.tar.gz"
        echo 'Downloading EVI-workstation...'
        if ! download_file "$ws_url" "$ws_archive"; then
            printf 'Warning: could not download EVI-workstation (%s). Continuing without bundled workstation.\n' "$ws_url" >&2
            return 0
        fi
    fi

    ws_stage="$tmp_dir/ws-stage"
    mkdir -p "$ws_stage"
    tar -xzf "$ws_archive" -C "$ws_stage"
    src_dir="$ws_stage"
    if [ ! -f "$src_dir/workbench.toml" ]; then
        for d in "$ws_stage"/*; do
            if [ -d "$d" ] && [ -f "$d/workbench.toml" ]; then
                src_dir="$d"
                break
            fi
        done
    fi
    if [ ! -f "$src_dir/workbench.toml" ]; then
        printf 'Error: EVI-workstation archive did not contain workbench.toml\n' >&2
        exit 1
    fi

    sync_workstation_dir "$src_dir" "$ws_target"
    # If an isolated work contour workstation copy already exists, refresh its code too.
    if [ -d "$ws_work_target" ] && [ ! -L "$ws_work_target" ] && [ -f "$ws_work_target/workbench.toml" ]; then
        sync_workstation_dir "$src_dir" "$ws_work_target"
    fi
}

mount_existing_nodes_workstation() {
    if [ "${EVI_SKIP_WORKSTATION:-0}" = "1" ]; then
        return 0
    fi
    evi_py="$HOME/.local/share/evi/tools/evi-core/bin/python"
    ws_personal="${EVI_WORKSTATION_DIR:-$HOME/.local/share/evi/workstation}"
    ws_work="${EVI_WORKSTATION_WORK_DIR:-$HOME/.local/share/evi/workstation-work}"
    [ -x "$evi_py" ] && [ -f "$ws_personal/workbench.toml" ] || return 0

    "$evi_py" - "$ws_personal" "$ws_work" <<'PY' || true
import os, shutil, sys
from pathlib import Path
from evi.config import KernelConfig, mount_workbench, node_profile_home

ws_personal = Path(sys.argv[1]).expanduser().resolve()
ws_work = Path(sys.argv[2]).expanduser().resolve()

for profile, target_ws in (("personal", ws_personal), ("work", ws_work)):
    home = node_profile_home(profile)
    cfg_path = home / "kernel.toml"
    marker = home / "runtime" / ".workstation-bundled"
    if not cfg_path.is_file() or marker.exists():
        continue
    try:
        cfg = KernelConfig.load(home)
    except Exception:
        continue
    if "workstation" not in cfg.mounts:
        if target_ws != ws_personal and not (target_ws / "workbench.toml").is_file():
            target_ws.parent.mkdir(parents=True, exist_ok=True)
            tmp_ws = target_ws.with_name(f"{target_ws.name}.seed.{os.getpid()}")
            shutil.rmtree(tmp_ws, ignore_errors=True)
            tmp_ws.mkdir(parents=True, exist_ok=True)
            for name in ("workbench.toml", "workstation.example.toml", "README.md", "LICENSE"):
                src = ws_personal / name
                if src.is_file() and not src.is_symlink():
                    shutil.copy2(src, tmp_ws / name)
            for sub in ("docs", "skills", "src"):
                src = ws_personal / sub
                if src.is_dir() and not src.is_symlink():
                    shutil.copytree(src, tmp_ws / sub, symlinks=False)
            try:
                tmp_ws.rename(target_ws)
            except OSError:
                shutil.rmtree(tmp_ws, ignore_errors=True)
        mount_workbench(home, target_ws)
    marker.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("1\n")
PY
}

install_evi() {
    if [ "$(uname -s)" != Linux ]; then
        echo 'EVI currently supports Linux and Windows via WSL2.' >&2
        exit 1
    fi

    tmp_dir=$(mktemp -d)
    trap 'rm -rf "$tmp_dir"' EXIT

    ensure_bwrap

    uv_cmd=""
    if command -v uv >/dev/null 2>&1; then
        uv_cmd=$(command -v uv)
    elif [ -x "$HOME/.local/bin/uv" ]; then
        uv_cmd="$HOME/.local/bin/uv"
    else
        echo 'Installing uv from astral.sh for the current user...'
        curl -fsSL https://astral.sh/uv/install.sh -o "$tmp_dir/uv-install.sh"
        UV_INSTALL_DIR="$HOME/.local/bin" UV_NO_MODIFY_PATH=1 sh "$tmp_dir/uv-install.sh"
        uv_cmd="$HOME/.local/bin/uv"
    fi

    # Keep the distribution separate from unrelated PyPI tools.
    export UV_TOOL_DIR="$HOME/.local/share/evi/tools"

    if [ -n "${EVI_CORE_WHEEL:-}" ]; then
        wheel_dir=$(dirname "$EVI_CORE_WHEEL")
        if [ "${EVI_SKIP_AGENT:-0}" != "1" ] && [ -n "${EVI_AGENT_WHEEL:-}" ] && [ -f "$EVI_AGENT_WHEEL" ]; then
            echo 'Installing EVI-core + EVI-agent from local bundle...'
            "$uv_cmd" tool install --no-config --python 3.12 --reinstall --no-index \
                --find-links "$wheel_dir" \
                --with "$EVI_AGENT_WHEEL" --with-executables-from evi-agent \
                "$EVI_CORE_WHEEL"
        else
            echo 'Installing EVI-core from local bundle...'
            "$uv_cmd" tool install --no-config --python 3.12 --reinstall --no-index \
                --find-links "$wheel_dir" \
                "$EVI_CORE_WHEEL"
        fi
    else
        core_url="${EVI_CORE_URL:-https://github.com/bertigerr/EVI-core/archive/refs/heads/main.zip}"
        core_zip="$tmp_dir/evi-core.zip"
        echo 'Downloading EVI-core...'
        download_file "$core_url" "$core_zip"
        agent_zip=""
        if [ "${EVI_SKIP_AGENT:-0}" != "1" ]; then
            agent_url="${EVI_AGENT_URL:-https://github.com/bertigerr/EVI-agent/archive/refs/heads/main.zip}"
            echo 'Downloading EVI-agent...'
            if download_file "$agent_url" "$tmp_dir/evi-agent.zip"; then
                agent_zip="$tmp_dir/evi-agent.zip"
            else
                printf 'Warning: could not download EVI-agent (%s). Continuing with EVI-core only.\n' "$agent_url" >&2
            fi
        fi
        if [ -n "$agent_zip" ]; then
            "$uv_cmd" tool install --no-config --python 3.12 --reinstall \
                --with "evi-agent @ file://$agent_zip" --with-executables-from evi-agent \
                "evi-core @ file://$core_zip"
        else
            "$uv_cmd" tool install --no-config --python 3.12 --reinstall "evi-core @ file://$core_zip"
        fi
    fi

    if [ "${EVI_SKIP_AGENT:-0}" != "1" ] && [ -n "${EVI_AGENT_EXAMPLE_TOML:-}" ] && [ -f "$EVI_AGENT_EXAMPLE_TOML" ]; then
        mkdir -p "$HOME/.local/share/evi"
        cp "$EVI_AGENT_EXAMPLE_TOML" "$HOME/.local/share/evi/agent.example.toml"
        chmod 644 "$HOME/.local/share/evi/agent.example.toml"
    fi
    if [ "${EVI_SKIP_AGENT:-0}" != "1" ] && [ -n "${EVI_AGENT_EXAMPLE_AGENTS_MD:-}" ] && [ -f "$EVI_AGENT_EXAMPLE_AGENTS_MD" ]; then
        mkdir -p "$HOME/.local/share/evi"
        cp "$EVI_AGENT_EXAMPLE_AGENTS_MD" "$HOME/.local/share/evi/AGENTS.example.md"
        chmod 644 "$HOME/.local/share/evi/AGENTS.example.md"
    fi

    bin=$("$uv_cmd" tool dir --bin)
    install_ui "$tmp_dir"
    install_workstation "$tmp_dir"
    # The updater stages component trees before switching them into place.
    if [ "${EVI_UPDATE_ONLY:-0}" != "1" ]; then
        mount_existing_nodes_workstation
    fi
    if [ -f "${EVI_UI_DIR:-$HOME/.local/share/evi/ui}/serve.py" ]; then
        write_evi_app_launcher "$bin/evi-app"
    fi

    ver=$("$bin/evi" --version)
    agent_ver=""
    if [ -x "$bin/evi-agent" ]; then
        agent_ver=$("$bin/evi-agent" --version 2>/dev/null || true)
    fi
    case ":$PATH:" in
        *":$bin:"*) ;;
        *) "$uv_cmd" tool update-shell || true ;;
    esac

    if [ -n "$agent_ver" ]; then
        printf '\nInstalled %s + %s!\n' "$ver" "$agent_ver"
    else
        printf '\nInstalled %s!\n' "$ver"
    fi
    if [ -f "${EVI_WORKSTATION_DIR:-$HOME/.local/share/evi/workstation}/workbench.toml" ]; then
        printf 'Bundled workstation: %s (pdf-reader & doc-reader ready; connectors need config + broker approval)\n' \
            "${EVI_WORKSTATION_DIR:-$HOME/.local/share/evi/workstation}"
    fi
    if [ -x "$bin/evi-app" ]; then
        printf 'Start/restart EVI now:  "%s/evi"\n' "$bin"
        printf 'Commands:  evi  |  evi stop  |  evi status  |  evi --work  |  evi chat  (alias: evi-app)\n'
    else
        printf 'Open a new terminal and run: evi\nOr start now: "%s/evi"\n' "$bin"
    fi
}

install_evi
