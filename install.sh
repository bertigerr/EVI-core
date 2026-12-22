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
# Single-command launcher for EVI: starts `evi up --ui` + EVI-ui Active Space and opens the browser.
set -eu

profile_flag=""
home_dir=""
api_port=""
explicit_api_port=""
ui_port=""
open_flag="--open"
verbose_flag=""

while [ $# -gt 0 ]; do
    case "$1" in
        --personal) profile_flag="--personal"; shift ;;
        --work) profile_flag="--work"; shift ;;
        --home)
            [ $# -ge 2 ] || { echo "Missing value for --home" >&2; exit 2; }
            home_dir=$2; shift 2 ;;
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
Usage: evi-app [--personal | --work | --home DIR] [--api-port PORT] [--ui-port PORT] [--no-open] [--verbose]

Starts the local EVI core daemon (`evi up --ui`) and the Active Space web UI together,
opens the browser automatically (including Windows browser from WSL2), and stops both on Ctrl+C.
EOF
            exit 0 ;;
        *)
            echo "Unknown option: $1 (try evi-app --help)" >&2
            exit 2 ;;
    esac
done

bin_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
evi_bin="${EVI_BIN:-$bin_dir/evi}"
evi_py="${EVI_PYTHON:-$HOME/.local/share/evi/tools/evi-core/bin/python}"
ui_dir="${EVI_UI_DIR:-$HOME/.local/share/evi/ui}"

if [ ! -x "$evi_bin" ]; then
    evi_bin=$(command -v evi || true)
fi
if [ -z "$evi_bin" ] || [ ! -x "$evi_bin" ]; then
    echo "Error: evi binary not found. Re-run the installer." >&2
    exit 1
fi
if [ ! -x "$evi_py" ]; then
    evi_py=$(command -v python3 || true)
fi
if [ -z "$evi_py" ] || [ ! -x "$evi_py" ]; then
    echo "Error: Python 3.12+ runtime not found." >&2
    exit 1
fi
if [ ! -f "$ui_dir/serve.py" ]; then
    echo "Error: EVI-ui not found in $ui_dir. Re-run the installer without EVI_SKIP_UI=1." >&2
    exit 1
fi

# Resolve default profile ports when not explicitly overridden.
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

core_pid=""
ui_pid=""
cleanup() {
    trap - INT TERM EXIT
    if [ -n "$ui_pid" ]; then kill "$ui_pid" 2>/dev/null || true; fi
    if [ -n "$core_pid" ]; then kill "$core_pid" 2>/dev/null || true; fi
    wait 2>/dev/null || true
}
trap cleanup INT TERM EXIT

# Start EVI-core HTTP+SSE UI API.
set --
if [ -n "$profile_flag" ]; then set -- "$@" "$profile_flag"; fi
set -- "$@" up --ui --ui-port "$api_port"
if [ -n "$home_dir" ]; then set -- "$@" --home "$home_dir"; fi
if [ -n "$verbose_flag" ]; then set -- "$@" "$verbose_flag"; fi
"$evi_bin" "$@" &
core_pid=$!

# Wait up to 15s for the loopback API port to accept connections.
ready=0
i=0
while [ "$i" -lt 150 ]; do
    if ! kill -0 "$core_pid" 2>/dev/null; then
        echo "Error: EVI core exited before starting the UI API." >&2
        wait "$core_pid" || exit $?
        exit 1
    fi
    if "$evi_py" -c "import socket, sys; s = socket.create_connection(('127.0.0.1', int(sys.argv[1])), 0.2); s.close()" "$api_port" 2>/dev/null; then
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

echo "EVI Active Space is running: http://127.0.0.1:$ui_port/  (Press Ctrl+C to stop)"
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
        echo 'Installing EVI-core from local bundle...'
        "$uv_cmd" tool install --no-config --python 3.12 --reinstall "$EVI_CORE_WHEEL"
    else
        core_url="${EVI_CORE_URL:-https://github.com/bertigerr/EVI-core/archive/refs/heads/main.zip}"
        core_zip="$tmp_dir/evi-core.zip"
        echo 'Downloading EVI-core...'
        download_file "$core_url" "$core_zip"
        "$uv_cmd" tool install --no-config --python 3.12 --reinstall "evi-core @ file://$core_zip"
    fi

    bin=$("$uv_cmd" tool dir --bin)
    install_ui "$tmp_dir"
    if [ -f "${EVI_UI_DIR:-$HOME/.local/share/evi/ui}/serve.py" ]; then
        write_evi_app_launcher "$bin/evi-app"
    fi

    ver=$("$bin/evi" --version)
    case ":$PATH:" in
        *":$bin:"*) ;;
        *) "$uv_cmd" tool update-shell || true ;;
    esac

    printf '\nInstalled %s!\n' "$ver"
    if [ -x "$bin/evi-app" ]; then
        printf 'Start Web UI now:  "%s/evi-app"\n' "$bin"
        printf 'Or open a new terminal and run:  evi-app   (Web UI)  or  evi   (terminal)\n'
    else
        printf 'Open a new terminal and run: evi\nOr start now: "%s/evi"\n' "$bin"
    fi
}

install_evi
