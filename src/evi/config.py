"""Configuration parser (kernel.toml & workbench.toml), secret ref resolver, and node bootstrap."""

from __future__ import annotations

import fcntl
import hashlib
import json
import math
import os
import re
import stat
import tempfile
import tomllib
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from evi.db import KernelDB
from evi.secrets import (
    cleanup_orphan_managed_keys as cleanup_orphan_managed_keys,
)
from evi.secrets import (
    is_supported_secret_ref as is_supported_secret_ref,
)
from evi.secrets import (
    read_chatgpt_session_secrets,
    read_ui_token_secret,
)
from evi.secrets import (
    resolve_secret_ref as resolve_secret_ref,
)

SUPPORTED_ROOT_PROVIDERS = frozenset({"anthropic", "openai_compat", "gemini", "chatgpt"})
SUPPORTED_BASH_MODES = frozenset({"disabled", "bwrap", "host_unsandboxed"})
SUPPORTED_SKILL_POLICIES = frozenset({"allow", "require_approval", "deny"})
SUPPORTED_WB_SANDBOXES = frozenset({"local", "bwrap", "docker"})
SUPPORTED_DECISION_MODES = frozenset({"off", "b0", "systemone"})
SUPPORTED_UI_TERMINAL_MODES = frozenset({"off", "workbench_bwrap", "host"})
SUPPORTED_UI_BROWSER_MODES = frozenset({"off", "local_chromium", "external_cdp"})
SUPPORTED_RECIPIENT_TIERS = frozenset({"auto", "local", "trusted_zdr", "public_cloud"})
SUPPORTED_BG_ASK_POLICIES = frozenset({"block", "local_only"})
SUPPORTED_WB_ROLES = frozenset({"project", "toolbox"})
SUPPORTED_NODE_PROFILES = frozenset({"personal", "work"})
NODE_PROFILE_DEFAULTS: dict[str, dict[str, str]] = {
    "personal": {"name": "Personal", "listen": "127.0.0.1:7700", "accent": "#f1ce65", "dir": ".evi"},
    "work": {"name": "Work", "listen": "127.0.0.1:7701", "accent": "#b19afd", "dir": ".evi-work"},
}
NODE_ACCENT_SWATCHES: tuple[tuple[str, str], ...] = (
    ("Yellow", "#f1ce65"),
    ("Violet", "#b19afd"),
    ("Ice", "#86b8f5"),
    ("Mint", "#62cfbb"),
    ("Rose", "#ef96b9"),
    ("Coral", "#ee9879"),
)
HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
_MAX_SOUL_COPY_BYTES = 65_536
SUPPORTED_SKILL_KINDS = frozenset({"tool", "connector", "document", "transform", "generate"})
SUPPORTED_SKILL_MODES = frozenset({"read", "transform", "generate", "draft", "write"})
SUPPORTED_SKILL_ARG_TYPES = frozenset({"string", "integer", "boolean", "enum", "file"})
_EXT_RE = re.compile(r"^\.[a-z0-9]{1,12}$")
_ARG_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$")
_ARG_FLAG_RE = re.compile(r"^--?[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$")
_MAX_SKILL_TOML_BYTES = 32_768
WB_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
_BROKER_ENV_NAMES = frozenset({"EVI_BROKER_CONFIG", "EVI_BROKER_SOCKET"})
_BROKER_SKILL_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}")
type _BrokerGrants = tuple[tuple[str, tuple[tuple[str, str], ...]], ...]
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
DEFAULT_TG_ENV_REF = "env://EVI_TG_TOKEN"
DEFAULT_GLOBAL_STATE_MD = (
    "# Global Node State\n\n## Focus\n- Node initialized.\n\n## Active Background Tasks\n- None.\n"
)

@dataclass(frozen=True, slots=True)
class NodeConfig:
    name: str = "Workstation Node"
    listen: str = "127.0.0.1:7700"
    git_autocommit_identity: bool = True
    profile: str = "personal"
    accent: str = ""

    def effective_accent(self) -> str:
        if self.accent and HEX_COLOR_RE.fullmatch(self.accent):
            return self.accent.lower()
        return NODE_PROFILE_DEFAULTS.get(self.profile, NODE_PROFILE_DEFAULTS["personal"])["accent"]

    def listen_port(self) -> int:
        _, _, raw_port = self.listen.rpartition(":")
        if raw_port.isdigit():
            port = int(raw_port)
            if 1 <= port <= 65535:
                return port
        return 7701 if self.profile == "work" else 7700

@dataclass(frozen=True, slots=True)
class TelegramConfig:
    enabled: bool = False
    bot_token_ref: str = DEFAULT_TG_ENV_REF
    allowed_user_id: int = 0
    home: Path | None = None

@dataclass(frozen=True, slots=True)
class RootConfig:
    provider: str = "anthropic"
    base_url: str = ""
    model: str = "claude-sonnet-4-5"
    api_key_ref: str = "env://EVI_ROOT_API_KEY"
    context_window_tokens: int = 200_000
    max_output_tokens: int = 16_384
    cache_ttl_minutes: int = 60
    rotate_soft_pct: int = 65
    rotate_hard_oom_pct: int = 90
    ui_tail_messages: int = 8
    chatgpt_session: Path | None = None
    rotate_soft_tokens: int = 120_000
    auto_reflect_every_epochs: int = 3
    allow_insecure_http: bool = False
    home: Path | None = None

@dataclass(frozen=True, slots=True)
class SupervisorConfig:
    max_concurrent_workers: int = 5
    max_spawn_depth: int = 1

@dataclass(frozen=True, slots=True)
class DecisionConfig:
    """Optional local pre-egress privacy classifier settings ([decision] in kernel.toml)."""

    mode: str = "off"
    endpoint: str = "http://127.0.0.1:19931"
    recipient_tier: str = "auto"
    ask_threshold: float = 0.35
    block_threshold: float = 0.50
    timeout_ms: int = 5000
    chunk_chars: int = 2000
    chunk_overlap: int = 250
    max_chunks: int = 6
    on_ask_background: str = "block"
    allow_b0_pii_redact: bool = True


@dataclass(frozen=True, slots=True)
class UIConfig:
    """Optional Active Space surface controls ([ui] in kernel.toml)."""

    terminal_mode: str = "workbench_bwrap"
    browser_mode: str = "local_chromium"
    browser_binary: str = ""
    browser_cdp_url: str = ""


@dataclass(frozen=True, slots=True)
class SecurityConfig:
    bash_mode: str = "disabled"
    trusted_local_workers: tuple[str, ...] = ()
    broker_skills: tuple[str, ...] = ()
    skill_policies: tuple[tuple[str, str], ...] = ()
    lock_ui_relaxations: bool = False
    broker_env: _BrokerGrants = ()

    def broker_env_for(self, skill_ref: str, manifest: WorkbenchManifest) -> dict[str, str]:
        """Match a workbench's requested names to this exact approved skill, never to its target."""
        wb_id, _, slug = skill_ref.partition("/")
        if wb_id != manifest.id or skill_ref not in self.broker_skills:
            raise ValueError(f"Skill {skill_ref} requires host broker approval for this workbench")
        names = next((v for k, v in manifest.declared_broker_env if k == slug), ())
        paths = dict(next((v for k, v in self.broker_env if k == skill_ref), ()))
        if paths.keys() != set(names):
            raise ValueError(
                f"Skill {skill_ref}: [security.broker_env] in kernel.toml must match "
                "[toolbox.broker_env] in workbench.toml exactly"
            )
        # Sockets can appear after node startup. Validate both types on every dispatch.
        for key, raw in paths.items():
            path = Path(raw)
            label = f"Skill {skill_ref}: {key}"
            try:
                for component in (*reversed(path.parents), path):
                    mode = component.lstat().st_mode
                    if stat.S_ISLNK(mode):
                        raise ValueError(f"{label} must not use symlinks")
                if key == "EVI_BROKER_CONFIG":
                    if not stat.S_ISREG(mode) or not os.access(path, os.R_OK):
                        raise ValueError(f"{label} must point to a readable regular file")
                elif not stat.S_ISSOCK(mode):
                    raise ValueError(f"{label} must point to a Unix socket")
            except OSError as exc:
                raise ValueError(f"{label} unavailable ({exc.strerror}); check kernel.toml and the service") from None
        return paths

    def policy_for_skill(self, ref: str) -> str:
        for key, policy in self.skill_policies:
            if key == ref:
                return policy
        return "allow"

@dataclass(frozen=True, slots=True)
class HarnessConfig:
    name: str
    enabled: bool
    cmd: tuple[str, ...]
    resume_cmd: tuple[str, ...]

@dataclass(frozen=True, slots=True)
class ProfileConfig:
    name: str
    harness: str
    max_cost_usd: float
    timeout_sec: int
    base_url: str = ""
    model: str = ""

@dataclass(frozen=True, slots=True)
class WorkbenchManifest:
    id: str
    name: str
    root: Path
    default_profile: str = "text_only"
    toolbox_allow: tuple[str, ...] = ()
    declared_broker_skills: tuple[str, ...] = ()
    verifier_cmd: str = ""
    sandbox: str = "bwrap"
    secrets_dir: str = ".creds"
    expose_git_ro: bool = False
    role: str = "project"
    declared_broker_env: tuple[tuple[str, tuple[str, ...]], ...] = ()

    @classmethod
    def load(cls, workbench_root: Path | str) -> WorkbenchManifest:
        wb_dir = Path(workbench_root).expanduser().resolve()
        if not wb_dir.is_dir():
            raise FileNotFoundError(f"Workbench directory does not exist: {wb_dir}")
        mp = wb_dir / "workbench.toml"
        if mp.is_symlink() or not mp.is_file():
            raise FileNotFoundError(f"Missing workbench.toml in {wb_dir}")
        return cls.from_dict(wb_dir, tomllib.loads(mp.read_text(encoding="utf-8")))

    @classmethod
    def load_optional(cls, mount_id: str, workbench_root: Path) -> WorkbenchManifest:
        wb_dir = workbench_root.resolve()
        mp = wb_dir / "workbench.toml"
        if mp.is_symlink():
            raise ValueError(f"Symlinked workbench manifest: {mp}")
        if mp.is_file():
            return cls.from_dict(wb_dir, tomllib.loads(mp.read_text(encoding="utf-8")), fallback_id=mount_id)
        return cls(id=mount_id, name=mount_id, root=wb_dir)

    @classmethod
    def from_dict(cls, wb_dir: Path, raw: Mapping[str, Any], *, fallback_id: str = "") -> WorkbenchManifest:
        wb_tb, tb_tb = _as_table(raw.get("workbench")), _as_table(raw.get("toolbox"))
        ver_tb, sec_tb = _as_table(raw.get("verification")), _as_table(raw.get("security"))
        _check_legacy_broker_settings(sec_tb)
        if "broker_env" in sec_tb:
            raise ValueError("Only kernel.toml may grant security.broker_env; declare names in toolbox.broker_env")
        if "broker_skills" in sec_tb:
            raise ValueError("Declare broker skills in workbench.toml [toolbox].broker_skills, not [security]")
        wb_id = str(wb_tb.get("id", fallback_id)).strip()
        if not WB_ID_RE.match(wb_id):
            raise ValueError(f"Invalid workbench.id={wb_id!r}; expected alphanumeric slug")
        sandbox = str(sec_tb.get("sandbox", "bwrap")).strip()
        if sandbox not in SUPPORTED_WB_SANDBOXES:
            raise ValueError(f"Unsupported workbench security.sandbox={sandbox!r}")
        secrets_rel = str(sec_tb.get("secrets_dir", ".creds")).strip() or ".creds"
        if Path(secrets_rel).is_absolute():
            raise ValueError("Expected a relative security.secrets_dir")
        if ".." in Path(secrets_rel).parts or secrets_rel == ".":
            raise ValueError("Invalid security.secrets_dir")
        sec_path = (wb_dir / secrets_rel).resolve()
        if sec_path != wb_dir / secrets_rel or sec_path == wb_dir or not sec_path.is_relative_to(wb_dir):
            raise ValueError(f"Invalid workbench security.secrets_dir={secrets_rel!r} (must stay inside workbench)")
        expose_git_ro = sec_tb.get("expose_git_ro", False)
        if type(expose_git_ro) is not bool:
            raise ValueError("Expected a boolean security.expose_git_ro")
        role = str(wb_tb.get("role", "project")).strip().lower() or "project"
        if role not in SUPPORTED_WB_ROLES:
            raise ValueError(f"Unsupported workbench.role={role!r}; expected {sorted(SUPPORTED_WB_ROLES)}")
        declared = _parse_broker_skills(tb_tb.get("broker_skills", []), qualified=False)
        requested = tb_tb.get("broker_env", {})
        if not isinstance(requested, dict):
            raise ValueError("toolbox.broker_env must be a table of skill names to variable lists")
        declarations = []
        for slug, names in requested.items():
            if slug not in declared:
                raise ValueError(f"toolbox.broker_env requires a declared toolbox.broker_skills entry for {slug!r}")
            if (not isinstance(names, list) or not names
                    or not all(isinstance(n, str) and n in _BROKER_ENV_NAMES for n in names)
                    or len(set(names)) != len(names)):
                raise ValueError(f"toolbox.broker_env.{slug} must list distinct names from {sorted(_BROKER_ENV_NAMES)}")
            declarations.append((slug, tuple(names)))
        return cls(
            id=wb_id, name=str(wb_tb.get("name", wb_id)).strip() or wb_id, root=wb_dir,
            default_profile=str(wb_tb.get("default_profile", "text_only")).strip() or "text_only",
            toolbox_allow=_str_tuple(tb_tb.get("allow")),
            declared_broker_skills=declared, declared_broker_env=tuple(declarations),
            verifier_cmd=str(ver_tb.get("verifier_cmd", "")).strip(),
            sandbox=sandbox, secrets_dir=secrets_rel,
            expose_git_ro=expose_git_ro, role=role,
        )

@dataclass(frozen=True, slots=True)
class KernelConfig:
    home: Path
    node: NodeConfig
    telegram: TelegramConfig
    root: RootConfig
    supervisor: SupervisorConfig
    harnesses: dict[str, HarnessConfig]
    profiles: dict[str, ProfileConfig]
    mounts: dict[str, Path]
    security: SecurityConfig = SecurityConfig()
    decision: DecisionConfig = DecisionConfig()
    ui: UIConfig = UIConfig()
    failover: RootConfig | None = None

    def effective_recipient_tier(self) -> str:
        """Resolve recipient trust tier, treating loopback ROOT endpoints as local."""
        if self.decision.recipient_tier != "auto":
            return self.decision.recipient_tier
        if self.root.base_url:
            host = (urlsplit(self.root.base_url).hostname or "").lower()
            if host in _LOOPBACK_HOSTS:
                return "local"
        return "public_cloud"

    def recipient(self) -> str:
        """Pin the model destination, not local tools or workspace configuration."""
        root = self.root
        # OAuth access tokens rotate. Pin the verified subject + issued client (workspace) instead.
        identity = root.chatgpt_session.stem if root.chatgpt_session else resolve_secret_ref(
            root.api_key_ref, required=False)
        binding = ("recipient-v2", root.provider, root.model, root.base_url, identity)
        primary = hashlib.sha256(repr(binding).encode()).hexdigest()
        if self.failover is None:
            return primary
        # A new fallback is a new audience. Existing epochs require fresh authorization.
        return hashlib.sha256(f"paired-v1:{primary}:{self.failover_recipient()}".encode()).hexdigest()

    def failover_recipient(self) -> str:
        root = self.failover
        if root is None:
            raise ValueError("No failover configured")
        key = resolve_secret_ref(root.api_key_ref, required=False)
        return hashlib.sha256(repr(("backup-v1", root.provider, root.model, root.base_url, key)).encode()).hexdigest()

    @classmethod
    def load(cls, home: Path | str | None = None) -> KernelConfig:
        resolved_home = resolve_evi_home(home)
        cfg_path = resolved_home / "kernel.toml"
        if not cfg_path.is_file():
            raise FileNotFoundError(f"Missing kernel config at {cfg_path}; run 'evi init' first.")
        return cls.from_dict(resolved_home, tomllib.loads(cfg_path.read_text(encoding="utf-8")))

    @classmethod
    def from_dict(cls, home: Path, raw: Mapping[str, Any]) -> KernelConfig:
        node_tb = _as_table(raw.get("node"))
        tg_tb = _as_table(_as_table(raw.get("channels")).get("telegram"))
        root_tb, sup_tb, sec_tb = _as_table(raw.get("root")), _as_table(raw.get("supervisor")), _as_table(
            raw.get("security")
        )
        _check_legacy_broker_settings(sec_tb)
        if (bash_mode := str(sec_tb.get("bash_mode", "disabled"))) not in SUPPORTED_BASH_MODES:
            raise ValueError(f"Unsupported security.bash_mode={bash_mode!r}; expected {sorted(SUPPORTED_BASH_MODES)}")
        lock_ui_relaxations = sec_tb.get("lock_ui_relaxations", False)
        if type(lock_ui_relaxations) is not bool:
            raise ValueError("security.lock_ui_relaxations must be a boolean")
        skill_policies = _parse_skill_policies(sec_tb.get("skill_policies"))
        if {"broker_skills", "broker_env"} & _as_table(raw.get("toolbox")).keys():
            raise ValueError("Configure broker permissions in kernel.toml [security], not [toolbox]")
        brokers = _parse_broker_skills(sec_tb.get("broker_skills", []), qualified=True)
        broker_env = _parse_broker_env(sec_tb.get("broker_env", {}), brokers)
        if (provider := str(root_tb.get("provider", "anthropic"))) not in SUPPORTED_ROOT_PROVIDERS:
            raise ValueError(f"Unsupported root.provider={provider!r}; expected {sorted(SUPPORTED_ROOT_PROVIDERS)}")
        allow_insecure_http = root_tb.get("allow_insecure_http", False)
        if type(allow_insecure_http) is not bool:
            raise ValueError("root.allow_insecure_http must be a boolean")
        base_url = validate_endpoint_url(
            str(root_tb.get("base_url", "")),
            allow_insecure_http=allow_insecure_http,
        )
        backup = _as_table(raw.get("failover"))
        if backup.get("enabled") is True and backup.get("api_key_ref") == root_tb.get(
            "api_key_ref", "env://EVI_ROOT_API_KEY"
        ):
            raise ValueError("Failover requires a separate key reference")
        session = None
        if provider == "chatgpt":
            account = str(root_tb.get("chatgpt_account", ""))
            if root_tb.get("base_url") or root_tb.get("api_key_ref") or not re.fullmatch("[0-9a-f]{64}", account):
                raise ValueError("ChatGPT uses a fixed endpoint and no API key; run evi chatgpt login")
            session = home / "runtime" / "chatgpt" / f"{account}.json"
        soft_pct, hard_pct = int(root_tb.get("rotate_soft_pct", 65)), int(root_tb.get("rotate_hard_oom_pct", 90))
        if not (1 <= soft_pct < hard_pct <= 100):
            raise ValueError(f"Invalid rotation thresholds: soft={soft_pct}, hard={hard_pct}")
        soft_tokens = int(root_tb.get("rotate_soft_tokens", 120_000))
        if soft_tokens < 0:
            raise ValueError(f"Invalid rotate_soft_tokens={soft_tokens}; expected >= 0")
        auto_reflect_every = int(root_tb.get("auto_reflect_every_epochs", 3))
        if auto_reflect_every < 0:
            raise ValueError(f"Invalid auto_reflect_every_epochs={auto_reflect_every}; expected >= 0")
        max_output = int(root_tb.get("max_output_tokens", 16_384))
        if max_output < 1:
            raise ValueError(f"Invalid max_output_tokens={max_output}; expected >= 1")
        ctx_win, ui_tail = int(root_tb.get("context_window_tokens", 200_000)), int(root_tb.get("ui_tail_messages", 8))
        if any(int(sup_tb.get(name, 1)) < 1 for name in ("max_concurrent_workers", "max_spawn_depth")):
            raise ValueError("Worker limits must be positive")
        if ctx_win <= 0 or ui_tail < 0:
            raise ValueError("Invalid context_window_tokens or ui_tail_messages")
        if type(tg_tb.get("enabled", False)) is not bool:
            raise ValueError("Telegram enabled must be a boolean")
        harnesses = {}
        for name, value in _as_table(raw.get("harnesses")).items():
            table = _as_table(value)
            enabled, cmd, resume = table.get("enabled", True), table.get("cmd", []), table.get("resume_cmd", [])
            for parts in (cmd, resume):
                if not isinstance(parts, list) or not all(isinstance(part, str) and part for part in parts):
                    raise ValueError(f"Harness {name} requires argv arrays")
            if type(enabled) is not bool or (enabled and not cmd):
                raise ValueError(f"Invalid harness {name} configuration")
            harnesses[name] = HarnessConfig(name, enabled, tuple(cmd), tuple(resume))
        profiles = {
            str(k): ProfileConfig(
                str(k), str(t.get("harness", "native_lite")), float(t.get("max_cost_usd", 1.0)),
                int(t.get("timeout_sec", 900)), str(t.get("base_url", "")), str(t.get("model", "")),
            )
            for k, v in _as_table(raw.get("profiles")).items() if (t := _as_table(v)) is not None
        }
        mounts = {str(k): Path(str(v)).expanduser().resolve() for k, v in _as_table(raw.get("mounts")).items()}
        for key, path in mounts.items():
            if not WB_ID_RE.fullmatch(key) or path.is_relative_to(home) or home.is_relative_to(path):
                raise ValueError(f"Invalid mount {key!r} or overlap with EVI_HOME")
            if any(path.is_relative_to(other) for name, other in mounts.items() if name != key):
                raise ValueError("Overlapping workbenches")
        # Enrollment checks existing mounts. Check the reverse order too, even without the dashboard.
        if mounts and (home / "runtime/continuity.id").exists():
            spec = tomllib.loads((home / "continuity.toml").read_text(encoding="utf-8"))
            try:
                guarded = [spec["certificate"], spec["key"]]
                guarded.extend(t["token_file"] if t["kind"] == "offsite" else t["directory"]
                               for t in spec["targets"].values())
                for value in guarded:
                    p = Path(value)
                    if not p.is_absolute() or p.resolve() != p or any(
                            p.is_relative_to(m) or m.is_relative_to(p) for m in mounts.values()):
                        raise ValueError("Invalid or overlapping recovery location")
            except (KeyError, TypeError, AttributeError) as exc:
                raise ValueError("Invalid recovery locations") from exc
        for profile in profiles.values():
            if not (profile.timeout_sec > 0 and 0 < profile.max_cost_usd < float("inf")):
                raise ValueError(f"Invalid budget for {profile.name}")
        raw_profile = str(node_tb.get("profile", "personal") or "personal").strip().lower()
        if raw_profile not in SUPPORTED_NODE_PROFILES:
            raise ValueError(f"Unsupported node.profile: {raw_profile!r}")
        raw_accent = str(node_tb.get("accent", "") or "").strip()
        if raw_accent and not HEX_COLOR_RE.fullmatch(raw_accent):
            raise ValueError(f"Invalid node.accent color: {raw_accent!r}; expected #RRGGBB")
        return cls(
            home=home,
            node=NodeConfig(
                str(node_tb.get("name", "Workstation Node")),
                str(node_tb.get("listen", "127.0.0.1:7700")),
                bool(node_tb.get("git_autocommit_identity", True)),
                raw_profile,
                raw_accent.lower(),
            ),
            telegram=TelegramConfig(
                bool(tg_tb.get("enabled", False)), str(tg_tb.get("bot_token_ref", DEFAULT_TG_ENV_REF)),
                int(tg_tb.get("allowed_user_id", 0)), home),
            root=RootConfig(
                provider, base_url, str(root_tb.get("model", "claude-sonnet-4-5")),
                "" if session else str(root_tb.get("api_key_ref", "env://EVI_ROOT_API_KEY")), ctx_win,
                max_output, int(root_tb.get("cache_ttl_minutes", 60)),
                soft_pct, hard_pct, ui_tail, session, soft_tokens, auto_reflect_every, allow_insecure_http, home,
            ),
            supervisor=SupervisorConfig(int(sup_tb.get("max_concurrent_workers", 5)),
                                        int(sup_tb.get("max_spawn_depth", 1))),
            harnesses=harnesses, profiles=profiles, mounts=mounts, security=SecurityConfig(
                bash_mode, _str_tuple(sec_tb.get("trusted_local_workers")), brokers,
                skill_policies, lock_ui_relaxations, broker_env,
            ),
            decision=_parse_decision_config(raw.get("decision")),
            ui=_parse_ui_config(raw.get("ui")),
            failover=_parse_failover(raw.get("failover"), provider, base_url, ctx_win, max_output, home),
        )

def _parse_failover(
    raw: object, primary: str, primary_url: str, window: int, output: int, home: Path,
) -> RootConfig | None:
    if raw is None:
        return None
    if not isinstance(raw, dict) or type(raw.get("enabled")) is not bool:
        raise ValueError("failover.enabled must be a boolean")
    if not raw["enabled"]:
        return None
    if primary == "chatgpt" or raw.get("provider") not in ("gemini", "anthropic", "openai_compat"):
        raise ValueError("Failover is for API providers only")
    if set(raw) != {"enabled", "provider", "model", "base_url", "api_key_ref"} or not all(
        isinstance(raw[k], str) for k in ("model", "base_url", "api_key_ref")
    ):
        raise ValueError("Set failover provider, model, base_url and api_key_ref explicitly")
    url = validate_endpoint_url(raw["base_url"])
    if (urlsplit(url).hostname in _LOOPBACK_HOSTS) != (urlsplit(primary_url).hostname in _LOOPBACK_HOSTS):
        raise ValueError("Failover cannot cross the loopback boundary")
    ref = raw["api_key_ref"]
    if not raw["model"].strip() or not re.fullmatch(r"env://[A-Za-z_][A-Za-z0-9_]*", ref):
        raise ValueError("Set failover.model and a dedicated env:// key reference")
    return RootConfig(provider=raw["provider"], model=raw["model"].strip(), base_url=url, api_key_ref=ref,
                      context_window_tokens=window, max_output_tokens=output, home=home)


@dataclass(frozen=True, slots=True)
class InitReport:
    home: Path
    db_path: Path
    created_files: tuple[Path, ...]
    detected_harnesses: dict[str, str | None] = field(default_factory=dict)

def _as_table(val: Any) -> Mapping[str, Any]:
    return val if isinstance(val, Mapping) else {}

def _str_tuple(raw: Any) -> tuple[str, ...]:
    return tuple(str(x).strip() for x in raw if str(x).strip()) if isinstance(raw, list) else ()

def _check_legacy_broker_settings(security: Mapping[str, Any]) -> None:
    """Do not silently run an old, explicitly restricted broker configuration on the host."""
    for key in ("skill_creds", "egress_allowlist"):
        if security.get(key):
            raise ValueError(f"security.{key} is no longer enforced; review broker permissions before removing it")
    if security.get("broker_sandbox", "host") != "host":
        raise ValueError("security.broker_sandbox is no longer supported; approved broker skills run on the host")


def _parse_broker_skills(raw: object, *, qualified: bool) -> tuple[str, ...]:
    """A malformed broker declaration must never turn a connector into an offline skill."""
    expected = ("security.broker_skills must list 'workbench/skill'" if qualified
                else "toolbox.broker_skills must list slugs")
    if not isinstance(raw, list):
        raise ValueError(expected)
    skills = []
    for item in raw:
        if not isinstance(item, str):
            raise ValueError(expected)
        ref = slug = item.strip()
        if qualified:
            wb_id, _, slug = ref.partition("/")
            if not WB_ID_RE.fullmatch(wb_id):
                raise ValueError(expected)
        if not _BROKER_SKILL_RE.fullmatch(slug):
            raise ValueError(expected)
        skills.append(ref)
    return tuple(skills)


def _parse_broker_env(raw: object, brokers: tuple[str, ...]) -> _BrokerGrants:
    if not isinstance(raw, dict):
        raise ValueError("security.broker_env must map approved '<workbench>/<skill>' references to path tables")
    grants = []
    for ref, paths in raw.items():
        if ref not in brokers:
            raise ValueError(f"security.broker_env requires an approved security.broker_skills entry for {ref!r}")
        if not isinstance(paths, dict) or not paths or not paths.keys() <= _BROKER_ENV_NAMES:
            raise ValueError(f"security.broker_env for {ref} accepts only {sorted(_BROKER_ENV_NAMES)}")
        for key, value in paths.items():
            if (not isinstance(value, str) or not value.startswith("/") or value.startswith("//")
                    or not value.isprintable() or ".." in Path(value).parts or str(Path(value)) != value):
                raise ValueError(f"security.broker_env for {ref}: {key} requires a literal, absolute path")
        grants.append((ref, tuple(paths.items())))
    return tuple(grants)


def _parse_skill_policies(raw: Any) -> tuple[tuple[str, str], ...]:
    if raw is None:
        return ()
    if not isinstance(raw, Mapping):
        raise ValueError("security.skill_policies must be a table mapping '<workbench>/<skill>' to policy")
    out: list[tuple[str, str]] = []
    for k, v in sorted(raw.items()):
        key = str(k).strip()
        pol = str(v).strip()
        wb, sep, skill = key.partition("/")
        if not sep or not WB_ID_RE.fullmatch(wb) or not skill or "/" in skill:
            raise ValueError(f"Invalid skill_policies key: {k!r}")
        if pol not in SUPPORTED_SKILL_POLICIES:
            raise ValueError(f"Unsupported skill policy {pol!r} for {key!r}")
        out.append((key, pol))
    return tuple(out)

def validate_loopback_endpoint(raw: str) -> str:
    """Validate a strictly local loopback HTTP(S) base URL for on-device classifiers."""
    cleaned = raw.strip().rstrip("/")
    parsed = urlsplit(cleaned)
    host = (parsed.hostname or "").lower()
    if (
        not cleaned
        or parsed.scheme not in {"http", "https"}
        or host not in _LOOPBACK_HOSTS
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or any(ch.isspace() for ch in cleaned)
    ):
        raise ValueError(
            f"decision.endpoint must be a loopback http(s) URL (127.0.0.1/localhost/::1), got {raw!r}"
        )
    return cleaned


def _parse_ui_config(raw: Any) -> UIConfig:
    if raw is None:
        return UIConfig()
    if not isinstance(raw, Mapping):
        raise ValueError("ui section must be a TOML table")
    terminal_mode = str(raw.get("terminal_mode", "workbench_bwrap") or "workbench_bwrap").strip().lower()
    if terminal_mode not in SUPPORTED_UI_TERMINAL_MODES:
        raise ValueError(
            f"Unsupported ui.terminal_mode={terminal_mode!r}; expected {sorted(SUPPORTED_UI_TERMINAL_MODES)}"
        )
    browser_mode = str(raw.get("browser_mode", "local_chromium") or "local_chromium").strip().lower()
    if browser_mode not in SUPPORTED_UI_BROWSER_MODES:
        raise ValueError(
            f"Unsupported ui.browser_mode={browser_mode!r}; expected {sorted(SUPPORTED_UI_BROWSER_MODES)}"
        )
    browser_binary = str(raw.get("browser_binary", "") or "").strip()
    if browser_binary and ("\x00" in browser_binary or "\n" in browser_binary or "\r" in browser_binary):
        raise ValueError("Invalid ui.browser_binary path")
    raw_cdp = str(raw.get("browser_cdp_url", "") or "").strip()
    browser_cdp_url = validate_loopback_endpoint(raw_cdp) if raw_cdp else ""
    return UIConfig(
        terminal_mode=terminal_mode,
        browser_mode=browser_mode,
        browser_binary=browser_binary,
        browser_cdp_url=browser_cdp_url,
    )


def _parse_decision_config(raw: Any) -> DecisionConfig:
    if raw is None:
        return DecisionConfig()
    if not isinstance(raw, Mapping):
        raise ValueError("decision section must be a TOML table")
    mode = str(raw.get("mode", "off")).strip().lower()
    if mode not in SUPPORTED_DECISION_MODES:
        raise ValueError(
            f"Unsupported decision.mode={mode!r}; expected {sorted(SUPPORTED_DECISION_MODES)}"
        )
    endpoint = validate_loopback_endpoint(str(raw.get("endpoint", "http://127.0.0.1:19931")))
    tier = str(raw.get("recipient_tier", "auto")).strip().lower()
    if tier not in SUPPORTED_RECIPIENT_TIERS:
        raise ValueError(
            f"Unsupported decision.recipient_tier={tier!r}; expected {sorted(SUPPORTED_RECIPIENT_TIERS)}"
        )
    ask_t = float(raw.get("ask_threshold", 0.35))
    block_t = float(raw.get("block_threshold", 0.50))
    if not (math.isfinite(ask_t) and math.isfinite(block_t) and 0.0 < ask_t <= block_t <= 1.0):
        raise ValueError(
            f"Invalid decision thresholds: ask={ask_t}, block={block_t} (expected 0 < ask <= block <= 1)"
        )
    timeout_ms = int(raw.get("timeout_ms", 5000))
    if timeout_ms < 100:
        raise ValueError(f"Invalid decision.timeout_ms={timeout_ms}; expected >= 100")
    chunk_chars = int(raw.get("chunk_chars", 2000))
    chunk_overlap = int(raw.get("chunk_overlap", 250))
    if chunk_chars < 200 or not (0 <= chunk_overlap < chunk_chars):
        raise ValueError(
            f"Invalid decision chunking: chunk_chars={chunk_chars}, chunk_overlap={chunk_overlap}"
        )
    max_chunks = int(raw.get("max_chunks", 6))
    if max_chunks < 1:
        raise ValueError(f"Invalid decision.max_chunks={max_chunks}; expected >= 1")
    bg_ask = str(raw.get("on_ask_background", "block")).strip().lower()
    if bg_ask not in SUPPORTED_BG_ASK_POLICIES:
        raise ValueError(
            f"Unsupported decision.on_ask_background={bg_ask!r}; expected {sorted(SUPPORTED_BG_ASK_POLICIES)}"
        )
    allow_redact = raw.get("allow_b0_pii_redact", True)
    if type(allow_redact) is not bool:
        raise ValueError("decision.allow_b0_pii_redact must be a boolean")
    return DecisionConfig(
        mode=mode,
        endpoint=endpoint,
        recipient_tier=tier,
        ask_threshold=ask_t,
        block_threshold=block_t,
        timeout_ms=timeout_ms,
        chunk_chars=chunk_chars,
        chunk_overlap=chunk_overlap,
        max_chunks=max_chunks,
        on_ask_background=bg_ask,
        allow_b0_pii_redact=allow_redact,
    )


def validate_endpoint_url(raw: str, *, allow_insecure_http: bool = False) -> str:
    """Validate an HTTP(S) endpoint URL, enforcing HTTPS for non-loopback hosts unless opted in."""
    cleaned = raw.strip().rstrip("/")
    if not cleaned:
        return ""
    parsed = urlsplit(cleaned)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or any(ch.isspace() for ch in cleaned)
    ):
        raise ValueError(f"Invalid endpoint URL: {raw!r}")
    if parsed.scheme == "http" and parsed.hostname.lower() not in _LOOPBACK_HOSTS and not allow_insecure_http:
        raise ValueError(
            "Cleartext http:// is forbidden for non-loopback endpoints; use https:// "
            "or set allow_insecure_http = true explicitly"
        )
    return cleaned

def collect_node_secrets(cfg: KernelConfig, *, extra: Iterable[str] = ()) -> list[str]:
    """Collect all active node secrets (API key, Telegram token, ChatGPT OAuth, UI token)."""
    collected: list[str] = []
    for ref in (cfg.root.api_key_ref, cfg.telegram.bot_token_ref, cfg.failover.api_key_ref if cfg.failover else ""):
        try:
            if val := resolve_secret_ref(ref, required=False):
                collected.append(val)
        except ValueError:
            continue
    collected.extend(read_chatgpt_session_secrets(cfg.root.chatgpt_session))
    if ui_tok := read_ui_token_secret(cfg.home):
        collected.append(ui_tok)
    collected.extend(s.strip() for s in extra if isinstance(s, str) and s.strip())
    return collected

def node_profile_home(profile: str) -> Path:
    """Return the canonical home directory for a built-in node profile ('personal' or 'work')."""
    clean = profile.strip().lower()
    if clean not in SUPPORTED_NODE_PROFILES:
        raise ValueError(f"Unsupported node profile: {profile!r}; expected 'personal' or 'work'")
    return (Path.home() / NODE_PROFILE_DEFAULTS[clean]["dir"]).resolve()


def default_node_config_path() -> Path:
    """Return the per-user lexical path storing the remembered default node profile (never resolves leaf symlinks)."""
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = (Path(xdg).expanduser() if xdg else (Path.home() / ".config")).resolve()
    return base / "evi" / "default_node"


def get_default_node() -> str:
    """Read the remembered default node profile ('personal' or 'work'), failing safe to 'personal'."""
    path = default_node_config_path()
    if path.parent.is_symlink() or path.is_symlink() or not path.exists():
        return "personal"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return "personal"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > 64:
            return "personal"
        with os.fdopen(fd, "rb", closefd=True) as fh:
            fd = -1
            raw = fh.read(65)
    except OSError:
        return "personal"
    finally:
        if fd >= 0:
            os.close(fd)
    value = raw.decode("utf-8", errors="ignore").strip().lower()
    return value if value in SUPPORTED_NODE_PROFILES else "personal"


def set_default_node(profile: str) -> Path:
    """Persist the remembered default node profile ('personal' or 'work') under XDG config."""
    clean = profile.strip().lower()
    if clean not in SUPPORTED_NODE_PROFILES:
        raise ValueError(f"Unsupported node profile: {profile!r}; expected 'personal' or 'work'")
    path = default_node_config_path()
    if path.parent.is_symlink() or path.is_symlink():
        raise ValueError("Refusing to write default node preference through a symlink")
    atomic_write_text(path, clean + "\n", mode=0o600)
    return path


def sibling_node_profiles(current_home: Path) -> list[tuple[str, Path]]:
    """Return standard sibling profile homes when current_home itself is a standard profile home."""
    resolved = current_home.resolve()
    standard = {name: node_profile_home(name) for name in ("personal", "work")}
    if resolved not in standard.values():
        return []
    return [(name, path) for name, path in standard.items() if path != resolved]


def validate_soul_text(text: str) -> str:
    """Validate candidate SOUL.md content (size, UTF-8 text safety, and B0 secret check)."""
    if not isinstance(text, str):
        raise ValueError("SOUL content must be a string")
    if "\x00" in text or not text.strip():
        raise ValueError("SOUL document must be non-empty plain text")
    raw = text.encode("utf-8")
    if len(raw) > _MAX_SOUL_COPY_BYTES:
        raise ValueError("SOUL document exceeds 64 KiB limit")
    if os.environ.get("EVI_DECISION_MODULE", "").strip().lower() not in {"0", "false", "no", "off", "disabled"}:
        try:
            from evi.decision import run_b0
        except ModuleNotFoundError:
            pass
        else:
            if any(f.kind == "secret" for f in run_b0(text)):
                raise ValueError("SOUL document appears to contain credentials or secrets; remove them before copying")
    return text if text.endswith("\n") else text + "\n"


def read_soul_source(source: Path | str) -> str:
    """Safely read a regular, non-symlink SOUL.md file from a profile name, node home, or file path."""
    raw_src = str(source).strip()
    if not raw_src:
        raise ValueError("SOUL source must not be empty")
    if raw_src.lower() in SUPPORTED_NODE_PROFILES:
        target = node_profile_home(raw_src.lower()) / "identity" / "SOUL.md"
    else:
        cand = Path(raw_src).expanduser()
        if cand.is_symlink():
            raise ValueError("Refusing to read SOUL from a symlink")
        if cand.is_dir():
            ident = cand / "identity"
            if ident.is_symlink():
                raise ValueError("Refusing to read SOUL from a symlinked identity directory")
            target = ident / "SOUL.md"
        else:
            target = cand
    if target.parent.is_symlink() or target.is_symlink():
        raise ValueError("Refusing to read SOUL from a symlink")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(target, flags)
    except FileNotFoundError:
        raise FileNotFoundError(f"SOUL.md not found at {target}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"SOUL source is not a regular file: {target}")
        if st.st_size > _MAX_SOUL_COPY_BYTES:
            raise ValueError("SOUL document exceeds 64 KiB limit")
        with os.fdopen(fd, "rb", closefd=True) as fh:
            fd = -1
            data = fh.read(_MAX_SOUL_COPY_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > _MAX_SOUL_COPY_BYTES:
        raise ValueError("SOUL document exceeds 64 KiB limit")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("SOUL source must be valid UTF-8 text") from exc
    return validate_soul_text(text)


def resolve_evi_home(explicit: Path | str | None = None, *, profile: str | None = None) -> Path:
    if explicit is not None and str(explicit).strip():
        return Path(explicit).expanduser().resolve()
    if profile is not None and profile.strip():
        return node_profile_home(profile)
    env_home = os.environ.get("EVI_HOME", "").strip()
    if env_home:
        return Path(env_home).expanduser().resolve()
    return node_profile_home(get_default_node())

def atomic_write_text(target: Path, content: str, *, mode: int = 0o600) -> None:
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

def edit_node_settings(home: Path, original: str, values: Mapping[str, str | bool]) -> str:
    """Change simple [node] fields only. Refuse to rewrite unrelated TOML policy."""
    expected = tomllib.loads(original)
    if not values:
        KernelConfig.from_dict(home, expected)
        return original
    updated: list[str] = []
    inside = False
    found_node = False
    for line in original.splitlines():
        if line.strip().startswith("["):
            inside = bool(re.fullmatch(r"\s*\[node\]\s*(#.*)?", line))
            if inside:
                found_node = True
            updated.append(line)
            if inside:
                updated.extend(f"{k} = {json.dumps(v, ensure_ascii=False)}" for k, v in values.items())
        elif not inside or line.partition("=")[0].strip() not in values:
            updated.append(line)
    if not found_node:
        header = ["[node]", *(f"{k} = {json.dumps(v, ensure_ascii=False)}" for k, v in values.items()), ""]
        updated = [*header, *updated]
    text = "\n".join(updated) + "\n"
    expected.setdefault("node", {}).update(values)
    if tomllib.loads(text) != expected:
        raise ValueError("Edit complex TOML manually")
    KernelConfig.from_dict(home, expected)
    return text

def edit_root_settings(home: Path, original: str, values: Mapping[str, str | int]) -> str:
    """Change simple ROOT fields only. Refuse to rewrite unrelated TOML policy."""
    updated = []
    inside = False
    for line in original.splitlines():
        if line.strip().startswith("["):
            inside = bool(re.fullmatch(r"\s*\[root\]\s*(#.*)?", line))
            updated.append(line)
            if inside:
                updated.extend(f"{k} = {json.dumps(v, ensure_ascii=False)}" for k, v in values.items())
        elif not inside or line.partition("=")[0].strip() not in values:
            updated.append(line)
    text = "\n".join(updated) + "\n"
    expected = tomllib.loads(original)
    expected.setdefault("root", {}).update(values)
    if tomllib.loads(text) != expected:
        raise ValueError("Edit complex TOML manually")
    KernelConfig.from_dict(home, expected)
    return text

def _read_template(filename: str, fallback: str) -> str:
    cand = Path(__file__).with_name("templates") / filename
    if not cand.exists():
        cand = Path(__file__).resolve().parents[2] / "templates" / filename
    return cand.read_text(encoding="utf-8") if cand.is_file() else fallback

@dataclass(frozen=True, slots=True)
class SkillArgSpec:
    name: str
    flag: str = ""
    type: str = "string"
    required: bool = False
    default: str = ""
    choices: tuple[str, ...] = ()
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "type": self.type,
            "required": self.required,
        }
        if self.flag:
            out["flag"] = self.flag
        if self.default:
            out["default"] = self.default
        if self.choices:
            out["choices"] = list(self.choices)
        if self.description:
            out["description"] = self.description
        return out


@dataclass(frozen=True, slots=True)
class SkillIOSpec:
    accepts_files: tuple[str, ...] = ()
    produces_files: bool = False
    max_output_files: int = 8

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepts_files": list(self.accepts_files),
            "produces_files": self.produces_files,
            "max_output_files": self.max_output_files,
        }


@dataclass(frozen=True, slots=True)
class SkillManifest:
    """Declarative skill metadata from SKILL.md + optional skill.toml. Never grants permissions."""

    name: str
    title: str
    summary: str
    kind: str = "tool"
    mode: str = "read"
    card_schema: str = ""
    targets_workbench: bool = False
    signal_exit_codes: frozenset[int] = frozenset()
    io: SkillIOSpec = SkillIOSpec()
    args: tuple[SkillArgSpec, ...] = ()
    has_skill_toml: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "title": self.title,
            "summary": self.summary,
            "kind": self.kind,
            "mode": self.mode,
            "card_schema": self.card_schema,
            "targets_workbench": self.targets_workbench,
            "signal_exit_codes": sorted(self.signal_exit_codes),
            "io": self.io.to_dict(),
            "args": [a.to_dict() for a in self.args],
            "has_skill_toml": self.has_skill_toml,
        }


def parse_skill_md_frontmatter(skill_md: Path) -> tuple[str, frozenset[int]]:
    """Extract concise one-line description and optional signal_exit_codes from SKILL.md."""
    if skill_md.is_symlink() or not skill_md.is_file():
        return "", frozenset()
    try:
        raw = skill_md.read_bytes()[:4096].decode("utf-8", errors="replace")
    except OSError:
        return "", frozenset()
    lines = raw.splitlines()
    desc = ""
    codes: set[int] = set()
    if lines and lines[0].strip() == "---":
        for line in lines[1:40]:
            stripped = line.strip()
            if stripped == "---":
                break
            low = stripped.lower()
            if low.startswith("description:") and not desc:
                desc = stripped.partition(":")[2].strip().strip("'\"")[:160]
            elif low.startswith("signal_exit_codes:"):
                val = stripped.partition(":")[2].strip().strip("[]")
                for part in val.replace(",", " ").split():
                    if part.isdigit():
                        num = int(part)
                        if 1 <= num <= 125:
                            codes.add(num)
    if not desc:
        for line in lines:
            stripped = line.strip()
            if not stripped or stripped == "---" or stripped.startswith("```"):
                continue
            if stripped.startswith("#"):
                heading = stripped.lstrip("#").strip()
                if heading:
                    desc = heading[:160]
                    break
                continue
            desc = stripped[:160]
            break
    return desc[:120], frozenset(codes)


def _parse_skill_args(raw: Any) -> tuple[SkillArgSpec, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ValueError("skill.toml [[args]] must be an array of tables")
    out: list[SkillArgSpec] = []
    seen_names: set[str] = set()
    for item in raw[:32]:
        tbl = _as_table(item)
        name = str(tbl.get("name", "")).strip()
        if not _ARG_NAME_RE.fullmatch(name) or name in seen_names:
            raise ValueError(f"Invalid or duplicate skill.toml arg name: {name!r}")
        seen_names.add(name)
        flag = str(tbl.get("flag", "")).strip()
        if flag and not _ARG_FLAG_RE.fullmatch(flag):
            raise ValueError(f"Invalid skill.toml arg flag: {flag!r}")
        arg_type = str(tbl.get("type", "string")).strip().lower() or "string"
        if arg_type not in SUPPORTED_SKILL_ARG_TYPES:
            raise ValueError(f"Unsupported skill.toml arg type {arg_type!r} for {name!r}")
        required = tbl.get("required", False)
        if type(required) is not bool:
            raise ValueError(f"skill.toml arg {name!r}.required must be a boolean")
        default = str(tbl.get("default", "")).strip()[:200]
        choices = tuple(c[:80] for c in _str_tuple(tbl.get("choices"))[:32])
        desc = str(tbl.get("description", "")).strip()[:200]
        out.append(SkillArgSpec(name, flag, arg_type, required, default, choices, desc))
    return tuple(out)


def _parse_skill_io(raw: Any) -> SkillIOSpec:
    tbl = _as_table(raw)
    if not tbl:
        return SkillIOSpec()
    exts: list[str] = []
    raw_exts = tbl.get("accepts_files")
    if raw_exts is not None:
        if not isinstance(raw_exts, list):
            raise ValueError("skill.toml [io].accepts_files must be a list of extensions")
        for item in raw_exts[:32]:
            ext = str(item).strip().lower()
            if not _EXT_RE.fullmatch(ext):
                raise ValueError(f"Invalid extension {item!r} in skill.toml [io].accepts_files")
            if ext not in exts:
                exts.append(ext)
    produces = tbl.get("produces_files", False)
    if type(produces) is not bool:
        raise ValueError("skill.toml [io].produces_files must be a boolean")
    raw_max = tbl.get("max_output_files", 8)
    if type(raw_max) is not int or not (1 <= raw_max <= 8):
        raise ValueError("skill.toml [io].max_output_files must be an integer in 1..8")
    return SkillIOSpec(tuple(exts), produces, raw_max)


def load_skill_manifest(skill_dir: Path, skill_name: str, *, strict: bool = False) -> SkillManifest:
    """Load declarative skill metadata from SKILL.md plus optional skill.toml."""
    md_desc, md_codes = parse_skill_md_frontmatter(skill_dir / "SKILL.md")
    base = SkillManifest(
        name=skill_name,
        title=skill_name,
        summary=md_desc,
        signal_exit_codes=md_codes,
    )
    toml_path = skill_dir / "skill.toml"
    if toml_path.is_symlink():
        if strict:
            raise ValueError(f"Symlinked skill manifest: {toml_path}")
        return base
    if not toml_path.is_file():
        return base
    try:
        raw_bytes = toml_path.read_bytes()
        if len(raw_bytes) > _MAX_SKILL_TOML_BYTES:
            raise ValueError(f"skill.toml exceeds {_MAX_SKILL_TOML_BYTES} bytes")
        raw = tomllib.loads(raw_bytes.decode("utf-8"))
        sk_tb = _as_table(raw.get("skill"))
        title = str(sk_tb.get("title", skill_name)).strip()[:80] or skill_name
        summary = str(sk_tb.get("summary", md_desc)).strip()[:160] or md_desc
        kind = str(sk_tb.get("kind", "tool")).strip().lower() or "tool"
        if kind not in SUPPORTED_SKILL_KINDS:
            raise ValueError(f"Unsupported skill.kind={kind!r}")
        mode = str(sk_tb.get("mode", "read")).strip().lower() or "read"
        if mode not in SUPPORTED_SKILL_MODES:
            raise ValueError(f"Unsupported skill.mode={mode!r}")
        card_schema = str(sk_tb.get("card_schema", "")).strip()[:80]
        targets_wb = sk_tb.get("targets_workbench", False)
        if type(targets_wb) is not bool:
            raise ValueError("skill.targets_workbench must be a boolean")
        codes = set(md_codes)
        raw_codes = sk_tb.get("signal_exit_codes")
        if raw_codes is not None:
            if not isinstance(raw_codes, list):
                raise ValueError("skill.signal_exit_codes must be a list of integers")
            for item in raw_codes[:16]:
                if type(item) is not int or not (1 <= item <= 125):
                    raise ValueError(f"Invalid signal_exit_code: {item!r}")
                codes.add(item)
        io_spec = _parse_skill_io(raw.get("io"))
        args_spec = _parse_skill_args(raw.get("args"))
        return SkillManifest(
            name=skill_name,
            title=title,
            summary=summary,
            kind=kind,
            mode=mode,
            card_schema=card_schema,
            targets_workbench=targets_wb,
            signal_exit_codes=frozenset(codes),
            io=io_spec,
            args=args_spec,
            has_skill_toml=True,
        )
    except (OSError, UnicodeDecodeError, ValueError, tomllib.TOMLDecodeError):
        if strict:
            raise
        return base


def _skill_summary(skill_md: Path) -> str:
    """Extract a concise one-line description from a workbench SKILL.md."""
    desc, _ = parse_skill_md_frontmatter(skill_md)
    return desc


def _workbench_skill_lines(wb_path: Path) -> list[str]:
    skills_dir = wb_path / "skills"
    if not skills_dir.is_dir() or skills_dir.is_symlink():
        return []
    entries: list[str] = []
    for cand in sorted(skills_dir.iterdir()):
        if not cand.is_dir() or cand.is_symlink():
            continue
        skill_md = cand / "SKILL.md"
        if not skill_md.is_file() or skill_md.is_symlink():
            continue
        mf = load_skill_manifest(cand, cand.name)
        suffix = f": {mf.summary}" if mf.summary else ""
        tags: list[str] = []
        if mf.has_skill_toml:
            if mf.kind != "tool":
                tags.append(mf.kind)
            if mf.targets_workbench:
                tags.append("target_wb")
            if mf.io.accepts_files and mf.io.produces_files:
                tags.append("files:in/out")
            elif mf.io.accepts_files:
                tags.append("files:in")
            elif mf.io.produces_files:
                tags.append("files:out")
        tag_str = f" [{', '.join(tags)}]" if tags else ""
        entries.append(f"  - skill `{cand.name}`{suffix}{tag_str}")
    return entries


def render_index_md(mounts: Mapping[str, Path], toolbox_dir: Path | None = None) -> str:
    lines = ["# EVI Node Index", "", "## Mounted Workbenches"]
    if mounts:
        for wb_id, wb_path in sorted(mounts.items()):
            try:
                mf = WorkbenchManifest.load_optional(wb_id, wb_path)
                allow = ",".join(mf.toolbox_allow) or "none"
                role_part = f", role={mf.role}" if mf.role != "project" else ""
                lines.append(
                    f"- `{wb_id}` ({mf.name}) -> `{wb_path}` [profile={mf.default_profile}{role_part}, toolbox={allow}]"
                )
            except (OSError, ValueError, tomllib.TOMLDecodeError):
                lines.append(f"- `{wb_id}` -> `{wb_path}`")
            lines.extend(_workbench_skill_lines(wb_path))
    else:
        lines.append("- None mounted yet (`evi workbench mount <path>`).")
    tb = toolbox_dir if toolbox_dir is not None else (Path(__file__).resolve().parents[2] / "toolbox")
    skills = [f"- `{s.parent.name}`" for s in sorted(tb.glob("*/SKILL.md"))] if tb.is_dir() else []
    return "\n".join([*lines, "", "## Shared Toolbox", *(skills or ["- No shared skills installed."])]) + "\n"


@contextmanager
def kernel_config_lock(home: Path | str | None) -> Iterator[Path]:
    """Serialize read-modify-write mutations to kernel.toml and managed keys across threads and processes."""
    resolved = resolve_evi_home(home)
    lock_path = resolved / "runtime" / "kernel.toml.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with lock_path.open("a") as lock_fh:
        fcntl.flock(lock_fh, fcntl.LOCK_EX)
        try:
            yield resolved
        finally:
            fcntl.flock(lock_fh, fcntl.LOCK_UN)


def _format_toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Non-finite TOML float: {value!r}")
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_format_toml_value(item) for item in value) + "]"
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{json.dumps(k)} = {_format_toml_value(v)}" for k, v in value.items()) + " }"
    raise ValueError(f"Unsupported TOML value type: {type(value).__name__}")


def _consume_toml_value_lines(lines: list[str], start: int, end_idx: int) -> int:
    """Return the inclusive end index of a possibly multi-line TOML key=value entry."""
    j = start
    sq_bal = 0
    cur_bal = 0
    quote = ""
    escaped = False
    while j < end_idx:
        for ch in lines[j]:
            if quote:
                if escaped:
                    escaped = False
                elif quote == '"' and ch == "\\":
                    escaped = True
                elif ch == quote:
                    quote = ""
                continue
            if ch == "#":
                break
            if ch in ('"', "'"):
                quote = ch
            elif ch == "[":
                sq_bal += 1
            elif ch == "]":
                sq_bal = max(0, sq_bal - 1)
            elif ch == "{":
                cur_bal += 1
            elif ch == "}":
                cur_bal = max(0, cur_bal - 1)
        if sq_bal == 0 and cur_bal == 0 and not quote:
            return j
        j += 1
    return min(j, end_idx - 1)


def _toml_section_end(lines: list[str], start: int, end: int) -> int:
    """Keep the next table's leading comment block together with its header."""
    while end > start and (not lines[end - 1].strip() or lines[end - 1].lstrip().startswith("#")):
        end -= 1
    return end


def _set_toml_table_keys(
    raw_toml: str,
    table_name: str,
    values: Mapping[str, Any],
    *,
    remove_keys: Iterable[str] = (),
    quote_keys: bool = False,
) -> str:
    """Update/remove keys inside a single [table_name] section without rewriting unrelated TOML."""
    remove_set = {k.strip() for k in remove_keys if k and k.strip()}
    if not values and not remove_set:
        return raw_toml
    hdr_pat = re.compile(r"^\s*\[([^\]]+)\]\s*(?:#.*)?$")
    lines = raw_toml.splitlines()
    sec_idx: int | None = None
    end_idx = -1
    for idx, line in enumerate(lines):
        if m := hdr_pat.match(line):
            if m.group(1).strip() == table_name:
                sec_idx = idx
            elif sec_idx is not None:
                end_idx = idx
                break
    end_idx = len(lines) if end_idx < 0 else end_idx

    def _entry_line(key: str, val: Any) -> str:
        lhs = json.dumps(key, ensure_ascii=False) if quote_keys else key
        return f"{lhs} = {_format_toml_value(val)}"

    def _match_key(line: str, candidates: set[str]) -> str | None:
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            return None
        raw_lhs = stripped.partition("=")[0].strip()
        if raw_lhs in candidates:
            return raw_lhs
        if raw_lhs.startswith("'") and raw_lhs.endswith("'") and raw_lhs[1:-1] in candidates:
            return raw_lhs[1:-1]
        if len(raw_lhs) >= 2 and raw_lhs[0] == '"' and raw_lhs[-1] == '"':
            try:
                unquoted = json.loads(raw_lhs)
                if isinstance(unquoted, str) and unquoted in candidates:
                    return unquoted
            except json.JSONDecodeError:
                return None
        return None

    if sec_idx is None:
        if not values:
            return raw_toml
        if lines and lines[-1].strip():
            lines.append("")
        lines.append(f"[{table_name}]")
        for key, val in values.items():
            lines.append(_entry_line(key, val))
        return "\n".join(lines) + "\n"

    all_targets = set(values.keys()) | remove_set
    replaced: set[str] = set()
    new_section: list[str] = []
    i = sec_idx + 1
    while i < end_idx:
        matched = _match_key(lines[i], all_targets)
        if matched is not None:
            j = _consume_toml_value_lines(lines, i, end_idx)
            if matched in values and matched not in replaced:
                new_section.append(_entry_line(matched, values[matched]))
                replaced.add(matched)
            i = j + 1
            continue
        new_section.append(lines[i])
        i += 1
    missing_entries = [_entry_line(k, v) for k, v in values.items() if k not in replaced]
    if missing_entries:
        insert_at = _toml_section_end(new_section, 0, len(new_section))
        new_section[insert_at:insert_at] = missing_entries
    if not values and len(new_section) == end_idx - sec_idx - 1:
        return raw_toml
    lines[sec_idx + 1 : end_idx] = new_section
    return "\n".join(lines) + "\n"


def _replace_toml_table(raw_toml: str, table_name: str, entries: Mapping[str, Any], *, quote_keys: bool = True) -> str:
    """Replace an entire simple [table_name] section (or delete it when entries is empty)."""
    hdr_pat = re.compile(r"^\s*\[([^\]]+)\]\s*(?:#.*)?$")
    lines = raw_toml.splitlines()
    sec_idx: int | None = None
    end_idx = -1
    for idx, line in enumerate(lines):
        if m := hdr_pat.match(line):
            if m.group(1).strip() == table_name:
                sec_idx = idx
            elif sec_idx is not None:
                end_idx = idx
                break
    end_idx = len(lines) if end_idx < 0 else end_idx

    block: list[str] = []
    if entries:
        block.append(f"[{table_name}]")
        for key in sorted(entries):
            lhs = json.dumps(key, ensure_ascii=False) if quote_keys else key
            block.append(f"{lhs} = {_format_toml_value(entries[key])}")

    if sec_idx is not None:
        end_idx = _toml_section_end(lines, sec_idx + 1, end_idx)
        if block:
            lines[sec_idx:end_idx] = block
        else:
            del lines[sec_idx:end_idx]
    elif block:
        if lines and lines[-1].strip():
            lines.append("")
        lines.extend(block)
    return "\n".join(lines).rstrip() + "\n"


def update_security_settings(
    home: Path | str | None,
    *,
    bash_mode: str | None = None,
    trusted_local_workers: Sequence[str] | None = None,
    broker_skills: Sequence[str] | None = None,
    skill_policies_patch: Mapping[str, str] | None = None,
    clear_skill_policies: bool = False,
    lock_ui_relaxations: bool | None = None,
    terminal_mode: str | None = None,
    decision_mode: str | None = None,
    decision_endpoint: str | None = None,
    decision_recipient_tier: str | None = None,
    decision_allow_b0_pii_redact: bool | None = None,
    decision_on_ask_background: str | None = None,
    allow_insecure_http: bool | None = None,
    auto_reflect_every_epochs: int | None = None,
    telegram_enabled: bool | None = None,
    telegram_allowed_user_id: int | None = None,
    telegram_bot_token_ref: str | None = None,
) -> KernelConfig:
    """Atomically validate and update security/access/protection knobs in kernel.toml."""
    with kernel_config_lock(home) as locked_home:
        cfg = KernelConfig.load(locked_home)
        cfg_path = cfg.home / "kernel.toml"
        updated = cfg_path.read_text(encoding="utf-8")

        sec_updates: dict[str, Any] = {}
        if bash_mode is not None:
            clean_bash = bash_mode.strip()
            if clean_bash not in SUPPORTED_BASH_MODES:
                raise ValueError(
                    f"Unsupported security.bash_mode={clean_bash!r}; expected {sorted(SUPPORTED_BASH_MODES)}"
                )
            sec_updates["bash_mode"] = clean_bash

        if trusted_local_workers is not None:
            clean_workers: list[str] = []
            for raw_wb in trusted_local_workers:
                wb_id = str(raw_wb).strip()
                if not wb_id:
                    continue
                if not WB_ID_RE.fullmatch(wb_id):
                    raise ValueError(f"Invalid trusted_local_workers workbench ID: {wb_id!r}")
                if wb_id not in cfg.mounts and wb_id not in cfg.security.trusted_local_workers:
                    raise ValueError(f"Workbench {wb_id!r} is not mounted")
                if wb_id not in clean_workers:
                    clean_workers.append(wb_id)
            sec_updates["trusted_local_workers"] = clean_workers

        if broker_skills is not None:
            clean_brokers: list[str] = []
            for raw_ref in broker_skills:
                ref = str(raw_ref).strip()
                if not ref:
                    continue
                wb, sep, skill = ref.partition("/")
                if not sep or not WB_ID_RE.fullmatch(wb) or not skill or "/" in skill:
                    raise ValueError(f"Invalid broker skill reference: {ref!r}")
                if ref not in clean_brokers:
                    clean_brokers.append(ref)
            sec_updates["broker_skills"] = clean_brokers
            updated = _revoke_broker_env(updated, cfg.security, clean_brokers)

        if lock_ui_relaxations is not None:
            if type(lock_ui_relaxations) is not bool:
                raise ValueError("security.lock_ui_relaxations must be a boolean")
            sec_updates["lock_ui_relaxations"] = lock_ui_relaxations

        remove_sec_keys: list[str] = []
        new_policies: dict[str, str] | None = None
        if clear_skill_policies or skill_policies_patch is not None:
            merged_policies = {} if clear_skill_policies else dict(cfg.security.skill_policies)
            if skill_policies_patch is not None:
                for raw_key, raw_pol in skill_policies_patch.items():
                    key = str(raw_key).strip()
                    pol = str(raw_pol).strip()
                    wb, sep, skill = key.partition("/")
                    if not sep or not WB_ID_RE.fullmatch(wb) or not skill or "/" in skill:
                        raise ValueError(f"Invalid skill_policies key: {raw_key!r}")
                    if pol not in SUPPORTED_SKILL_POLICIES:
                        raise ValueError(f"Unsupported skill policy {pol!r} for {key!r}")
                    if pol == "allow":
                        merged_policies.pop(key, None)
                    else:
                        merged_policies[key] = pol
            new_policies = merged_policies
            remove_sec_keys.append("skill_policies")

        if sec_updates or remove_sec_keys:
            updated = _set_toml_table_keys(updated, "security", sec_updates, remove_keys=remove_sec_keys)
        if new_policies is not None:
            updated = _replace_toml_table(updated, "security.skill_policies", new_policies, quote_keys=True)

        ui_updates: dict[str, Any] = {}
        if terminal_mode is not None:
            clean_term = terminal_mode.strip().lower()
            if clean_term not in SUPPORTED_UI_TERMINAL_MODES:
                raise ValueError(
                    f"Unsupported ui.terminal_mode={clean_term!r}; expected {sorted(SUPPORTED_UI_TERMINAL_MODES)}"
                )
            ui_updates["terminal_mode"] = clean_term
        if ui_updates:
            updated = _set_toml_table_keys(updated, "ui", ui_updates)

        dec_updates: dict[str, Any] = {}
        if decision_mode is not None:
            clean_dm = decision_mode.strip().lower()
            if clean_dm not in SUPPORTED_DECISION_MODES:
                raise ValueError(
                    f"Unsupported decision.mode={clean_dm!r}; expected {sorted(SUPPORTED_DECISION_MODES)}"
                )
            dec_updates["mode"] = clean_dm
        if decision_endpoint is not None:
            dec_updates["endpoint"] = validate_loopback_endpoint(decision_endpoint)
        if decision_recipient_tier is not None:
            clean_tier = decision_recipient_tier.strip().lower()
            if clean_tier not in SUPPORTED_RECIPIENT_TIERS:
                raise ValueError(
                    f"Unsupported decision.recipient_tier={clean_tier!r}; expected {sorted(SUPPORTED_RECIPIENT_TIERS)}"
                )
            dec_updates["recipient_tier"] = clean_tier
        if decision_allow_b0_pii_redact is not None:
            if type(decision_allow_b0_pii_redact) is not bool:
                raise ValueError("decision.allow_b0_pii_redact must be a boolean")
            dec_updates["allow_b0_pii_redact"] = decision_allow_b0_pii_redact
        if decision_on_ask_background is not None:
            clean_bg = decision_on_ask_background.strip().lower()
            if clean_bg not in SUPPORTED_BG_ASK_POLICIES:
                raise ValueError(
                    f"Unsupported decision.on_ask_background={clean_bg!r}; expected {sorted(SUPPORTED_BG_ASK_POLICIES)}"
                )
            dec_updates["on_ask_background"] = clean_bg
        if dec_updates:
            updated = _set_toml_table_keys(updated, "decision", dec_updates)

        root_updates: dict[str, Any] = {}
        if allow_insecure_http is not None:
            if type(allow_insecure_http) is not bool:
                raise ValueError("root.allow_insecure_http must be a boolean")
            root_updates["allow_insecure_http"] = allow_insecure_http
        if auto_reflect_every_epochs is not None:
            if type(auto_reflect_every_epochs) is not int or auto_reflect_every_epochs < 0:
                raise ValueError("root.auto_reflect_every_epochs must be a non-negative integer")
            root_updates["auto_reflect_every_epochs"] = auto_reflect_every_epochs
        if root_updates:
            updated = _set_toml_table_keys(updated, "root", root_updates)

        tg_updates: dict[str, Any] = {}
        if telegram_enabled is not None:
            if type(telegram_enabled) is not bool:
                raise ValueError("channels.telegram.enabled must be a boolean")
            tg_updates["enabled"] = telegram_enabled
        if telegram_allowed_user_id is not None:
            if type(telegram_allowed_user_id) is not int or telegram_allowed_user_id <= 0:
                raise ValueError("channels.telegram.allowed_user_id must be a positive integer")
            tg_updates["allowed_user_id"] = telegram_allowed_user_id
        if telegram_bot_token_ref is not None:
            clean_ref = telegram_bot_token_ref.strip()
            if not clean_ref or any(ord(ch) < 32 for ch in clean_ref):
                raise ValueError("channels.telegram.bot_token_ref must be a valid secret reference")
            tg_updates["bot_token_ref"] = clean_ref
        if tg_updates:
            updated = _set_toml_table_keys(updated, "channels.telegram", tg_updates)

        parsed = tomllib.loads(updated)
        refreshed = KernelConfig.from_dict(cfg.home, parsed)
        atomic_write_text(cfg_path, updated, mode=0o600)
        return refreshed


def unmount_workbench(home: Path | str | None, wb_id: str) -> dict[str, Any]:
    """Safely unmount a workbench and revoke its broker approvals, trusted worker entry, and skill policies."""
    clean_id = wb_id.strip()
    if not WB_ID_RE.fullmatch(clean_id):
        raise ValueError(f"Invalid workbench ID: {wb_id!r}")
    with kernel_config_lock(home) as locked_home:
        cfg = KernelConfig.load(locked_home)
        if clean_id not in cfg.mounts:
            raise FileNotFoundError(f"Unknown mounted workbench: {clean_id}")
        cfg_path = cfg.home / "kernel.toml"
        updated = _set_toml_table_keys(cfg_path.read_text(encoding="utf-8"), "mounts", {}, remove_keys=(clean_id,))

        prefix = f"{clean_id}/"
        revoked_brokers = [ref for ref in cfg.security.broker_skills if ref.startswith(prefix)]
        removed_trusted = clean_id in cfg.security.trusted_local_workers
        sec_updates: dict[str, Any] = {}
        if revoked_brokers:
            sec_updates["broker_skills"] = [ref for ref in cfg.security.broker_skills if not ref.startswith(prefix)]
            updated = _revoke_broker_env(updated, cfg.security, sec_updates["broker_skills"])
        if removed_trusted:
            sec_updates["trusted_local_workers"] = [w for w in cfg.security.trusted_local_workers if w != clean_id]

        remaining_policies = {k: v for k, v in cfg.security.skill_policies if not k.startswith(prefix)}
        removed_policies = len(remaining_policies) != len(cfg.security.skill_policies)
        if sec_updates or removed_policies:
            updated = _set_toml_table_keys(
                updated,
                "security",
                sec_updates,
                remove_keys=("skill_policies",) if removed_policies else (),
            )
        if removed_policies:
            updated = _replace_toml_table(updated, "security.skill_policies", remaining_policies, quote_keys=True)

        parsed = tomllib.loads(updated)
        if clean_id in _as_table(parsed.get("mounts")):
            raise RuntimeError("TOML unmount verification failed")
        refreshed = KernelConfig.from_dict(cfg.home, parsed)
        atomic_write_text(cfg_path, updated, mode=0o600)
        atomic_write_text(cfg.home / "index.md", render_index_md(refreshed.mounts), mode=0o600)
        return {
            "unmounted": True,
            "workbench": clean_id,
            "revoked_brokers": revoked_brokers,
            "removed_trusted_worker": removed_trusted,
        }


def _revoke_broker_env(raw_toml: str, security: SecurityConfig, remaining: Sequence[str]) -> str:
    """Drop grants with their approvals, including on unmount or rebinding a mount ID."""
    revoked = {ref for ref, _ in security.broker_env if ref not in remaining}
    if not revoked:
        return raw_toml
    # An inline broker_env = {...} in [security] must be replaced as a unit.
    updated = _set_toml_table_keys(raw_toml, "security", {}, remove_keys=("broker_env",))
    if updated != raw_toml:
        kept = {ref: dict(paths) for ref, paths in security.broker_env if ref not in revoked}
        return _set_toml_table_keys(updated, "security", {"broker_env": kept}) if kept else updated
    updated = _set_toml_table_keys(raw_toml, "security.broker_env", {}, remove_keys=revoked)
    # TOML also allows [security.broker_env."workbench/skill"] instead of inline path tables.
    for ref in revoked:
        for quote in ('"', "'"):
            table = f"security.broker_env.{quote}{ref}{quote}"
            if table in updated:
                updated = _replace_toml_table(updated, table, {})
    return updated


def _set_broker_skills_in_toml(raw_toml: str, new_list: Sequence[str]) -> str:
    return _set_toml_table_keys(raw_toml, "security", {"broker_skills": new_list})


def add_broker_skill(home: Path | str | None, skill_ref: str) -> None:
    """Safely add '<workbench>/<skill>' to [security].broker_skills in kernel.toml."""
    with kernel_config_lock(home) as locked_home:
        cfg = KernelConfig.load(locked_home)
        if skill_ref in cfg.security.broker_skills:
            return
        cfg_path = cfg.home / "kernel.toml"
        new_list = [*cfg.security.broker_skills, skill_ref]
        updated = _set_broker_skills_in_toml(cfg_path.read_text(encoding="utf-8"), new_list)
        parsed = tomllib.loads(updated)
        if skill_ref not in _str_tuple(_as_table(parsed.get("security")).get("broker_skills")):
            raise RuntimeError("TOML broker_skills update verification failed")
        KernelConfig.from_dict(cfg.home, parsed)
        atomic_write_text(cfg_path, updated, mode=0o600)


def remove_broker_skills(home: Path | str | None, skill_refs: Iterable[str]) -> tuple[str, ...]:
    """Safely revoke one or more '<workbench>/<skill>' entries from [security].broker_skills."""
    to_remove = {ref.strip() for ref in skill_refs if ref and ref.strip()}
    if not to_remove:
        return ()
    with kernel_config_lock(home) as locked_home:
        cfg = KernelConfig.load(locked_home)
        removed = tuple(ref for ref in cfg.security.broker_skills if ref in to_remove)
        if not removed:
            return ()
        remaining = [ref for ref in cfg.security.broker_skills if ref not in to_remove]
        cfg_path = cfg.home / "kernel.toml"
        updated = _set_broker_skills_in_toml(cfg_path.read_text(encoding="utf-8"), remaining)
        updated = _revoke_broker_env(updated, cfg.security, remaining)
        parsed = tomllib.loads(updated)
        KernelConfig.from_dict(cfg.home, parsed)
        atomic_write_text(cfg_path, updated, mode=0o600)
        return removed

def _upsert_mount_in_toml(raw_toml: str, wb_id: str, wb_root: Path) -> str:
    return _set_toml_table_keys(raw_toml, "mounts", {wb_id: str(wb_root)}, quote_keys=True)


def mount_workbench(home: Path | str | None, workbench_path: Path | str) -> WorkbenchManifest:
    with kernel_config_lock(home) as locked_home:
        cfg, mf = KernelConfig.load(locked_home), WorkbenchManifest.load(workbench_path)
        if mf.root == cfg.home or mf.root.is_relative_to(cfg.home) or cfg.home.is_relative_to(mf.root):
            raise ValueError(f"Workbench {mf.root} must not overlap EVI_HOME {cfg.home}")
        cfg_path = cfg.home / "kernel.toml"
        updated = _upsert_mount_in_toml(cfg_path.read_text(encoding="utf-8"), mf.id, mf.root)
        # Rebinding an existing workbench ID to a different directory must never inherit broker approvals.
        prev_root = cfg.mounts.get(mf.id)
        if prev_root is not None and prev_root.resolve() != mf.root.resolve():
            prefix = f"{mf.id}/"
            if any(ref.startswith(prefix) for ref in cfg.security.broker_skills):
                remaining = [ref for ref in cfg.security.broker_skills if not ref.startswith(prefix)]
                updated = _set_broker_skills_in_toml(updated, remaining)
                updated = _revoke_broker_env(updated, cfg.security, remaining)
        parsed = tomllib.loads(updated)
        if Path(str(_as_table(parsed.get("mounts")).get(mf.id, ""))).resolve() != mf.root:
            raise RuntimeError("TOML mount update verification failed")
        refreshed = KernelConfig.from_dict(cfg.home, parsed)
        atomic_write_text(cfg_path, updated, mode=0o600)
        atomic_write_text(cfg.home / "index.md", render_index_md(refreshed.mounts), mode=0o600)
        return mf

def init_evi_home(
    home: Path | str | None = None,
    *,
    profile: str | None = None,
    node_name: str | None = None,
    accent: str | None = None,
    listen: str | None = None,
    soul_source: Path | str | None = None,
) -> InitReport:
    clean_profile: str | None = None
    if profile is not None and profile.strip():
        clean_profile = profile.strip().lower()
        if clean_profile not in SUPPORTED_NODE_PROFILES:
            raise ValueError(f"Unsupported node profile: {profile!r}; expected 'personal' or 'work'")
    if accent is not None and accent.strip() and not HEX_COLOR_RE.fullmatch(accent.strip()):
        raise ValueError(f"Invalid accent color: {accent!r}; expected #RRGGBB")
    copied_soul = read_soul_source(soul_source) if soul_source is not None else None
    root = resolve_evi_home(home, profile=clean_profile if home is None else None)
    for rel in ("", "identity", "global", "runtime", "runtime/sockets", "runtime/staging/skills",
                "runtime/staging/diffs", "runtime/tasks", "logs", "logs/epochs"):
        d = root / rel if rel else root
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(d, 0o700)
    default_toml = _read_template("kernel.example.toml", '[root]\nprovider = "anthropic"\n')
    node_updates: dict[str, str | bool] = {}
    if clean_profile is not None:
        defaults = NODE_PROFILE_DEFAULTS[clean_profile]
        node_updates["profile"] = clean_profile
        node_updates["name"] = defaults["name"]
        node_updates["listen"] = defaults["listen"]
        node_updates["accent"] = defaults["accent"]
    if node_name is not None and node_name.strip():
        cleaned_name = node_name.strip()
        if len(cleaned_name) > 64 or not cleaned_name.isprintable():
            raise ValueError("node_name must be 1..64 printable characters")
        node_updates["name"] = cleaned_name
    if accent is not None and accent.strip():
        node_updates["accent"] = accent.strip().lower()
    if listen is not None and listen.strip():
        node_updates["listen"] = listen.strip()
    if node_updates:
        default_toml = edit_node_settings(root, default_toml, node_updates)
    default_soul = _read_template("SOUL.example.md", "# SOUL\nDirect systems peer.\n")
    seeds = (
        (root / "kernel.toml", default_toml),
        (root / "identity" / "SOUL.md", copied_soul if copied_soul is not None else default_soul),
        (root / "identity" / "USER.md", _read_template("PILOT.example.md", "# PILOT\nOperator profile.\n")),
        (root / "global" / "state.md", DEFAULT_GLOBAL_STATE_MD),
    )
    created: list[Path] = []
    for path, content in seeds:
        if not path.exists():
            atomic_write_text(path, content, mode=0o600)
            created.append(path)
    if copied_soul is not None:
        soul_path = root / "identity" / "SOUL.md"
        if (
            soul_path not in created
            and soul_path.is_file()
            and not soul_path.is_symlink()
            and soul_path.read_text(encoding="utf-8") == default_soul
        ):
            atomic_write_text(soul_path, copied_soul, mode=0o600)
    cfg = KernelConfig.load(root)
    if not (index_path := root / "index.md").exists():
        atomic_write_text(index_path, render_index_md(cfg.mounts), mode=0o600)
        created.append(index_path)
    db_path = root / "runtime" / "kernel.sqlite"
    db_existed = db_path.exists()
    with KernelDB(db_path, ui_log_jsonl_path=root / "logs" / "ui_log.jsonl"):
        pass
    if not db_existed:
        created.append(db_path)
    return InitReport(root, db_path, tuple(created))
