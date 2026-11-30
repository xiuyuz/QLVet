"""Clean, identical, pinned agent-CLI harness (D-001, D-003, D-013, D-021, D-024).

Experiment agents run through the operator's logged-in CLIs, each with the
CLI's own confinement:

- **Claude Code**: `--restricted` confines the file tools to the run's
  workspace and removes shell and web tools. Env switches and settings turn
  off instruction files, memory, skills, hooks and plugins; slash commands are
  off; MCP is strict. The init event must match the allowlist recorded for the
  pinned version.
- **Codex**: its sandbox gives commands no network and a filesystem profile
  that denies the operator's home, all shared project state and /tmp. Config
  overrides turn off AGENTS.md, the skills catalog and sub-agents; the
  feature set must equal the pinned profile, and every startup context block
  in the session rollout must be on the allowlist.

The MCP servers agents use are confined separately (lwt.mcp, lwt.landlock).
Each invocation opens a ledger row, runs the pinned CLI binary in its own
process group, parses usage and the served model, and settles the row.
Missing or incomplete usage stays unresolved; it is never zero.
"""

from __future__ import annotations

import json
import shutil
import uuid
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from lwt.budget import Caps, Ledger, Usage
from lwt.config import LwtPaths, load_harness_lock, load_project_config
from lwt.process import STOP, ProcResult, Stopped, run_process, stop_strays
from lwt.provenance import file_sha256
from lwt.schemas import BillingChannel, ErrorKind


class HarnessError(RuntimeError):
    def __init__(self, message: str, kind: ErrorKind = ErrorKind.HARNESS) -> None:
        super().__init__(message)
        self.kind = kind


# ---------------------------------------------------------------------------
# Pins

@dataclass(frozen=True)
class CliPin:
    name: str
    version: str
    provider: str
    directory: Path
    entrypoint: str
    files: Mapping[str, str]
    extra: Mapping[str, Any] = field(default_factory=dict)

    @property
    def binary(self) -> Path:
        return self.directory / self.entrypoint

    def verify(self) -> None:
        for fname, expected in self.files.items():
            path = self.directory / fname
            if not path.is_file():
                raise HarnessError(f"{self.name}: pinned file missing: {path}")
            if file_sha256(path) != expected:
                raise HarnessError(f"{self.name}: {fname} differs from its pinned SHA-256")


def load_cli_pins(paths: LwtPaths, lock: Mapping[str, Any] | None = None) -> dict[str, CliPin]:
    lock = lock or load_harness_lock()
    pins = {}
    for name, spec in lock["clis"].items():
        extra = {k: v for k, v in spec.items() if k not in ("version", "provider", "dir", "entrypoint", "files")}
        pins[name] = CliPin(name=name, version=spec["version"], provider=spec["provider"],
                            directory=paths.data / spec["dir"], entrypoint=spec["entrypoint"],
                            files=dict(spec["files"]), extra=extra)
    return pins


def _json_line(line: bytes) -> dict | None:
    try:
        obj = json.loads(line)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    return obj if isinstance(obj, dict) else None


def _base_env() -> dict[str, str]:
    # The operator's HOME carries the CLI logins; nothing else is inherited.
    return {"HOME": str(Path.home()), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "TERM": "dumb"}


# ---------------------------------------------------------------------------
# Claude Code

CLAUDE_ENV = {
    "DISABLE_AUTOUPDATER": "1",
    "DISABLE_TELEMETRY": "1",
    "DISABLE_ERROR_REPORTING": "1",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    # No instruction files, memories or bundled skills (D-013). --safe-mode would
    # do this too, but it also drops the --mcp-config servers QLCoder needs.
    "CLAUDE_CODE_DISABLE_CLAUDE_MDS": "1",
    "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1",
    "CLAUDE_CODE_DISABLE_ORG_MEMORY": "1",
    "CLAUDE_CODE_DISABLE_BUNDLED_SKILLS": "1",
    "CLAUDE_CODE_DISABLE_POLICY_SKILLS": "1",
}


def claude_settings(builtin_plugins: Sequence[str]) -> dict[str, Any]:
    return {"autoMemoryEnabled": False, "disableAllHooks": True, "includeCoAuthoredBy": False,
            "enabledPlugins": {p: False for p in builtin_plugins}}


def claude_command(binary: Path, *, model: str, max_turns: int, builtin_tools: Sequence[str],
                   mcp_servers: Collection[str], mcp_config_path: Path, settings: Mapping[str, Any],
                   disallowed_tools: Sequence[str] = (), effort: str | None = None) -> list[str]:
    # --restricted: file tools confined to the workspace, no shell or web tools,
    # user/project settings files ignored (D-021). CLAUDE_ENV and the settings
    # turn off instruction files, memory, skills, hooks and plugins (D-013).
    argv = [str(binary), "-p", "--output-format", "stream-json", "--verbose",
            "--model", model, "--max-turns", str(max_turns),
            "--restricted", "--tools", ",".join(builtin_tools),
            "--strict-mcp-config", "--mcp-config", str(mcp_config_path),
            "--disable-slash-commands", "--no-session-persistence",
            "--settings", json.dumps(dict(settings), sort_keys=True)]
    allowed = [*builtin_tools, *(f"mcp__{s}" for s in sorted(mcp_servers))]
    if allowed:
        argv += ["--allowedTools", ",".join(allowed)]
    if disallowed_tools:
        argv += ["--disallowedTools", ",".join(disallowed_tools)]
    if effort:                  # reviewers and label checks only; experiment runs keep the CLI's default (D-065)
        argv += ["--effort", effort]
    return argv


def check_claude_init(init: Mapping[str, Any], *, builtin_tools: Collection[str], mcp_servers: Collection[str],
                      version: str, init_fields: Collection[str], builtin_agents: Sequence[str]) -> list[str]:
    """Clean-harness allowlist for Claude Code's init event (D-013).

    ``init_fields`` and ``builtin_agents`` are recorded for the pinned CLI
    version: an unknown field is a startup input nobody has reviewed.
    """
    v: list[str] = []
    unknown = set(init) - set(init_fields)
    if unknown:
        v.append(f"unreviewed init fields {sorted(unknown)}")
    tools = list(init.get("tools") or [])
    builtin = {t for t in tools if not t.startswith("mcp__")}
    if builtin != set(builtin_tools):
        v.append(f"built-in tools {sorted(builtin)} != declared {sorted(builtin_tools)}")
    for t in tools:
        if t.startswith("mcp__") and t.split("__")[1] not in set(mcp_servers):
            v.append(f"undeclared MCP tool {t}")
    if {"Agent", "Task"} & set(tools):
        v.append("subagent tool available")
    servers = {s.get("name"): s.get("status") for s in init.get("mcp_servers") or []}
    if set(servers) != set(mcp_servers):
        v.append(f"MCP servers {sorted(servers)} != declared {sorted(mcp_servers)}")
    for name, status in servers.items():
        if status != "connected":
            v.append(f"MCP server {name} not connected ({status})")
    for key in ("plugins", "skills", "slash_commands", "terminal_slash_commands", "memory_paths",
                "additional_directories"):
        if init.get(key):
            v.append(f"{key} not empty: {init.get(key)!r:.200}")
    if list(init.get("agents") or []) != list(builtin_agents):
        v.append(f"agents {init.get('agents')!r} != the pinned built-in agents")
    expected = {"apiKeySource": "none", "claude_code_version": version, "permissionMode": "default",
                "output_style": "default"}
    for key, want in expected.items():
        if init.get(key) != want:
            v.append(f"{key} = {init.get(key)!r}, expected {want!r}")
    return v


_CLAUDE_USAGE_KEYS = ("inputTokens", "cacheReadInputTokens", "cacheCreationInputTokens", "outputTokens")


def claude_usage(result: Mapping[str, Any] | None) -> Usage | None:
    """Normalize a ``result`` event (Anthropic semantics: input, cache-read and
    cache-write tokens are disjoint; thinking is part of output). Usage with a
    missing field is incomplete and returns None (unresolved), never zero."""
    model_usage = (result or {}).get("modelUsage")
    if not isinstance(model_usage, Mapping) or not model_usage:
        return None
    if not all(isinstance(mu, Mapping) and all(isinstance(mu.get(k), int) for k in _CLAUDE_USAGE_KEYS)
               for mu in model_usage.values()):
        return None
    tot = {k: sum(mu[k] for mu in model_usage.values()) for k in _CLAUDE_USAGE_KEYS}
    thinking = sum(int(mu.get("thinkingTokens", 0) or 0) for mu in model_usage.values())
    return Usage(input_tokens=tot["inputTokens"], cache_read_tokens=tot["cacheReadInputTokens"],
                 cache_write_tokens=tot["cacheCreationInputTokens"], output_tokens=tot["outputTokens"],
                 reasoning_tokens=min(thinking, tot["outputTokens"]),
                 raw={"modelUsage": dict(model_usage), "total_cost_usd_cli_estimate": result.get("total_cost_usd")})


@dataclass
class ClaudeStream:
    check_init: Callable[[Mapping[str, Any]], list[str]]
    token_cap: int | None = None          # the run's remaining token allowance
    init: dict | None = None
    result: dict | None = None
    models_seen: set[str] = field(default_factory=set)
    violations: list[str] = field(default_factory=list)
    _message_tokens: dict[str, int] = field(default_factory=dict)

    @property
    def streamed_tokens(self) -> int:
        return sum(self._message_tokens.values())

    def feed(self, line: bytes) -> str | None:
        ev = _json_line(line)
        if ev is None:
            return None
        kind = ev.get("type")
        if kind == "system" and ev.get("subtype") == "init" and self.init is None:
            self.init = ev
            self.violations = self.check_init(ev)
            if self.violations:
                return "isolation_violation: " + "; ".join(self.violations)
        elif kind == "assistant":
            msg = ev.get("message") or {}
            # "<synthetic>" marks messages the CLI writes itself (e.g. API errors).
            if msg.get("model") and msg["model"] != "<synthetic>":
                self.models_seen.add(msg["model"])
            u = msg.get("usage") or {}
            mid = msg.get("id") or ev.get("uuid") or str(len(self._message_tokens))
            self._message_tokens[mid] = sum(int(u.get(k, 0) or 0) for k in (
                "input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens", "output_tokens"))
            if self.token_cap is not None and self.streamed_tokens > self.token_cap:
                return f"token budget: {self.streamed_tokens} > {self.token_cap} remaining"
        elif kind == "result":
            self.result = ev
            self.models_seen |= set((ev.get("modelUsage") or {}).keys())
        return None

    def rate_limited(self) -> bool:
        r = self.result or {}
        text = json.dumps(r).lower()
        return r.get("api_error_status") == 429 or "rate limit" in text or "usage limit" in text

    def failed(self) -> bool:
        """The CLI reported an error. Reaching the turn limit is a normal stop."""
        r = self.result
        return r is None or (bool(r.get("is_error")) and r.get("subtype") != "error_max_turns")


# ---------------------------------------------------------------------------
# Codex CLI

# Startup context that would carry the operator's customizations is turned off
# (D-013; keys from the Codex 0.167.0 source): AGENTS.md discovery, the skills
# catalog (it lists ~/.codex/skills), bundled skills, and sub-agents with their
# multi-agent role prompt.
CODEX_CLEAN_CONFIG = {
    "project_doc_max_bytes": "0",
    "skills.include_instructions": "false",
    "skills.bundled.enabled": "false",
    "agents.enabled": "false",
    # Commands run as `sh -c`, not a login shell: the operator's profile is a
    # customization, and it lives in the denied home, where a login shell
    # fails before running anything (review S1-015).
    "allow_login_shell": "false",
    # No web access (D-032). Codex's default offers a hosted `web.run` tool, which the sandbox
    # does not cover; in calibration it fetched the fix commit's source. Claude has no web tools.
    "web_search": '"disabled"',
}

# Exec-stream items that are tool calls: the unit of the Codex turn bound (D-032).
CODEX_TOOL_ITEMS = ("command_execution", "file_change", "mcp_tool_call", "web_search")


def _toml_str(s: str) -> str:
    return json.dumps(str(s))


def codex_profile(workspace: Path, deny: Sequence[Path], writable: Sequence[Path] = ()) -> str:
    """Codex filesystem permission profile (TOML inline table): read the system,
    write the workspace, the private TMPDIR and WRITABLE, nothing in DENY. /tmp
    is shared with other processes, so it is denied too."""
    entries = {":root": "read", ":workspace_roots": "write", ":slash_tmp": "none", ":tmpdir": "write"}
    entries.update({str(p): "none" for p in deny})
    entries.update({str(p): "write" for p in (workspace, *writable)})   # specific paths win over denied parents
    return "{" + ", ".join(f"{_toml_str(k)}={_toml_str(v)}" for k, v in entries.items()) + "}"


def codex_command(binary: Path, *, model: str, reasoning_effort: str, disabled_features: Sequence[str],
                  workspace: Path, profile: str, mcp_servers: Mapping[str, Mapping[str, Any]],
                  disallowed_tools: Sequence[str] = ()) -> list[str]:
    argv = [str(binary), "exec", "--json", "--ignore-user-config", "--ignore-rules", "--skip-git-repo-check"]
    for feat in disabled_features:
        argv += ["--disable", feat]
    for key, value in CODEX_CLEAN_CONFIG.items():
        argv += ["-c", f"{key}={value}"]
    argv += ["-m", model, "-c", f"model_reasoning_effort={_toml_str(reasoning_effort)}",
             "-c", 'default_permissions="lwt_agent"', "-c", f"permissions.lwt_agent.filesystem={profile}"]
    for name in sorted(mcp_servers):
        spec = mcp_servers[name]
        # exec never asks for approval, so MCP tools must be approved up front;
        # Claude-style "mcp__server__tool" denials become the server's disabled_tools.
        denied = [t.split("__", 2)[2] for t in disallowed_tools if t.startswith(f"mcp__{name}__")]
        argv += ["-c", f"mcp_servers.{name}.command={_toml_str(spec['command'])}",
                 "-c", f"mcp_servers.{name}.args=[{', '.join(_toml_str(a) for a in spec.get('args', []))}]",
                 "-c", f'mcp_servers.{name}.default_tools_approval_mode="approve"']
        if denied:
            argv += ["-c", f"mcp_servers.{name}.disabled_tools=[{', '.join(_toml_str(t) for t in denied)}]"]
        if spec.get("env"):
            inner = ", ".join(f"{k}={_toml_str(v)}" for k, v in sorted(spec["env"].items()))
            argv += ["-c", f"mcp_servers.{name}.env={{{inner}}}"]
    return argv + ["-C", str(workspace), "-"]          # prompt on stdin


def codex_features_command(binary: Path, disabled_features: Sequence[str]) -> list[str]:
    argv = [str(binary), "features", "list"]
    for feat in disabled_features:
        argv += ["--disable", feat]
    return argv


def parse_codex_features(text: str) -> dict[str, bool]:
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[-1] in ("true", "false"):
            out[parts[0]] = parts[-1] == "true"
    return out


def check_codex_features(features: Mapping[str, bool], disabled_features: Collection[str],
                         expected_enabled: Collection[str] | None = None) -> list[str]:
    """Every disabled feature is off; the enabled set equals the pinned profile."""
    if not features:
        return ["could not read Codex feature list"]
    v = [f"Codex feature {f} is enabled" for f in sorted(set(disabled_features) | {"memories", "plugins", "hooks", "multi_agent"})
         if features.get(f, False)]
    if expected_enabled is not None:
        enabled = {f for f, on in features.items() if on}
        extra, missing = enabled - set(expected_enabled), set(expected_enabled) - enabled
        if extra or missing:
            v.append(f"Codex enabled features differ from pinned profile: +{sorted(extra)} -{sorted(missing)}")
    return v


_CODEX_USAGE_KEYS = ("input_tokens", "cached_input_tokens", "output_tokens")


def codex_usage(turn_usages: Sequence[Mapping[str, Any]]) -> Usage | None:
    """Normalize ``turn.completed`` usage (OpenAI semantics: cached is part of
    input, reasoning part of output; cache_write semantics unverified, D-016).
    A turn with a missing field makes the usage incomplete: None, never zero."""
    if not turn_usages or not all(isinstance(u.get(k), int) for u in turn_usages for k in _CODEX_USAGE_KEYS):
        return None
    s = {k: sum(int(u.get(k, 0) or 0) for u in turn_usages) for k in
         ("input_tokens", "cached_input_tokens", "cache_write_input_tokens", "output_tokens", "reasoning_output_tokens")}
    uncached = s["input_tokens"] - s["cached_input_tokens"]
    if uncached - s["cache_write_input_tokens"] >= 0:
        uncached -= s["cache_write_input_tokens"]
    return Usage(input_tokens=max(uncached, 0), cache_read_tokens=s["cached_input_tokens"],
                 cache_write_tokens=s["cache_write_input_tokens"], output_tokens=s["output_tokens"],
                 reasoning_tokens=min(s["reasoning_output_tokens"], s["output_tokens"]), raw={"turns": list(turn_usages)})


@dataclass
class CodexStream:
    """Codex has no turn limit of its own: the window stops after MAX_TURNS tool calls, which matches
    Claude's --max-turns when each model step makes one call (D-032). Any web search is a violation."""
    max_turns: int | None = None
    thread_id: str | None = None
    turn_usages: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    agent_messages: list[str] = field(default_factory=list)
    tool_calls: int = 0
    violations: list[str] = field(default_factory=list)

    def feed(self, line: bytes) -> str | None:
        ev = _json_line(line)
        if ev is None:
            return None
        kind, item = ev.get("type"), ev.get("item") or {}
        if kind == "thread.started":
            self.thread_id = ev.get("thread_id")
        elif kind == "turn.completed" and isinstance(ev.get("usage"), Mapping):
            self.turn_usages.append(dict(ev["usage"]))
        elif kind in ("turn.failed", "error"):
            self.errors.append(json.dumps(ev)[:500])
        elif kind in ("item.started", "item.completed") and item.get("type") == "web_search":
            self.violations.append("web search used")
            return "isolation_violation: web search used"
        elif kind == "item.completed":
            if item.get("type") == "agent_message" and item.get("text"):
                self.agent_messages.append(item["text"])
            elif item.get("type") in CODEX_TOOL_ITEMS:
                self.tool_calls += 1
                if self.max_turns is not None and self.tool_calls >= self.max_turns:
                    return f"turn limit: {self.tool_calls} tool calls"
        return None

    def rate_limited(self) -> bool:
        text = " ".join(self.errors).lower()
        return "rate limit" in text or "usage limit" in text or "429" in text


def codex_rollout(thread_id: str | None, codex_home: Path | None = None) -> Path | None:
    """This session's rollout file, where Codex records models and startup context."""
    if not thread_id:
        return None
    found = sorted((codex_home or Path.home() / ".codex").glob(f"sessions/**/rollout-*{thread_id}.jsonl"))
    return found[0] if len(found) == 1 else None


def codex_rollout_usage(rollout: Path) -> Usage | None:
    """The session's cumulative usage from its last token_count event, for a window stopped before
    Codex reported its turn usage (a turn-limit stop)."""
    total = None
    for line in rollout.read_text(errors="replace").splitlines():
        payload = (_json_line(line.encode()) or {}).get("payload") or {}
        if payload.get("type") == "token_count" and isinstance((payload.get("info") or {}).get("total_token_usage"), Mapping):
            total = dict(payload["info"]["total_token_usage"])
    return codex_usage([total]) if total else None


def codex_session_evidence(rollout: Path, allowed_context: Collection[str]) -> tuple[set[str], list[str]]:
    """Served models (turn_context) and startup-context violations of one rollout.

    Every developer or user context block Codex adds before the prompt must
    open with a header in ALLOWED_CONTEXT (D-013): skills, AGENTS.md,
    plugin or multi-agent blocks are violations. So is a web tool among the
    tools offered to the model (D-032).
    """
    models: set[str] = set()
    violations: list[str] = []
    for line in rollout.read_text(errors="replace").splitlines():
        ev = _json_line(line.encode())
        if not ev:
            continue
        payload = ev.get("payload") or {}
        if ev.get("type") == "turn_context" and isinstance(payload.get("model"), str):
            models.add(payload["model"])
        elif ev.get("type") == "response_item" and payload.get("type") == "additional_tools":
            if "web__run" in json.dumps(payload):
                violations.append("web tool offered to the agent")
        elif (ev.get("type") == "response_item" and payload.get("type") == "message"
              and payload.get("role") in ("developer", "user")):
            for c in payload.get("content") or []:
                head = (c.get("text") or "").lstrip().split("\n", 1)[0][:80]
                if head and not any(head.startswith(a) for a in allowed_context):
                    violations.append(f"unreviewed Codex context block: {head!r}")
    return models, violations


# ---------------------------------------------------------------------------
# Orchestration

@dataclass(frozen=True)
class AgentRequest:
    harness: str                          # "claude-code" | "codex"
    model: str
    prompt: str
    run_id: str
    workspace: Path                       # under runs/<run_id>/, outside the repository
    stage: str
    role: str = "experiment"
    task_id: str | None = None
    condition: str | None = None
    builtin_tools: tuple[str, ...] = ()   # Claude only
    mcp_servers: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    disallowed_tools: tuple[str, ...] = ()  # "mcp__server__tool" names, for both CLIs
    extra_writable: tuple[Path, ...] = ()  # Codex: extra paths the agent's commands may write
    max_turns: int = 50
    timeout_s: float = 3600.0
    reasoning_effort: str = "medium"      # Codex only
    claude_effort: str | None = None      # Claude Code's --effort; None keeps the CLI's default (every experiment run)


@dataclass
class AgentResult:
    invocation_id: str
    returncode: int | None
    timed_out: bool
    stopped_by: str | None
    violations: list[str]
    usage: Usage | None
    models_seen: set[str]
    error_kind: ErrorKind | None
    events_path: Path
    stderr_path: Path
    duration_s: float
    final_text: str = ""
    receipt_error: str | None = None  # why it could not be saved with the invocation (`save_result`); None: saved


def codex_deny_paths(paths: LwtPaths) -> list[Path]:
    """What a Codex agent must not read (review S1-001): the operator's home
    (repository, CLI state and session histories) and all shared project state
    (runs, data, caches, reviews, ledger, secrets). Only the pinned tools and
    the Python environment stay readable."""
    shared = sorted(p for p in paths.data.iterdir() if p.name not in ("tools", "venv")) if paths.data.exists() else []
    deny = [Path.home(), paths.repo, *shared]
    # A path inside another denied path is redundant, and the sandbox cannot mount it.
    return [p for p in deny if not any(p != q and p.is_relative_to(q) for q in deny)]


def authorized_models(harness: str, *, probe: bool = False) -> set[str]:
    """Models configured for a harness (configs/project.yaml, D-022); anything else is refused.

    Availability probes (`scripts/model_probe.py`, one-line calls) may also use
    the harness's `probe_candidates` (D-038).
    """
    roles = load_project_config()["models"]["claude_code" if harness == "claude-code" else "codex"]
    models = {m for m in roles.values() if isinstance(m, str)}
    return models | set(roles.get("probe_candidates") or ()) if probe else models


def error_kind_of(*, violations: Sequence[str], rate_limited: bool, timed_out: bool, over_budget: bool,
                  cli_failed: bool) -> ErrorKind | None:
    """Isolation violation, then rate limit, then budget (harness-unit limits, D-003), then CLI failure."""
    if violations:
        return ErrorKind.ISOLATION_VIOLATION
    if rate_limited:
        return ErrorKind.RATE_LIMITED
    if timed_out or over_budget:
        return ErrorKind.BUDGET
    return ErrorKind.HARNESS if cli_failed else None


RESULT_FILE = "result.json"           # an invocation's AgentResult, in its folder (`save_result`)


def save_result(r: AgentResult, path: Path) -> None:
    """R, the harness's terminal classification of a window (clean, or why not: a timeout, a budget, a rate limit, a
    CLI failure, an isolation violation) with its usage, as JSON at PATH. run_agent writes it into the invocation's
    folder before the ledger settles the usage, so a caller stopped in between can read how the window ended
    (`load_result`; review S6-LB-018). If that write fails, run_agent still returns R, with the reason in its
    `receipt_error` (S6-LB-020)."""
    u = r.usage
    tmp = path.with_name(path.name + ".tmp")     # whole or not at all: a stop mid-write leaves no result (S6-PL-012)
    tmp.write_text(json.dumps({
        "invocation_id": r.invocation_id, "returncode": r.returncode, "timed_out": r.timed_out,
        "stopped_by": r.stopped_by, "violations": r.violations,
        "usage": u and {"input_tokens": u.input_tokens, "cache_read_tokens": u.cache_read_tokens,
                        "cache_write_tokens": u.cache_write_tokens, "output_tokens": u.output_tokens,
                        "reasoning_tokens": u.reasoning_tokens, "raw": u.raw},
        "models_seen": sorted(r.models_seen), "error_kind": r.error_kind and r.error_kind.value,
        "events_path": str(r.events_path), "stderr_path": str(r.stderr_path), "duration_s": r.duration_s,
        "final_text": r.final_text}, indent=2) + "\n")
    tmp.replace(path)


def load_result(path: Path) -> AgentResult:
    """The AgentResult `save_result` wrote at PATH."""
    d = json.loads(path.read_text())
    return AgentResult(invocation_id=d["invocation_id"], returncode=d["returncode"], timed_out=d["timed_out"],
                       stopped_by=d["stopped_by"], violations=d["violations"],
                       usage=d["usage"] and Usage(**d["usage"]), models_seen=set(d["models_seen"]),
                       error_kind=d["error_kind"] and ErrorKind(d["error_kind"]), events_path=Path(d["events_path"]),
                       stderr_path=Path(d["stderr_path"]), duration_s=d["duration_s"], final_text=d["final_text"])


def run_agent(req: AgentRequest, *, paths: LwtPaths, ledger: Ledger, caps: Caps,
              pins: Mapping[str, CliPin] | None = None) -> AgentResult:
    if STOP.is_set():          # the operator's stop: no window, and no ledger row for one (review S5-008)
        raise Stopped(f"stopped before window {req.role}")
    pins = pins or load_cli_pins(paths)
    if req.harness not in pins:
        raise HarnessError(f"unknown harness {req.harness!r}")
    if req.model not in authorized_models(req.harness, probe=req.role == "probe"):
        raise HarnessError(f"model {req.model!r} is not configured for {req.harness} (D-022)")
    pin = pins[req.harness]
    pin.verify()
    run_dir = (paths.runs / req.run_id).resolve()
    workspace = req.workspace.resolve()
    if not workspace.is_relative_to(run_dir):
        raise HarnessError(f"workspace {workspace} is outside {run_dir}", ErrorKind.ISOLATION_VIOLATION)

    inv_dir = run_dir / "invocations" / uuid.uuid4().hex[:12]
    inv_dir.mkdir(parents=True)
    (inv_dir / "prompt.txt").write_text(req.prompt)          # the exact prompt sent (review S4-006)
    events_path, stderr_path = inv_dir / "events.jsonl", inv_dir / "stderr.log"
    remaining = None if caps.max_tokens_per_run is None else caps.max_tokens_per_run - ledger.run_tokens(req.run_id)
    invocation_id = ledger.begin(run_id=req.run_id, stage=req.stage, provider=pin.provider, harness=pin.name,
                                 harness_version=pin.version, channel=BillingChannel.SUBSCRIPTION, role=req.role,
                                 requested_model=req.model, caps=caps, task_id=req.task_id, condition=req.condition)
    usage: Usage | None = None
    models: set[str] = set()
    violations: list[str] = []
    rate_limited = cli_failed = False
    final_text = ""
    res = ProcResult(None, False, None, 0.0)
    started = False   # set just before the model-backed command launches
    try:
        if req.harness == "claude-code":
            mcp_cfg = inv_dir / "mcp.json"
            mcp_cfg.write_text(json.dumps({"mcpServers": dict(req.mcp_servers)}, indent=2))

            def check_init(init: Mapping[str, Any]) -> list[str]:
                return check_claude_init(init, builtin_tools=req.builtin_tools, mcp_servers=list(req.mcp_servers),
                                         version=pin.version, init_fields=pin.extra["init_fields"],
                                         builtin_agents=pin.extra["builtin_agents"])

            stream = ClaudeStream(check_init=check_init, token_cap=remaining)
            cmd = claude_command(pin.binary, model=req.model, max_turns=req.max_turns, builtin_tools=req.builtin_tools,
                                 mcp_servers=list(req.mcp_servers), mcp_config_path=mcp_cfg,
                                 settings=claude_settings(pin.extra.get("builtin_plugins", ())),
                                 disallowed_tools=req.disallowed_tools, effort=req.claude_effort)
            started = True
            res = run_process(cmd, cwd=workspace, env={**_base_env(), **CLAUDE_ENV}, timeout_s=req.timeout_s,
                              stdout_path=events_path, stderr_path=stderr_path, stdin_data=req.prompt.encode(),
                              on_stdout_line=stream.feed)
            violations = list(stream.violations)
            usage = claude_usage(stream.result)
            models = set(stream.models_seen)
            final_text = str((stream.result or {}).get("result") or "")
            if stream.init is None and not res.timed_out:
                violations.append("no init event: clean-harness check could not run")
            rate_limited, cli_failed = stream.rate_limited(), stream.failed()
        else:
            disabled = tuple(pin.extra.get("disabled_features", ()))
            # The feature report must use the same configuration as exec, which
            # ignores the user's config.toml: an empty CODEX_HOME (review S1-012).
            empty_home = inv_dir / "codex-home-features"
            empty_home.mkdir()
            feat = run_process(codex_features_command(pin.binary, disabled), cwd=workspace,
                               env={**_base_env(), "CODEX_HOME": str(empty_home)}, timeout_s=60,
                               stdout_path=inv_dir / "features.txt", stderr_path=inv_dir / "features.stderr.log")
            violations = check_codex_features(parse_codex_features((inv_dir / "features.txt").read_text()),
                                              disabled, pin.extra.get("expected_enabled_features"))
            if feat.returncode != 0:
                violations.append(f"codex features list failed (rc={feat.returncode})")
            if not violations:
                tmp = inv_dir / "tmp"
                tmp.mkdir()
                stream = CodexStream(max_turns=req.max_turns)
                cmd = codex_command(pin.binary, model=req.model, reasoning_effort=req.reasoning_effort,
                                    disabled_features=disabled, workspace=workspace,
                                    profile=codex_profile(workspace, codex_deny_paths(paths), (*req.extra_writable, tmp)),
                                    mcp_servers=req.mcp_servers, disallowed_tools=req.disallowed_tools)
                started = True
                res = run_process(cmd, cwd=workspace, env={**_base_env(), "TMPDIR": str(tmp)}, timeout_s=req.timeout_s,
                                  stdout_path=events_path, stderr_path=stderr_path, stdin_data=req.prompt.encode(),
                                  on_stdout_line=stream.feed)
                usage = codex_usage(stream.turn_usages)
                final_text = stream.agent_messages[-1] if stream.agent_messages else ""
                violations += stream.violations
                rollout = codex_rollout(stream.thread_id)
                if rollout is None:
                    violations.append("Codex rollout not found: served model and startup context unverified")
                else:
                    shutil.copy2(rollout, inv_dir / "rollout.jsonl")   # evidence kept with the run
                    task_head = req.prompt.lstrip().split("\n", 1)[0][:80]
                    models, context_violations = codex_session_evidence(
                        rollout, [*pin.extra["allowed_context"], task_head])
                    violations += context_violations
                    if usage is None:                   # stopped mid-turn: the rollout still has the usage
                        usage = codex_rollout_usage(rollout)
                # Reaching the turn limit is a normal stop, as for Claude.
                turn_limited = (res.stopped_by or "").startswith("turn limit")
                rate_limited = stream.rate_limited()
                cli_failed = (bool(stream.errors) or res.returncode != 0) and not turn_limited
        if usage is not None and not models:
            violations.append("usage without served-model evidence")
        if models and models != {req.model}:
            violations.append(f"served models {sorted(models)} != requested {req.model}")
        stopped_by = res.stopped_by
        over_budget = (stopped_by or "").startswith("token budget")
        if not over_budget and remaining is not None and usage is not None and usage.total_tokens > remaining:
            # Codex reports usage once per exec, so an overrun shows only afterwards. It outranks the
            # turn-limit stop that may have ended the window (review S2-005).
            over_budget = True
            stopped_by = f"token budget: {usage.total_tokens} > {remaining} remaining (overshoot)" + (
                f"; {stopped_by}" if stopped_by else "")
        if res.timed_out:
            stopped_by = stopped_by or f"timeout after {req.timeout_s:.0f} s"
        error_kind = error_kind_of(violations=violations, rate_limited=rate_limited, timed_out=res.timed_out,
                                   over_budget=over_budget, cli_failed=cli_failed)
        result = AgentResult(invocation_id=invocation_id, returncode=res.returncode, timed_out=res.timed_out,
                             stopped_by=stopped_by or ("isolation_violation: " + "; ".join(violations)
                                                       if violations and not started else None),
                             violations=violations, usage=usage, models_seen=models, error_kind=error_kind,
                             events_path=events_path, stderr_path=stderr_path, duration_s=res.duration_s,
                             final_text=final_text)
        try:                  # how the window ended, saved before its usage is settled (S6-LB-018)
            save_result(result, inv_dir / RESULT_FILE)
        except OSError as e:  # a full disk, say: the caller still gets the result, and the reason (S6-LB-020)
            result.receipt_error = f"{type(e).__name__}: {e}"
    finally:
        stop_strays(workspace)   # e.g. a hung Codex sandbox command, which runs outside our process group
        if not started:   # no model call happened, so usage is known to be zero
            ledger.settle(invocation_id, Usage(0, 0, 0, 0), returned_model=None, note="cli not started")
        else:             # missing usage stays unresolved
            ledger.settle(invocation_id, usage, returned_model=",".join(sorted(models)) or None,
                          note=None if usage else "usage missing")
    return result
