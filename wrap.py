"""
wrap.py — Sandbox any Claude Code (or other CLI) invocation inside a
rootless Podman container.

Designed for agentic workflows where you want the agent network-accessible
but filesystem-isolated: only the directories you explicitly mount are
visible inside the container, host Python environments cannot bleed in,
and every spawned process runs without elevated capabilities.

USAGE — programmatic:

    from wrap import container_wrap, ContainerConfig
    from pathlib import Path
    import subprocess, os

    cfg = ContainerConfig(
        image="localhost/my-agent:latest",
        mounts=[(Path("/my/project"), True), (Path("/tmp"), True)],
        work_dir="/my/project",
        pass_env=["ANTHROPIC_API_KEY", "HTTPS_PROXY"],
    )

    cmd = container_wrap(
        ["claude", "--print", prompt],
        env=dict(os.environ),
        config=cfg,
    )
    subprocess.run(cmd)

USAGE — env-var driven (no code changes):

    export AGENT_CONTAINER_MODE=1
    export AGENT_IMAGE=localhost/my-agent:latest
    # then your existing subprocess.run(cmd) call goes through the container

ACTIVATION:
    Wrapping is a no-op unless BOTH conditions are true:
      1. AGENT_CONTAINER_MODE=1  is set in the environment
      2. `podman` is on PATH

    When either condition is absent the original cmd list is returned unchanged,
    so you can deploy the same code in containerised and non-containerised
    environments without branching.
"""

from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence


# ── Environment variable names ────────────────────────────────────────────────

CONTAINER_MODE_VAR = "AGENT_CONTAINER_MODE"   # set to "1" to enable
AGENT_IMAGE_VAR    = "AGENT_IMAGE"             # image to run (only when image not set in code)

_DEFAULT_IMAGE = "localhost/agent:latest"     # ContainerConfig.image default sentinel

# A loopback host in a proxy URL (appearing right after "://" or "@") gets
# rewritten so the container can reach a proxy bound to the host's loopback.
# Anchored to the URL authority so an unrelated "127.0.0.1" in a path/query is
# left alone.
_LOOPBACK_RE = re.compile(r'(?:(?<=://)|(?<=@))(?:127\.0\.0\.1|localhost|\[::1\])')


# ── Configuration ─────────────────────────────────────────────────────────────

@dataclass
class ContainerConfig:
    """All settings for a containerised agent invocation.

    Constructor defaults favor a working setup, not a locked-down one.  For
    untrusted or sandboxed runs, harden per the field notes below: mount the
    Claude home read-only, stop forwarding the API key, set resource ceilings,
    and restrict the network.  Override per-invocation or subclass for a
    project-specific default.
    """

    # OCI image to run.  When left at this default, the AGENT_IMAGE env var (if
    # set) fills it in; an image set explicitly here always wins over AGENT_IMAGE.
    image: str = _DEFAULT_IMAGE

    # Directories to bind-mount as (host_path, read_write).
    # Paths are mounted at their EXACT host locations inside the container so
    # that absolute path references in agent scripts resolve without modification.
    # Missing directories are created automatically before mounting.
    mounts: list[tuple[Path | str, bool]] = field(default_factory=list)

    # When True, bind-mount ~/.claude/ and ~/.claude.json into the container
    # so Claude Code can access conversation history (--resume) and auth tokens.
    #
    # SECURITY NOTE: these paths contain the user's auth tokens and global CLI
    # config.  Mounting them gives any code the agent runs inside the container
    # read (and, by default, write) access to those credentials.  The container
    # bounds the blast radius of accidents and supply-chain breakage, but it does
    # NOT hide credentials you deliberately hand the agent.  For a sandboxed or
    # untrusted run, prefer a dedicated throwaway config home (point Claude Code
    # at it via CLAUDE_CONFIG_DIR) rather than your personal ~/.claude.
    mount_claude_home: bool = True

    # Mount ~/.claude and ~/.claude.json READ-ONLY.  The agent can still
    # authenticate and read history, but cannot tamper with global CLI config or
    # persist backdoor settings back to the host.  Trade-off: Claude Code can no
    # longer write session/history updates back to the host config, so --resume
    # across runs and some bookkeeping will not persist.  Off by default to
    # preserve the normal read-write workflow.
    claude_home_readonly: bool = False

    # Forward ANTHROPIC_API_KEY into the container.  Set False when the agent
    # authenticates via the OAuth tokens already in ~/.claude.json, or when auth
    # is injected by a proxy — so a plaintext API key is never placed in the
    # container's process environment (where injected/compromised code can read
    # and exfiltrate it).
    forward_api_key: bool = True

    # Environment variables forwarded from the host env dict into the container.
    # Values for vars listed in rewrite_localhost_vars are rewritten before
    # passing (127.0.0.1 → host.containers.internal).
    pass_env: list[str] = field(default_factory=lambda: [
        "ANTHROPIC_API_KEY",
        "HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy",
        "ALL_PROXY", "all_proxy",
        "NO_PROXY", "no_proxy",
    ])

    # Additional env vars to SET explicitly inside the container.
    # Values here are passed verbatim (no localhost rewriting).
    extra_env: dict[str, str] = field(default_factory=dict)

    # URL-valued env vars whose 127.0.0.1 references should be rewritten to
    # host.containers.internal so the container can reach host-side services
    # (proxy servers, local APIs, etc.).
    rewrite_localhost_vars: list[str] = field(default_factory=lambda: [
        "HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy",
        "ALL_PROXY", "all_proxy",
    ])

    # Working directory inside the container.  If None, Podman uses the image
    # default (usually /workspace or /).  Set to your project root so that
    # relative paths and .claude/settings.json are found correctly.
    work_dir: str | None = None

    # Prefix for the generated container name.  A random hex suffix is appended
    # to prevent name collisions when multiple agents run concurrently.
    name_prefix: str = "agent"

    # Linux capabilities to ADD on top of the dropped-all baseline.
    # NET_RAW is needed for nmap/ping raw-socket operations; omit it if your
    # agent does not run network scanning tools.
    cap_add: list[str] = field(default_factory=lambda: ["NET_RAW"])

    # Network mode passed to `podman run --network`.  None → Podman default
    # (rootless slirp4netns, full outbound access).  Set "none" for an offline
    # run where the agent must not reach the network at all.
    network: str | None = None

    # Resource ceilings — bound the blast radius of a runaway or compromised
    # agent so it can't exhaust host resources (rootless containers share the
    # host kernel).  All opt-in; None → no limit.  For high-concurrency scanning
    # (ffuf -t, etc.) threads count toward pids_limit, so size it above your peak
    # tool concurrency.
    pids_limit: int | None = None         # max processes/threads — stops fork bombs
    memory: str | None = None             # hard memory cap, e.g. "4g"
    cpus: str | None = None               # CPU quota, e.g. "2"

    # SELinux relabeling applied to every bind mount.  WARNING: "z" and "Z" make
    # Podman relabel the host source path's SELinux context IN PLACE — fine for
    # scratch/project dirs, risky on sensitive or system paths shared with other
    # services.
    #   "z" — shared label (default; multiple containers can share the mount)
    #   "Z" — private label (this container only; safer, breaks sharing)
    #   ""  — no relabel (non-SELinux hosts, or to avoid mutating host labels)
    selinux_relabel: str = "z"


# ── Core wrapper ──────────────────────────────────────────────────────────────

def container_wrap(
    cmd: Sequence[str],
    env: dict[str, str] | None = None,
    config: ContainerConfig | None = None,
) -> list[str]:
    """Return *cmd* wrapped in a `podman run --rm` invocation, or *cmd* unchanged.

    Parameters
    ----------
    cmd:
        The command list to (optionally) wrap.  cmd[0] may be an absolute host
        path — it will be reduced to its basename inside the container so the
        container's PATH resolves the binary correctly.
    env:
        The environment dict used when launching the container process, and the
        single source of truth for which variables are forwarded inside.  If
        omitted, a copy of os.environ is used.  When provided, ONLY variables
        present in this dict are forwarded — wrap.py does not fall back to the
        host os.environ — so a scrubbed env reliably keeps secrets out of the
        container.  The dict is not modified in place.
    config:
        ContainerConfig instance.  If omitted, defaults are used.  The
        AGENT_IMAGE env var fills in config.image only when it was left at the
        default; an explicitly set config.image always wins.

    Returns
    -------
    list[str]
        A `podman run --rm …` command list when container mode is active,
        or the original *cmd* list when it is not.  Pass it to subprocess in
        list form (never shell=True / " ".join): the list is shell-safe by
        construction, a joined string is not.
    """
    if env is None:
        env = dict(os.environ)
    if config is None:
        config = ContainerConfig()

    # AGENT_IMAGE fills in the image ONLY when the caller didn't set one in code.
    # An explicit config.image always wins, so a hardcoded, trusted image can't be
    # silently redirected by the environment to one an attacker chose — which
    # would otherwise come up with the mounted credentials already attached.
    if AGENT_IMAGE_VAR in env and config.image == _DEFAULT_IMAGE:
        config = ContainerConfig(**{**config.__dict__, "image": env[AGENT_IMAGE_VAR]})

    # No-op when container mode is off or podman is not available
    if env.get(CONTAINER_MODE_VAR, "").strip() != "1":
        return list(cmd)

    podman = shutil.which("podman")
    if not podman:
        return list(cmd)

    # Ensure XDG_RUNTIME_DIR is set.  When the host process was started from a
    # stripped environment (su without -, screen, cron) XDG_RUNTIME_DIR may be
    # absent or point to /run/user/0, causing podman to fail with "permission
    # denied" even though the user's runtime socket exists at /run/user/<uid>.
    uid = os.getuid()
    if not env.get("XDG_RUNTIME_DIR"):
        env = {**env, "XDG_RUNTIME_DIR": f"/run/user/{uid}"}

    # Unique name prevents --replace from killing a sibling agent that happens
    # to share the same pid (possible when multiple agents start concurrently).
    cname = f"{config.name_prefix}-{os.getpid()}-{os.urandom(4).hex()}"

    def _rewrite(val: str) -> str:
        """Rewrite a loopback proxy host (127.0.0.1 / localhost / [::1], when it
        appears as the URL authority after '://' or '@') → host.containers.internal
        so the container can reach a proxy bound to the host's loopback."""
        return _LOOPBACK_RE.sub("host.containers.internal", val) if val else val

    def _mount_opts(rw: bool) -> str:
        """Bind-mount option string: ro flag (if any) plus the SELinux relabel."""
        parts = [] if rw else ["ro"]
        if config.selinux_relabel:
            parts.append(config.selinux_relabel)
        return ",".join(parts)

    def _mount(host_path: Path, rw: bool) -> list[str]:
        opts = _mount_opts(rw)
        spec = f"{host_path}:{host_path}:{opts}" if opts else f"{host_path}:{host_path}"
        return ["-v", spec]

    prefix: list[str] = [
        podman, "run", "--rm",
        "--name",         cname,
        "--replace",                    # remove any stale container with the same name
        "--interactive",                # keep stdin open (required for `claude --print`)
        "--userns=keep-id",             # container UID == host UID → no ownership mismatch on mounts
        "--security-opt", "no-new-privileges",
        "--cap-drop",     "ALL",
    ]

    for cap in config.cap_add:
        prefix += ["--cap-add", cap]

    # ── Network + resource ceilings ──────────────────────────────────────────
    # Bound the blast radius of a runaway or compromised agent.  All opt-in: when
    # unset, Podman's defaults apply (full outbound network, no resource limit).
    if config.network:
        prefix += ["--network", config.network]
    if config.pids_limit is not None:
        prefix += ["--pids-limit", str(config.pids_limit)]
    if config.memory:
        prefix += ["--memory", str(config.memory)]
    if config.cpus:
        prefix += ["--cpus", str(config.cpus)]

    # Prevent the host's active Python virtualenv (and loader hijacks via
    # LD_PRELOAD/LD_LIBRARY_PATH) from bleeding into the container.  The project
    # directory is fully mounted so .venv is visible, but it must not be
    # activated automatically.
    for var in ("VIRTUAL_ENV", "PYTHONPATH", "PYTHONHOME", "LD_PRELOAD", "LD_LIBRARY_PATH"):
        prefix += ["--unsetenv", var]

    # Keep the host HOME so that ~/.claude/ resolves to the same path inside
    # the container as outside — no path translation needed for conversation IDs.
    prefix += ["-e", f"HOME={Path.home()}"]

    # ── Bind mounts ──────────────────────────────────────────────────────────
    for hp, rw in config.mounts:
        hp = Path(hp)
        hp.mkdir(parents=True, exist_ok=True)
        prefix += _mount(hp, rw)

    # ~/.claude/ — conversation history and per-project settings
    if config.mount_claude_home:
        claude_rw = not config.claude_home_readonly

        claude_dir = Path.home() / ".claude"
        claude_dir.mkdir(parents=True, exist_ok=True)
        prefix += _mount(claude_dir, claude_rw)

        # ~/.claude.json — auth tokens and global CLI config
        claude_json = Path.home() / ".claude.json"
        if claude_json.exists():
            prefix += _mount(claude_json, claude_rw)

    # ── Environment variable forwarding ──────────────────────────────────────
    for key in config.pass_env:
        if key == "ANTHROPIC_API_KEY" and not config.forward_api_key:
            continue
        # `env` is authoritative — no os.environ fallback — so a caller can keep a
        # secret out of the container by omitting it from the env dict it passes.
        val = env.get(key, "")
        if not val:
            continue
        if key in config.rewrite_localhost_vars:
            val = _rewrite(val)
        prefix += ["-e", f"{key}={val}"]

    for key, val in config.extra_env.items():
        prefix += ["-e", f"{key}={val}"]

    # ── Working directory ─────────────────────────────────────────────────────
    if config.work_dir:
        prefix += ["-w", config.work_dir]

    prefix.append(config.image)

    # If cmd[0] is an absolute host path, reduce to the bare name so the
    # container's PATH (not the host's) resolves the binary.
    # e.g. /home/user/.nvm/versions/node/v20.0.0/bin/claude → claude
    container_cmd = list(cmd)
    if container_cmd and os.path.isabs(container_cmd[0]):
        container_cmd[0] = Path(container_cmd[0]).name

    return prefix + container_cmd


# ── CLI helper ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys, json

    if len(sys.argv) < 2:
        print("Usage: python3 wrap.py <cmd> [args...]")
        print("       Prints the wrapped command as JSON when AGENT_CONTAINER_MODE=1")
        sys.exit(1)

    result = container_wrap(sys.argv[1:])
    print(json.dumps(result, indent=2))
