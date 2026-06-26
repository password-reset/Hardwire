#!/usr/bin/env python3
"""
test_wrap.py — unit tests for the container wrapper (wrap.py).

These tests do NOT require podman.  container_wrap() only consults podman via
shutil.which(), so the command-construction path is tested by patching that
lookup.  The real `podman run` round-trip is covered separately by the gated
smoke test in run_tests.sh.

Run:
    python3 -m unittest tests.test_wrap
    python3 tests/test_wrap.py
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

import wrap  # noqa: E402


def cfg(**kw):
    """A ContainerConfig that never touches $HOME during construction tests."""
    kw.setdefault("mount_claude_home", False)
    return wrap.ContainerConfig(**kw)


class WrapNoOp(unittest.TestCase):
    def test_unchanged_when_mode_off(self):
        cmd = ["claude", "-p", "--", "do the thing"]
        out = wrap.container_wrap(cmd, env={}, config=cfg())
        self.assertEqual(out, cmd)

    def test_unchanged_when_podman_missing(self):
        cmd = ["claude", "-p", "x"]
        with mock.patch.object(wrap.shutil, "which", return_value=None):
            out = wrap.container_wrap(cmd, env={"AGENT_CONTAINER_MODE": "1"}, config=cfg())
        self.assertEqual(out, cmd)


class WrapConstruction(unittest.TestCase):
    def setUp(self):
        self.podman = mock.patch.object(wrap.shutil, "which", return_value="/usr/bin/podman")
        self.podman.start()
        self.addCleanup(self.podman.stop)
        self.tmp = tempfile.mkdtemp()

    def wrap(self, cmd, env=None, config=None):
        env = {"AGENT_CONTAINER_MODE": "1", "XDG_RUNTIME_DIR": "/run/user/1000", **(env or {})}
        return wrap.container_wrap(cmd, env=env, config=config or cfg(image="localhost/agent:latest"))

    def test_emits_podman_run(self):
        out = self.wrap(["claude", "-p", "x"])
        self.assertEqual(out[0], "/usr/bin/podman")
        self.assertIn("run", out)
        self.assertIn("--rm", out)

    def test_security_posture_flags_present(self):
        out = self.wrap(["claude", "-p", "x"])
        joined = " ".join(out)
        self.assertIn("--userns=keep-id", out)
        self.assertIn("no-new-privileges", joined)
        self.assertIn("--cap-drop", out)
        self.assertIn("ALL", out)

    def test_unsets_host_venv(self):
        out = self.wrap(["claude", "-p", "x"])
        for var in ("VIRTUAL_ENV", "PYTHONPATH", "PYTHONHOME"):
            self.assertIn(var, out, f"{var} should be passed to --unsetenv")

    def test_image_is_last_before_command(self):
        out = self.wrap(["claude", "-p", "hello"])
        self.assertIn("localhost/agent:latest", out)
        idx = out.index("localhost/agent:latest")
        self.assertEqual(out[idx + 1:], ["claude", "-p", "hello"])

    def test_agent_image_env_overrides(self):
        out = self.wrap(["claude"], env={"AGENT_IMAGE": "localhost/custom:v2"})
        self.assertIn("localhost/custom:v2", out)
        self.assertNotIn("localhost/agent:latest", out)

    def test_absolute_binary_reduced_to_basename(self):
        out = self.wrap(["/home/u/.nvm/versions/node/v20/bin/claude", "-p", "x"])
        # The container command (after the image) should use the bare name.
        idx = out.index("localhost/agent:latest")
        self.assertEqual(out[idx + 1], "claude")

    def test_mounts_bind_with_selinux_label(self):
        rw = Path(self.tmp) / "rw"
        ro = Path(self.tmp) / "ro"
        c = cfg(image="localhost/agent:latest", mounts=[(rw, True), (ro, False)])
        out = self.wrap(["claude"], config=c)
        self.assertIn(f"{rw}:{rw}:z", out)
        self.assertIn(f"{ro}:{ro}:ro,z", out)

    def test_localhost_rewritten_for_proxy(self):
        c = cfg(image="localhost/agent:latest")
        out = self.wrap(["claude"], env={"HTTPS_PROXY": "http://127.0.0.1:8080"}, config=c)
        self.assertIn("HTTPS_PROXY=http://host.containers.internal:8080", out)

    def test_workdir_passed_through(self):
        c = cfg(image="localhost/agent:latest", work_dir="/srv/project")
        out = self.wrap(["claude"], config=c)
        idx = out.index("-w")
        self.assertEqual(out[idx + 1], "/srv/project")

    # ── credential hardening levers ───────────────────────────────────────────
    def test_api_key_forwarded_by_default(self):
        out = self.wrap(["claude"], env={"ANTHROPIC_API_KEY": "sk-test123"})
        self.assertIn("ANTHROPIC_API_KEY=sk-test123", out)

    def test_api_key_dropped_when_disabled(self):
        c = cfg(image="localhost/agent:latest", forward_api_key=False)
        out = self.wrap(["claude"], env={"ANTHROPIC_API_KEY": "sk-test123"}, config=c)
        self.assertFalse(any(a.startswith("ANTHROPIC_API_KEY=") for a in out),
                         "API key must not be forwarded when forward_api_key=False")

    def test_claude_home_readonly_mounts_ro(self):
        home = Path(self.tmp) / "home"
        (home / ".claude").mkdir(parents=True)
        (home / ".claude.json").write_text("{}")
        with mock.patch("wrap.Path.home", return_value=home):
            c = wrap.ContainerConfig(image="localhost/agent:latest",
                                     mount_claude_home=True, claude_home_readonly=True)
            out = self.wrap(["claude"], config=c)
        cdir = home / ".claude"
        cjson = home / ".claude.json"
        self.assertIn(f"{cdir}:{cdir}:ro,z", out)
        self.assertIn(f"{cjson}:{cjson}:ro,z", out)

    def test_claude_home_readwrite_by_default(self):
        home = Path(self.tmp) / "home2"
        (home / ".claude").mkdir(parents=True)
        with mock.patch("wrap.Path.home", return_value=home):
            c = wrap.ContainerConfig(image="localhost/agent:latest", mount_claude_home=True)
            out = self.wrap(["claude"], config=c)
        cdir = home / ".claude"
        self.assertIn(f"{cdir}:{cdir}:z", out)

    # ── env is authoritative (no os.environ fallback) ─────────────────────────
    def test_env_authoritative_no_os_environ_fallback(self):
        # A pass_env var present in the host os.environ but absent from the
        # provided env dict must NOT be forwarded into the container.
        with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://leak:1"}, clear=False):
            out = self.wrap(["claude"])   # self.wrap's env dict has no HTTP_PROXY
        self.assertFalse(any(a.startswith("HTTP_PROXY=") for a in out),
                         "host os.environ HTTP_PROXY leaked despite being omitted from env")

    # ── image precedence: explicit config beats AGENT_IMAGE env ───────────────
    def test_explicit_image_beats_agent_image_env(self):
        c = cfg(image="localhost/explicit:v9")
        out = self.wrap(["claude"], env={"AGENT_IMAGE": "localhost/from-env:v2"}, config=c)
        self.assertIn("localhost/explicit:v9", out)
        self.assertNotIn("localhost/from-env:v2", out)

    # ── resource ceilings + network (opt-in) ──────────────────────────────────
    def test_resource_limits_emitted_when_set(self):
        c = cfg(image="localhost/agent:latest", pids_limit=512, memory="2g", cpus="1.5")
        out = self.wrap(["claude"], config=c)
        self.assertEqual(out[out.index("--pids-limit") + 1], "512")
        self.assertEqual(out[out.index("--memory") + 1], "2g")
        self.assertEqual(out[out.index("--cpus") + 1], "1.5")

    def test_resource_limits_and_network_absent_by_default(self):
        out = self.wrap(["claude"])
        for flag in ("--pids-limit", "--memory", "--cpus", "--network"):
            self.assertNotIn(flag, out)

    def test_network_mode_emitted_when_set(self):
        c = cfg(image="localhost/agent:latest", network="none")
        out = self.wrap(["claude"], config=c)
        self.assertEqual(out[out.index("--network") + 1], "none")

    # ── SELinux relabel control ───────────────────────────────────────────────
    def test_selinux_relabel_private(self):
        rw = Path(self.tmp) / "rw"
        c = cfg(image="localhost/agent:latest", mounts=[(rw, True)], selinux_relabel="Z")
        out = self.wrap(["claude"], config=c)
        self.assertIn(f"{rw}:{rw}:Z", out)

    def test_selinux_relabel_disabled(self):
        rw = Path(self.tmp) / "rw"
        ro = Path(self.tmp) / "ro"
        c = cfg(image="localhost/agent:latest", mounts=[(rw, True), (ro, False)],
                selinux_relabel="")
        out = self.wrap(["claude"], config=c)
        self.assertIn(f"{rw}:{rw}", out)        # rw mount: no opts at all
        self.assertIn(f"{ro}:{ro}:ro", out)     # ro mount: ro, but no relabel suffix
        self.assertFalse(any(a.endswith(":z") or a.endswith(":Z") for a in out))

    # ── loopback rewrite covers localhost / [::1], not just 127.0.0.1 ─────────
    def test_localhost_and_ipv6_loopback_rewritten(self):
        c = cfg(image="localhost/agent:latest")
        for proxy in ("http://localhost:8080", "http://[::1]:8080"):
            out = self.wrap(["claude"], env={"HTTPS_PROXY": proxy}, config=c)
            self.assertIn("HTTPS_PROXY=http://host.containers.internal:8080", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
