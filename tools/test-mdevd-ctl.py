#!/usr/bin/python3
"""Regression test suite for mdevd-ctl Desired/Persisted/Runtime reconciliation."""

from __future__ import annotations

import fcntl
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import pty
import re
import select
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import time

REPO_ROOT = Path(__file__).resolve().parent.parent
CTL_PATH = REPO_ROOT / "tools" / "mdevd-ctl"
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07|\x1b[()][0-9A-Za-z]|\x1b[=>]")


def load_ctl_module():
    sys.dont_write_bytecode = True
    loader = importlib.machinery.SourceFileLoader("mdevd_ctl_testmod", str(CTL_PATH))
    spec = importlib.util.spec_from_loader("mdevd_ctl_testmod", loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class FakeEnv:
    """Isolated temp sysfs, /dev, /run/udev/data, mdev.conf, and ctl-state.json."""

    def __init__(self, root: Path, conf_text: str):
        self.root = root
        self.sys = root / "sys"
        self.dev = root / "dev"
        self.udev = root / "udev_data"
        self.conf = root / "mdev.conf"
        self.state = root / "ctl-state.json"
        self.backups = root / "backups"
        for p in (self.sys / "dev" / "block", self.sys / "dev" / "char", self.sys / "class", self.dev, self.udev):
            p.mkdir(parents=True, exist_ok=True)
        self.conf.write_text(conf_text)

    def add_sys_device(
        self,
        *,
        kind: str,
        major: int,
        minor: int,
        devname: str,
        subsystem: str,
        devpath: str,
        create_node: bool = False,
        rdev_override: tuple[int, int] | None = None,
        udev_lines: list[str] | None = None,
    ) -> None:
        sys_node = self.sys / devpath.lstrip("/")
        sys_node.mkdir(parents=True, exist_ok=True)
        subsys_dir = self.sys / "class" / subsystem
        subsys_dir.mkdir(parents=True, exist_ok=True)
        subsys_link = sys_node / "subsystem"
        if not subsys_link.exists():
            os.symlink(subsys_dir, subsys_link)
        (sys_node / "uevent").write_text(
            f"MAJOR={major}\nMINOR={minor}\nDEVNAME={devname}\n"
        )
        dev_link = self.sys / "dev" / kind / f"{major}:{minor}"
        if dev_link.is_symlink() or dev_link.exists():
            dev_link.unlink()
        os.symlink(sys_node, dev_link)

        if create_node:
            maj, min_ = rdev_override if rdev_override is not None else (major, minor)
            self.create_dev_node(kind, maj, min_, devname)
        if udev_lines is not None:
            dev_id = f"{'b' if kind == 'block' else 'c'}{major}:{minor}"
            self.write_udev(dev_id, udev_lines)

    def create_dev_node(self, kind: str, major: int, minor: int, devname: str, mode: int = 0o600) -> Path:
        node = self.dev / devname
        node.parent.mkdir(parents=True, exist_ok=True)
        if node.exists() or node.is_symlink():
            node.unlink()
        ifmt = stat.S_IFBLK if kind == "block" else stat.S_IFCHR
        os.mknod(node, ifmt | mode, os.makedev(major, minor))
        return node

    def write_udev(self, dev_id: str, lines: list[str]) -> None:
        (self.udev / dev_id).write_text("\n".join(lines) + "\n")

    def simulate_replay(self, devices, ack_mode: str = "allow", create_nodes: bool = True) -> None:
        for d in devices:
            if ack_mode == "allow":
                if create_nodes and not (self.dev / d.devname).exists():
                    self.create_dev_node(d.kind, d.major, d.minor, d.devname)
                self.write_udev(d.dev_id, ["E:MDEVD_ALLOWED=1", "E:MDEVD_SYNC=ready"])
            else:
                self.write_udev(d.dev_id, ["E:MDEVD_BLOCKED=1", "E:SYSTEMD_READY=0"])


BASE_CONF = """# Test policy
SUBSYSTEM=^block$;DEVPATH=^/devices/platform/ufshci/;.* 0:0 000 !
SUBSYSTEM=^misc$;^(mali0|ashmem)$ 0:0 000 !
SUBSYSTEM=^dma_heap$;.* 0:0 000 !
SUBSYSTEM=^sound$;DEVPATH=^/devices/platform/sound/;.* 0:0 000 !
SUBSYSTEM=^tty$;^console$ 0:0 000 !
.* 0:0 600
"""


def build_standard_env(root: Path) -> FakeEnv:
    env = FakeEnv(root, BASE_CONF)
    # Blocked absent device (target for Save -> Apply allow test)
    env.add_sys_device(
        kind="block", major=8, minor=0, devname="sda", subsystem="block",
        devpath="/devices/platform/ufshci/host0/block/sda",
        create_node=False,
    )
    # Allowed present + udev-synced device
    env.add_sys_device(
        kind="char", major=81, minor=6, devname="video6", subsystem="video4linux",
        devpath="/devices/platform/soc/camisp/video4linux/video6",
        create_node=True,
        udev_lines=["E:MDEVD_ALLOWED=1", "E:MDEVD_SYNC=ready", "S:v4l/by-path/cam-video6"],
    )
    # Allowed present + udev-synced core protected node
    env.add_sys_device(
        kind="char", major=1, minor=3, devname="null", subsystem="mem",
        devpath="/devices/virtual/mem/null",
        create_node=True,
        udev_lines=["E:MDEVD_ALLOWED=1", "E:MDEVD_SYNC=ready"],
    )
    # Pre-created unmanaged Droidspaces nodes (DENY in policy, exist in /dev, NO udev MDEVD_ALLOWED)
    env.add_sys_device(
        kind="char", major=10, minor=103, devname="mali0", subsystem="misc",
        devpath="/devices/virtual/misc/mali0",
        create_node=True,
    )
    env.add_sys_device(
        kind="char", major=248, minor=0, devname="dma_heap/system", subsystem="dma_heap",
        devpath="/devices/virtual/dma_heap/system",
        create_node=True,
    )
    env.add_sys_device(
        kind="char", major=116, minor=101, devname="snd/controlC0", subsystem="sound",
        devpath="/devices/platform/sound/card0/controlC0",
        create_node=True,
    )
    # Foreign / rdev-mismatched protected node (like bind-mounted /dev/console)
    env.add_sys_device(
        kind="char", major=5, minor=1, devname="console", subsystem="tty",
        devpath="/devices/virtual/tty/console",
        create_node=True,
        rdev_override=(136, 0),
    )
    return env


def test_save_then_apply_and_three_states(m) -> None:
    """Regression: TUI/CLI Save must NOT advance runtime baseline; subsequent Apply must reconcile & replay."""
    with tempfile.TemporaryDirectory() as td:
        env = build_standard_env(Path(td))
        # Seed initial applied state matching BASE_CONF
        m.save_applied_state(env.state, env.conf, BASE_CONF)

        doc = m.PolicyDocument.load(env.conf, state_file=env.state)
        devs = m.enumerate_devices(env.sys, env.dev, env.udev)
        doc.evaluate(devs)
        p_plan = m.build_reconciliation_plan(doc, devs, use_persisted=True, udev_available=True)
        d_plan = m.build_reconciliation_plan(doc, devs, use_persisted=False, udev_available=True)
        st = m.compute_sync_status(doc, p_plan, d_plan)
        assert st.config_state == "saved" and st.runtime_state == "applied", st
        assert st.badge == "[saved · applied]", st
        assert p_plan.drift_count == 0, p_plan
        assert len(p_plan.precreated_exceptions) == 3, p_plan.precreated_exceptions
        assert len(p_plan.foreign_exceptions) == 1, p_plan.foreign_exceptions

        # 1. Edit Desired: allow sda (Desired != Persisted)
        sda = next(d for d in devs if d.devname == "sda")
        assert doc.set_devices_policy([sda], "allow") == 1
        doc.evaluate(devs)
        p_plan = m.build_reconciliation_plan(doc, devs, use_persisted=True, udev_available=True, update_device_states=False)
        d_plan = m.build_reconciliation_plan(doc, devs, use_persisted=False, udev_available=True, update_device_states=True)
        st = m.compute_sync_status(doc, p_plan, d_plan)
        assert st.config_state == "modified" and st.runtime_state == "applied", st
        assert st.badge == "[modified]", st
        assert sda.runtime_state == "missing_node"

        # 2. Save ONLY (must update Persisted, must NOT update Runtime applied baseline)
        applied_before = doc.applied_sha256
        state_before = env.state.read_text()
        ok, msg = m.save_policy(doc, backup_dir=env.backups)
        assert ok, msg
        assert not doc.dirty
        assert doc.applied_sha256 == applied_before, "Save wrongly updated in-memory applied baseline!"
        assert env.state.read_text() == state_before, "Save wrongly updated runtime state file!"
        assert doc.persisted_differs_from_applied
        assert not (env.dev / "sda").exists()

        doc.evaluate(devs)
        p_plan = m.build_reconciliation_plan(doc, devs, use_persisted=True, udev_available=True, update_device_states=False)
        d_plan = m.build_reconciliation_plan(doc, devs, use_persisted=False, udev_available=True, update_device_states=True)
        st = m.compute_sync_status(doc, p_plan, d_plan)
        assert st.config_state == "saved" and st.runtime_state == "pending_apply", st
        assert st.badge == "[saved · pending apply (1)]", st

        # 3. Apply after Save -> MUST detect missing /dev/sda and run targeted replay (NOT full replay)
        calls = {"reload": [], "targeted": [], "full": 0}

        def fake_reload(full_replay: bool):
            calls["reload"].append(full_replay)
            return True, ["mdevd reloaded"], ""

        def fake_trigger(targets, wait_ack=True, timeout=20.0, ack_mode="allow", actions=None, **kw):
            calls["targeted"].append(([d.devname for d in targets], ack_mode, actions))
            env.simulate_replay(targets, ack_mode=ack_mode, create_nodes=True)
            return True, len(targets), len(targets), ""

        def fake_full(_bin):
            calls["full"] += 1
            return True, "full"

        ok, msg = m.apply_policy(
            doc, devs,
            full_replay=False,
            slashsys=env.sys, slashdev=env.dev, udev_data_dir=env.udev,
            backup_dir=env.backups,
            reload_fn=fake_reload, trigger_devices_fn=fake_trigger, full_trigger_fn=fake_full,
        )
        assert ok, msg
        assert calls["full"] == 0, "Targeted replay should NOT invoke full trigger"
        assert calls["reload"] == [False], calls
        assert calls["targeted"] == [(["sda"], "allow", {("block", "sda"): "add"})], calls
        assert (env.dev / "sda").exists(), "/dev/sda was not created after Save -> Apply"
        assert doc.applied_sha256 == doc.saved_sha256
        assert json.loads(env.state.read_text())["applied_sha256"] == doc.saved_sha256

        p_plan = m.build_reconciliation_plan(doc, devs, use_persisted=True, udev_available=True)
        st = m.compute_sync_status(doc, p_plan, p_plan)
        assert st.badge == "[saved · applied]", st

        # Pre-created and protected nodes must remain untouched
        for keep in ("mali0", "dma_heap/system", "snd/controlC0", "null", "console"):
            assert (env.dev / keep).exists(), f"exception node unexpectedly removed: {keep}"

        # 4. Repeat Apply -> must be idempotent no-op (0 reloads, 0 targeted, 0 full)
        calls["reload"].clear()
        calls["targeted"].clear()
        ok2, msg2 = m.apply_policy(
            doc, devs,
            full_replay=False,
            slashsys=env.sys, slashdev=env.dev, udev_data_dir=env.udev,
            backup_dir=env.backups,
            reload_fn=fake_reload, trigger_devices_fn=fake_trigger, full_trigger_fn=fake_full,
        )
        assert ok2 and "already in sync" in msg2, msg2
        assert calls["reload"] == [] and calls["targeted"] == [] and calls["full"] == 0, calls

    print("PASS [1/6]: Save -> Apply (targeted replay), 3-state separation, exceptions & repeat Apply idempotency")


def test_cross_process_save_then_apply_without_state_file(m) -> None:
    """Cross-process Save -> Apply works for BOTH allow (missing node) and deny (managed node) even with no state file."""
    with tempfile.TemporaryDirectory() as td:
        env = build_standard_env(Path(td))
        # Process 1: save allow sda + deny video6 WITHOUT state_file and WITHOUT apply
        doc1 = m.PolicyDocument.load(env.conf, state_file=None)
        devs1 = m.enumerate_devices(env.sys, env.dev, env.udev)
        doc1.evaluate(devs1)
        sda = next(d for d in devs1 if d.devname == "sda")
        v6 = next(d for d in devs1 if d.devname == "video6")
        doc1.set_devices_policy([sda], "allow")
        doc1.set_devices_policy([v6], "deny")
        ok, msg = m.save_policy(doc1, backup_dir=env.backups)
        assert ok, msg

        # Process 2: fresh load (NO state_file exists yet!)
        doc2 = m.PolicyDocument.load(env.conf, state_file=env.state)
        devs2 = m.enumerate_devices(env.sys, env.dev, env.udev)
        doc2.evaluate(devs2)
        plan = m.build_reconciliation_plan(doc2, devs2, use_persisted=True, udev_available=True)
        assert [d.devname for d in plan.missing_nodes] == ["sda"], plan.missing_nodes
        assert [d.devname for d in plan.blocked_present] == ["video6"], plan.blocked_present
        # Pre-created nodes still excluded from blocked_present!
        assert {d.devname for d in plan.precreated_exceptions} == {"mali0", "dma_heap/system", "snd/controlC0"}

        targeted_calls = []
        full_calls = 0

        def fake_trigger(targets, wait_ack=True, timeout=20.0, ack_mode="allow", actions=None, **kw):
            targeted_calls.append(([d.devname for d in targets], ack_mode))
            env.simulate_replay(targets, ack_mode=ack_mode, create_nodes=True)
            return True, len(targets), len(targets), ""

        def fake_full(_bin):
            nonlocal full_calls
            full_calls += 1
            return True, "full"

        ok, msg = m.apply_policy(
            doc2, devs2,
            full_replay=False,
            slashsys=env.sys, slashdev=env.dev, udev_data_dir=env.udev,
            backup_dir=env.backups,
            reload_fn=lambda f: (True, ["mdevd reloaded"], ""),
            trigger_devices_fn=fake_trigger,
            full_trigger_fn=fake_full,
        )
        assert ok, msg
        assert full_calls == 0
        assert (["video6"], "block") in targeted_calls and (["sda"], "allow") in targeted_calls, targeted_calls
        assert (env.dev / "sda").exists()
        assert not (env.dev / "video6").exists()
        # Pre-created nodes untouched!
        for keep in ("mali0", "dma_heap/system", "snd/controlC0", "null", "console"):
            assert (env.dev / keep).exists(), f"exception removed: {keep}"

    print("PASS [2/6]: Cross-process Save -> Apply without prior state file (allow + block + precreated preserved)")


def test_missing_node_and_udev_drift_recovery(m) -> None:
    """External /dev deletion or udev unsynced drift is detected and repaired via targeted replay."""
    with tempfile.TemporaryDirectory() as td:
        env = build_standard_env(Path(td))
        m.save_applied_state(env.state, env.conf, BASE_CONF)

        # Externally delete ALLOW node /dev/video6
        (env.dev / "video6").unlink()

        doc = m.PolicyDocument.load(env.conf, state_file=env.state)
        devs = m.enumerate_devices(env.sys, env.dev, env.udev)
        doc.evaluate(devs)
        p_plan = m.build_reconciliation_plan(doc, devs, use_persisted=True, udev_available=True)
        st = m.compute_sync_status(doc, p_plan, p_plan)
        assert st.config_state == "saved" and st.runtime_state == "drift", st
        assert st.badge == "[saved · drift (1)]", st
        assert [d.devname for d in p_plan.missing_nodes] == ["video6"]

        replayed = []

        def fake_trigger(targets, wait_ack=True, timeout=20.0, ack_mode="allow", actions=None, **kw):
            replayed.append(([d.devname for d in targets], ack_mode, actions))
            env.simulate_replay(targets, ack_mode=ack_mode, create_nodes=True)
            return True, len(targets), len(targets), ""

        ok, msg = m.apply_policy(
            doc, devs,
            full_replay=False,
            slashsys=env.sys, slashdev=env.dev, udev_data_dir=env.udev,
            backup_dir=env.backups,
            reload_fn=lambda f: (True, ["mdevd reloaded"], ""),
            trigger_devices_fn=fake_trigger,
            full_trigger_fn=lambda _: (_ for _ in ()).throw(AssertionError("must not full replay")),
        )
        assert ok, msg
        assert replayed == [(["video6"], "allow", {("video4linux", "video6"): "add"})], replayed
        assert (env.dev / "video6").exists()

        # Also test udev_unsynced drift (node exists, udev says MDEVD_BLOCKED=1)
        env.write_udev("c81:6", ["E:MDEVD_BLOCKED=1"])
        m.refresh_devices_runtime(devs, env.dev, env.udev)
        p_plan2 = m.build_reconciliation_plan(doc, devs, use_persisted=True, udev_available=True)
        assert [d.devname for d in p_plan2.udev_unsynced] == ["video6"]
        st2 = m.compute_sync_status(doc, p_plan2, p_plan2)
        assert st2.badge == "[saved · drift (1)]", st2

        replayed.clear()
        ok2, msg2 = m.apply_policy(
            doc, devs,
            full_replay=False,
            slashsys=env.sys, slashdev=env.dev, udev_data_dir=env.udev,
            backup_dir=env.backups,
            reload_fn=lambda f: (True, ["mdevd reloaded"], ""),
            trigger_devices_fn=fake_trigger,
            full_trigger_fn=lambda _: (_ for _ in ()).throw(AssertionError("must not full replay")),
        )
        assert ok2, msg2
        assert replayed == [(["video6"], "allow", {("video4linux", "video6"): "change"})], replayed
        p_plan3 = m.build_reconciliation_plan(doc, devs, use_persisted=True, udev_available=True)
        assert m.compute_sync_status(doc, p_plan3, p_plan3).badge == "[saved · applied]"

    print("PASS [3/6]: Missing /dev node recovery & udev drift recovery via targeted replay")


def test_failed_apply_and_retry(m) -> None:
    """Failed reload, failed replay ack, or missing post-replay node must NOT advance applied baseline; retry recovers."""
    with tempfile.TemporaryDirectory() as td:
        env = build_standard_env(Path(td))
        m.save_applied_state(env.state, env.conf, BASE_CONF)
        orig_sha = m.text_sha256(BASE_CONF)

        doc = m.PolicyDocument.load(env.conf, state_file=env.state)
        devs = m.enumerate_devices(env.sys, env.dev, env.udev)
        doc.evaluate(devs)
        sda = next(d for d in devs if d.devname == "sda")
        doc.set_devices_policy([sda], "allow")

        # Failure 1: reload fails after save_policy succeeds
        ok, msg = m.apply_policy(
            doc, devs,
            full_replay=False,
            slashsys=env.sys, slashdev=env.dev, udev_data_dir=env.udev,
            backup_dir=env.backups,
            reload_fn=lambda f: (False, [], "mdevd reload failed: simulated"),
            trigger_devices_fn=lambda *a, **kw: (True, 0, 0, ""),
        )
        assert not ok and "simulated" in msg, msg
        assert not doc.dirty, "config was persisted on disk"
        assert doc.last_apply_failed
        assert doc.applied_sha256 == orig_sha
        assert json.loads(env.state.read_text())["applied_sha256"] == orig_sha

        # Failure 2: replay ack timeout
        ok, msg = m.apply_policy(
            doc, devs,
            full_replay=False,
            slashsys=env.sys, slashdev=env.dev, udev_data_dir=env.udev,
            backup_dir=env.backups,
            reload_fn=lambda f: (True, ["mdevd reloaded"], ""),
            trigger_devices_fn=lambda targets, **kw: (False, len(targets), 0, "udev acknowledgement timed out for: sda"),
        )
        assert not ok and "timed out" in msg, msg
        assert doc.last_apply_failed
        assert doc.applied_sha256 == orig_sha

        # Failure 3: trigger claims acked, but /dev/sda STILL missing -> post-apply verification fails
        ok, msg = m.apply_policy(
            doc, devs,
            full_replay=False,
            slashsys=env.sys, slashdev=env.dev, udev_data_dir=env.udev,
            backup_dir=env.backups,
            reload_fn=lambda f: (True, ["mdevd reloaded"], ""),
            trigger_devices_fn=lambda targets, **kw: (True, len(targets), len(targets), ""),
        )
        assert not ok and "post-apply verification failed" in msg and "sda" in msg, msg
        assert doc.last_apply_failed
        assert doc.applied_sha256 == orig_sha

        # Status must still show saved · pending apply (1)
        p_plan = m.build_reconciliation_plan(doc, devs, use_persisted=True, udev_available=True)
        st = m.compute_sync_status(doc, p_plan, p_plan)
        assert st.badge == "[saved · pending apply (1)]", st
        assert st.color == m.Theme.DENY

        # Retry 4: now succeeds!
        ok, msg = m.apply_policy(
            doc, devs,
            full_replay=False,
            slashsys=env.sys, slashdev=env.dev, udev_data_dir=env.udev,
            backup_dir=env.backups,
            reload_fn=lambda f: (True, ["mdevd reloaded"], ""),
            trigger_devices_fn=lambda targets, ack_mode="allow", **kw: (
                env.simulate_replay(targets, ack_mode=ack_mode, create_nodes=True) or (True, len(targets), len(targets), "")
            ),
        )
        assert ok, msg
        assert not doc.last_apply_failed
        assert (env.dev / "sda").exists()
        assert doc.applied_sha256 == doc.saved_sha256
        assert json.loads(env.state.read_text())["applied_sha256"] == doc.saved_sha256
        p_plan = m.build_reconciliation_plan(doc, devs, use_persisted=True, udev_available=True)
        assert m.compute_sync_status(doc, p_plan, p_plan).badge == "[saved · applied]"

    print("PASS [4/6]: Failed Apply (reload/timeout/missing-node verification) preserves baseline & retry converges")


def test_protected_core_node_never_unlinked(m) -> None:
    """Protected core nodes (e.g. /dev/null) are never unlinked even if explicitly denied."""
    with tempfile.TemporaryDirectory() as td:
        env = build_standard_env(Path(td))
        m.save_applied_state(env.state, env.conf, BASE_CONF)

        doc = m.PolicyDocument.load(env.conf, state_file=env.state)
        devs = m.enumerate_devices(env.sys, env.dev, env.udev)
        doc.evaluate(devs)
        null_dev = next(d for d in devs if d.devname == "null")
        doc.set_devices_policy([null_dev], "deny")

        p_plan = m.build_reconciliation_plan(doc, devs, use_persisted=False, udev_available=True)
        assert null_dev not in p_plan.blocked_present, "protected node must not be queued for unlink"
        assert null_dev in p_plan.blocked_udev_stale

        ok, msg = m.apply_policy(
            doc, devs,
            full_replay=False,
            slashsys=env.sys, slashdev=env.dev, udev_data_dir=env.udev,
            backup_dir=env.backups,
            reload_fn=lambda f: (True, ["mdevd reloaded"], ""),
            trigger_devices_fn=lambda targets, ack_mode="allow", **kw: (
                env.simulate_replay(targets, ack_mode=ack_mode, create_nodes=True) or (True, len(targets), len(targets), "")
            ),
        )
        assert ok, msg
        assert (env.dev / "null").exists(), "/dev/null must NEVER be unlinked!"
        p_after = m.build_reconciliation_plan(doc, devs, use_persisted=True, udev_available=True)
        assert null_dev in p_after.protected_exceptions
        assert m.compute_sync_status(doc, p_after, p_after).badge == "[saved · applied]"

    print("PASS [5/6]: Protected core node exception preserved even when explicitly denied")


def test_live_pty_statusbar_states(m) -> None:
    """Drive real mdevd-ctl TUI in PTY and verify modified / saved · pending apply / applied / drift badges."""
    with tempfile.TemporaryDirectory() as td:
        env = build_standard_env(Path(td))
        m.save_applied_state(env.state, env.conf, BASE_CONF)

        def drive(keys_and_checks, init_expect):
            master, slave = pty.openpty()
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 32, 120, 0, 0))
            run_env = dict(os.environ, TERM="xterm-256color", LC_ALL="C.UTF-8")
            p = subprocess.Popen(
                [
                    str(CTL_PATH),
                    "-f", str(env.conf),
                    "-s", str(env.sys),
                    "-d", str(env.dev),
                    "--udev-data", str(env.udev),
                    "--state-file", str(env.state),
                ],
                stdin=slave, stdout=slave, stderr=slave, env=run_env, close_fds=True,
            )
            os.close(slave)

            def drain(wait=0.5, idle=0.14):
                buf = bytearray()
                end = time.monotonic() + wait
                while time.monotonic() < end:
                    r, _, _ = select.select([master], [], [], 0.05)
                    if r:
                        try:
                            chunk = os.read(master, 65536)
                            if not chunk:
                                break
                            buf.extend(chunk)
                            end = min(end, time.monotonic() + idle)
                        except OSError:
                            break
                return ANSI_RE.sub("", buf.decode("utf-8", errors="replace"))

            try:
                screen = drain(wait=2.0, idle=0.2)
                for tok in init_expect:
                    assert tok in screen, f"initial screen missing {tok!r} in:\n{screen[-800:]}"
                for seq, expect in keys_and_checks:
                    os.write(master, seq)
                    out = drain(wait=0.5, idle=0.14)
                    for tok in expect:
                        assert tok in out, f"after {seq!r}, missing {tok!r} in:\n{out[-900:]}"
                p.wait(timeout=5)
                assert p.returncode == 0, f"TUI exited {p.returncode}"
            finally:
                try:
                    os.close(master)
                except OSError:
                    pass
                if p.poll() is None:
                    p.terminate()
                    p.wait(timeout=3)

        # 1. Start clean -> [saved · applied] -> allow sda -> [modified] -> Save (w) -> [saved · pending apply (1)]
        #    -> Undo (u) -> [modified · pending apply (1)] -> Redo (Ctrl-r) -> Diff shows applied->saved + missing /dev/sda -> :q
        drive(
            [
                (b"/^sda$\r", ["sda"]),
                (b"a", ["modified]", "+WHITE"]),
                (b"w", ["saved · pending apply (1)]", "pending apply (<Space>a)"]),
                (b"u", ["modified · pending apply (1)]"]),
                (b"\x12", ["saved · pending apply (1)]"]),
                (b" d", ["saved / pending apply", "missing /dev"]),
                (b"q", []),
                (b":q\r", []),
            ],
            init_expect=["[saved · applied]", "mdevd-ctl"],
        )

        # 2. Simulate external drift (reset conf to BASE_CONF + delete /dev/video6) -> [saved · drift (1)]
        env.conf.write_text(BASE_CONF)
        (env.dev / "video6").unlink()
        drive(
            [
                (b"f", ["Search List"]),
                (b"@drift", ["video6"]),
                (b"\x1b", []),
                (b":q\r", []),
            ],
            init_expect=["[saved · drift (1)]"],
        )

    print("PASS [6/6]: Live PTY TUI statusbar transitions (applied / modified / saved · pending apply / drift) & @drift chip")


def main() -> int:
    m = load_ctl_module()
    test_save_then_apply_and_three_states(m)
    test_cross_process_save_then_apply_without_state_file(m)
    test_missing_node_and_udev_drift_recovery(m)
    test_failed_apply_and_retry(m)
    test_protected_core_node_never_unlinked(m)
    test_live_pty_statusbar_states(m)
    print("ALL mdevd-ctl REGRESSION TESTS PASSED (6/6)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
