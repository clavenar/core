"""Start an installed Hosted release as a systemd user service and restart it."""

import argparse
import json
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
from uuid import uuid4

from test_clavenard import ROOT, create, require, serve


def install(bundle, prefix, pin):
    installed = run(["python3", "-B", ROOT / "xtask/hosted_release.py", "--install", bundle,
                     "--prefix", prefix, "--manifest-sha256", pin, "--activate"],
                    capture_output=True, check=True, timeout=15)
    receipt = json.loads(installed.stdout)
    assert receipt["activated"] and receipt["manifest_sha256"] == pin, receipt
    return prefix / "current"


def installation_command(*arguments):
    return run(["python3", "-B", ROOT / "xtask/hosted_release.py", *arguments],
               capture_output=True, timeout=15)


def verify_rollback_from_unusable_release(bundle, pin, previous, previous_pin):
    with TemporaryDirectory(prefix="clv-hosted-rollback-") as directory:
        root = Path(directory)
        prefix = root / "prefix"
        current = install(previous, prefix, previous_pin)
        install(bundle, prefix, pin)
        # A replaced executable must not prevent selection of the intact prior package.
        (current / "bin/clavenard").write_bytes(b"damaged release")
        damaged = installation_command("--status", "--prefix", prefix)
        assert damaged.returncode != 0 and b"checkout" not in damaged.stderr, damaged.stderr
        rolled_back = installation_command("--rollback", "--prefix", prefix,
                                           "--manifest-sha256", previous_pin, "--current-sha256", pin)
        rolled_back.check_returncode()
        assert json.loads(rolled_back.stdout)["current"]["manifest_sha256"] == previous_pin
        with serve(root / "run", "--state", root / "state", daemon=current / "bin/clavenard"):
            require(root / "run", "features", "features")
        refused = installation_command("--rollback", "--prefix", prefix,
                                        "--manifest-sha256", pin, "--current-sha256", previous_pin)
        assert refused.returncode != 0 and b"checksum differs" in refused.stderr, refused.stderr
        return {"active_manifest_sha256": previous_pin, "refused_manifest_sha256": pin}


def verify_direct(bundle, pin):
    with TemporaryDirectory(prefix="clv-hosted-package-") as directory:
        root = Path(directory)
        release = install(bundle, root / "prefix", pin)
        daemon = release / "bin/clavenard"
        config = release / "hosted/systemd/service.json"
        runtime, state = root / "run", root / "state"
        with serve(runtime, "--state", state, "--config", config, daemon=daemon):
            goal = create(runtime, "Packaged Hosted daemon")
            require(runtime, "goal-close", "goal", id=goal)
            packet = require(runtime, "goal-audit", "goal-audit", id=goal)["packet"]
        with serve(runtime, "--state", state, "--config", config, daemon=daemon):
            recovered = require(runtime, "goal-audit", "goal-audit", id=goal)["packet"]
            assert recovered == packet, recovered
        return {"manifest_sha256": pin, "goal": goal, "audit_sha256": packet["sha256"]}


def verify(bundle, pin):
    with TemporaryDirectory(prefix="clv-hosted-service-") as directory:
        root = Path(directory)
        release = install(bundle, root / "prefix", pin)
        daemon = release / "bin/clavenard"
        service = release / "hosted/systemd/clavenard.service"
        config = release / "hosted/systemd/service.json"
        runtime, state = root / "run", root / "state"
        identification = "clv-hosted-verify-" + uuid4().hex[:12]
        unit = identification + ".service"
        content = service.read_text()
        # The transient unit uses the shipped service properties and private test directories.
        checked = ("Type", "NotifyAccess", "Delegate", "DelegateSubgroup", "KillMode", "UMask",
                   "TimeoutStartSec", "TimeoutStopSec", "Restart")
        properties = [f"--property={line}" for line in content.splitlines()
                      if "=" in line and line.split("=", 1)[0] in checked]
        assert len(properties) == len(checked)
        command = ["systemd-run", "--user", "--quiet", "--collect", "--unit", identification,
                   *properties, daemon, "serve", runtime, "--state", state, "--config", config]
        try:
            run(command, check=True, timeout=14)
            features = require(runtime, "features", "features")
            assert features["persistent_goals"] and features["backend"] == "linux", features
            goal = create(runtime, "Installed Hosted service")
            run(["systemctl", "--user", "restart", unit], check=True, timeout=14)
            record = require(runtime, "goal-status", "goal", id=goal)
            assert record["goal"]["state"] == "ready", record
            require(runtime, "goal-close", "goal", id=goal)
            packet = require(runtime, "goal-audit", "goal-audit", id=goal)["packet"]
            run(["systemctl", "--user", "stop", unit], check=True, timeout=14)
            snapshot, restored = root / "backup", root / "restored"
            backup = run([daemon, "backup", state, snapshot], capture_output=True, check=True, timeout=5)
            recovery = json.loads(backup.stdout)
            run([daemon, "restore", snapshot, restored, "--sha256", recovery["manifest_sha256"]],
                check=True, capture_output=True, timeout=5)
            with serve(runtime, "--state", restored, "--config", config, daemon=daemon):
                assert require(runtime, "goal-audit", "goal-audit", id=goal)["packet"] == packet
            return {"manifest_sha256": pin, "goal": goal, "audit_sha256": packet["sha256"],
                    "backup_sha256": recovery["manifest_sha256"]}
        finally:
            run(["systemctl", "--user", "stop", unit], capture_output=True, timeout=10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--direct", action="store_true", help="run the packaged daemon without a service manager")
    args = parser.parse_args()
    check = verify_direct if args.direct else verify
    print(json.dumps(check(args.bundle, args.manifest_sha256), sort_keys=True))
