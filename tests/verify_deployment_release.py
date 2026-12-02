"""Check that the Hosted and two native release bundles share one Core build."""

import argparse
import json
from pathlib import Path
import sys

from test_clavenard import ROOT
from boot_bundle import boot_bundle

sys.path.insert(0, str(ROOT / "xtask"))
from hosted_release import verify_bundle, digest


def check_identity(hosted, manifest_sha256, rv64, amd64, expected_revision=None, expected_version=None):
    hosted_receipt = verify_bundle(hosted, manifest_sha256)
    build = hosted_receipt["build"]
    revision = build["git_revision"]
    version = build["core_kernel_version"]
    if expected_revision is not None and revision != expected_revision:
        raise ValueError("the deployment source revision differs")
    if expected_version is not None and version != expected_version:
        raise ValueError("the deployment kernel version differs")
    module = build.get("portable_classifier_sha256")
    if module is None:
        raise ValueError("the Hosted release lacks its portable classifier")
    identities = {}
    for expected, bundle in (("rv64", rv64), ("amd64", amd64)):
        pin = digest(bundle / "SHA256SUMS")
        architecture, _, kernel, _, _, release = boot_bundle(bundle, pin)
        if architecture != expected:
            raise ValueError(f"{expected} bundle target differs")
        if (release["revision"] != revision or release["version"] != version
                or release["local_rank"]["sha256"] != module):
            raise ValueError(f"{expected} bundle source, version or portable module differs")
        identities[architecture] = {"manifest_sha256": pin, "kernel_sha256": kernel}
    return {"core_version": version, "revision": revision, "hosted_version": build["hosted_version"],
            "hosted_manifest_sha256": hosted_receipt["manifest_sha256"], "module_sha256": module,
            "native": identities}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rv64-bundle", type=Path, required=True)
    parser.add_argument("--amd64-bundle", type=Path, required=True)
    parser.add_argument("--hosted-bundle", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--revision")
    parser.add_argument("--core-version")
    options = parser.parse_args()
    try:
        report = check_identity(options.hosted_bundle.resolve(), options.manifest_sha256,
                                options.rv64_bundle.resolve(), options.amd64_bundle.resolve(),
                                options.revision, options.core_version)
        print(json.dumps(report, sort_keys=True))
    except (OSError, ValueError, TypeError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
