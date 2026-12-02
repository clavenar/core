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
    launcher_manifest = build.get("launcher_manifest_sha256")
    publication_backup = build.get("publication_backup")
    return {"core_version": version, "revision": revision, "hosted_version": build["hosted_version"],
            "hosted_manifest_sha256": hosted_receipt["manifest_sha256"], "module_sha256": module,
            "launcher_manifest_sha256": launcher_manifest,
            "publication_input": build.get("publication_input"),
            "publication_backup": publication_backup, "native": identities}


def run_acceptance(report, options):
    from verify_hosted_service import verify_direct
    from verify_hosted_wasm import verify as verify_wasm
    hosted = options.hosted_bundle.resolve()
    portable = verify_wasm(options.bubblewrap.resolve(), amd64=options.amd64_bundle,
                           rv64=options.rv64_bundle, kvm=options.kvm, hosted_bundle=hosted)
    if portable["module_sha256"] != report["module_sha256"] or len(portable["native"]) != 2:
        raise ValueError("portable result does not cover the approved deployment")
    if report["publication_backup"] in (2, 3):
        archived = portable.get("publication_archive", {})
        result_sha256 = archived.get("output_sha256")
        if any(result["result_sha256"] != result_sha256 for result in portable["native"]):
            raise ValueError("the restored Hosted publication differs from the native portable results")
        if report["publication_input"] == 1:
            handoff = archived.get("handoff", {})
            if (handoff.get("input_sha256") != result_sha256
                    or handoff.get("source_review_sha256") != archived["review_sha256"]
                    or handoff.get("archive_manifest_sha256") != archived["manifest_sha256"]):
                raise ValueError("the Hosted Wasm handoff differs from the approved recovered result")
            if report["publication_backup"] == 3 and not handoff.get("inherited_backup_sha256"):
                raise ValueError("the updated Hosted ledger did not preserve the original publication archive")
    installed = verify_direct(hosted, options.manifest_sha256)
    if installed["manifest_sha256"] != report["hosted_manifest_sha256"]:
        raise ValueError("the installed daemon differs from the approved deployment")
    acceptance = {"portable": portable, "installed": installed}
    if options.hosted_kvm:
        from verify_hosted_machine import verify as verify_machine
        machine = verify_machine(options.amd64_bundle.resolve(), hosted)
        if (machine["bundle_sha256"] != report["native"]["amd64"]["manifest_sha256"]
                or machine["result_sha256"] != portable["native"][1]["result_sha256"]
                or machine["launcher_manifest_sha256"] != report["launcher_manifest_sha256"]):
            raise ValueError("the Hosted Goal Machine differs from the measured paired deployment")
        if report["publication_backup"] in (2, 3):
            archived = machine.get("publication_archive") or {}
            if archived.get("output_sha256") != machine["result_sha256"]:
                raise ValueError("the restored Hosted Goal Machine artifact differs from its guest result")
        acceptance["hosted_kvm"] = machine
    return acceptance


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rv64-bundle", type=Path, required=True)
    parser.add_argument("--amd64-bundle", type=Path, required=True)
    parser.add_argument("--hosted-bundle", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--revision")
    parser.add_argument("--core-version")
    parser.add_argument("--bubblewrap", type=Path, help="execute all three platforms after checking identity")
    parser.add_argument("--kvm", action="store_true", help="use KVM for the AMD64 guest in execution checks")
    parser.add_argument("--hosted-kvm", action="store_true", help="also check a delegated Hosted AMD64 Goal Machine")
    options = parser.parse_args()
    if options.hosted_kvm and options.bubblewrap is None:
        parser.error("--hosted-kvm requires deployment execution with --bubblewrap")
    if options.kvm and options.bubblewrap is None:
        parser.error("--kvm requires an execution check with --bubblewrap")
    try:
        report = check_identity(options.hosted_bundle.resolve(), options.manifest_sha256,
                                options.rv64_bundle.resolve(), options.amd64_bundle.resolve(),
                                options.revision, options.core_version)
        if options.bubblewrap is not None:
            report["acceptance"] = run_acceptance(report, options)
        print(json.dumps(report, sort_keys=True))
    except (OSError, ValueError, TypeError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
