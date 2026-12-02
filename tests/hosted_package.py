"""Use an explicit manifest pin before running packaged acceptance binaries."""

from pathlib import Path
import sys

from test_clavenard import ROOT


def add_package_arguments(parser):
    parser.add_argument("--hosted-bundle", type=Path)
    parser.add_argument("--manifest-sha256")


def checked_package(parser, args):
    if args.hosted_bundle is None and args.manifest_sha256 is None:
        return None
    if args.hosted_bundle is None or args.manifest_sha256 is None:
        parser.error("--hosted-bundle and --manifest-sha256 are required together")
    sys.path.insert(0, str(ROOT / "xtask"))
    from hosted_release import verify_bundle
    try:
        bundle = args.hosted_bundle.resolve()
        verify_bundle(bundle, args.manifest_sha256)
        return bundle
    except (OSError, ValueError, TypeError) as error:
        parser.error(str(error))
