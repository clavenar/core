# Security

## Report a vulnerability

Use the repository's private vulnerability form when it is available. If
the form is unavailable, contact a maintainer directly or open an issue
asking where to send a confidential report. Keep issue titles and comments
limited to that contact request. [GitHub private reporting](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately)

Include the Core version and revision, the affected Native, Hosted or
Virtual profile, and the release manifest digest when available. Describe
the affected security boundary and observed behavior. Send relevant logs
privately with credentials and unrelated goal data removed.

## Coordinate a fix

Keep the report and remediation review private while determining which
release manifests and deployment profiles are affected. Review the fix
against that scope and retain the evidence for the exact revision.
[GitHub repository advisories](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/fix-reported-vulnerabilities/create-repository-advisory)

Build signed replacement packages and verify their affected deployment,
upgrade and recovery paths. Use a signed withdrawal list when an affected
manifest should stop being accepted. Check the replacement with the same
list before publishing it. Hosted operators can rehearse the selection or
rollback against the stopped ledger using `--dry-run`.
[Paired release verification](README.md#verify-one-deployment-revision) ·
[Hosted release selection](README.md#switch-or-roll-back-an-installed-hosted-release)

Coordinate the advisory with the fixed release. Identify the affected
versions, replacement manifest digests, and any backup or recovery steps
operators need to take. Include the scope of the independent review in the
supported release records. [Coordinated disclosure](https://docs.github.com/en/enterprise-cloud@latest/code-security/concepts/vulnerability-reporting-and-management/coordinated-disclosure)

## Withdraw a release

Release operators can sign a withdrawal list containing the SHA-256 digests
of the affected release checksum manifests. Set `manifest_digest` to the
digest of a withdrawn `SHA256SUMS`, `withdrawals` to a new output path and
`withdrawal_signing_key` to the authorized Ed25519 signing key.

```sh
python3 - "$manifest_digest" > "$withdrawals" <<'PY'
import json
import sys

print(json.dumps({"version": 1, "withdrawn_manifests": sys.argv[1:]}))
PY
ssh-keygen -Y sign -f "$withdrawal_signing_key" -n release-withdrawals-v1@clavenar.com "$withdrawals"
```

Keep the `.sig` file beside the list. Distribute the signed pair together
with the approved digest of the list. Provide the current list and its
approved public key as `--release-withdrawals FILE` and
`--release-withdrawals-publisher-key PUBLIC_KEY`. The Native launcher,
Hosted installer and paired deployment verifier refuse a release whose
manifest digest appears in the list. Hosted also checks the list before
selecting an installed release or rolling back to it. Approved Hosted
operations and leased Native machines record the list's digest.

Pass `--release-withdrawals-sha256 DIGEST` to require the exact list you
approved. The launcher, installer and verifiers check that digest and
the signature. Offline deployment review records the list applied at
review time in `reviewed_release_withdrawals_sha256`.

The Hosted `--machine-profile` command also accepts the withdrawal options.
It pins the list, signature and publisher key in the Goal Machine profile.
The daemon retains private copies, and the measured launcher checks the list
before booting the guest. Generate and load a profile with the current list
when applying a withdrawal to Hosted Goal Machines.

Supply the same withdrawal options when saving or restoring a Virtual
snapshot. The verifier checks the selected native release before boot or
resume and records the applied withdrawal list's digest. This also applies
when restoring one profile from a signed qualification archive.
