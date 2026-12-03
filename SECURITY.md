# Security

Use GitHub private vulnerability reporting if it is enabled on this repository.
Keep suspected vulnerabilities and sensitive reproduction details out of public
issues and pull requests while maintainers investigate.

## Withdraw a release

Release operators can sign a withdrawal list containing the SHA-256 digests
of the affected release checksum manifests. Set `manifest_digest` to the
digest of a withdrawn `SHA256SUMS`, `withdrawals` to the output path and
`withdrawal_signing_key` to the authorized Ed25519 signing key.

```sh
python3 - "$manifest_digest" > "$withdrawals" <<'PY'
import json
import sys

print(json.dumps({"version": 1, "withdrawn_manifests": sys.argv[1:]}))
PY
ssh-keygen -Y sign -f "$withdrawal_signing_key" -n release-withdrawals-v1@clavenar.com "$withdrawals"
```

Keep the `.sig` file beside the list. Provide the current list and its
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
