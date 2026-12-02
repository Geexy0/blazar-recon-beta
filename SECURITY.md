# Security policy

## Authorized use only

Blazar Recon Beta is for **authorized** reconnaissance against systems you own
or have explicit written permission to assess. Unauthorized scanning is not
supported and may be illegal.

## Reporting issues

Please open a GitHub issue for:

- Recon false-starts / SCOPE bugs
- Dashboard privacy / redaction gaps
- Unsafe defaults that weaken `ALWAYS_BLOCK` or SCOPE

Do **not** file issues that ask how to bypass the recon-beta edition gate, attack
out-of-scope hosts, or revive Stage‑2 capabilities on this public tree.

## Secrets

Never commit `logs/`, session files, cookies, or engagement reports. Those paths
are gitignored for a reason.
