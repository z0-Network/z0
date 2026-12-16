# Security policy

## Reporting a vulnerability

Send reports to security@z0.network. Do not open a public issue for a vulnerability.

Say what you found, which version or commit, and how to reproduce it. A short report is enough. We may ask for more. Plain text and a proof of concept in source form are best.

## In scope

1. The node (`z0d`), the consensus rules and the P2P protocol.
2. The payment and stake relations, the circuits and the proof system as built into a release.
3. The wallet core, the CLI wallet, the exchange wallet server and the desktop wallet.
4. The mining and pool software published by this project.
5. Build and release scripts, and the integrity of released binaries.

Examples: forging a payment or inflating supply, linking the sender or recipient of a payment, a block that splits or stalls nodes, a remote crash, exposure of keys or the recovery phrase, a flaw in a pinned key package.

## Out of scope

1. Anything that needs a compromised user machine.
2. Weaknesses already listed in `docs/known-limitations.md` and `docs/threat-model.md`, unless you show a worse impact than stated there.
3. Denial of service by raw traffic volume.
4. Third-party software and chains that z0 uses, such as Slint, the parent chains and other dependencies. Report those upstream, and tell us as well if z0 is affected.
5. Social engineering and physical attacks.

## What to expect

1. We acknowledge a report within 3 days.
2. We send a first assessment within 10 days.
3. For a confirmed issue that threatens funds or consensus we work on a fix at once and tell you the plan.
4. Please keep the report private until a fix is released or 90 days have passed, whichever comes first. If we need more time we agree a date with you.
5. With your consent we credit you in the release notes.

There is no bounty program, and we do not promise payment for a report.

## Testing

Test on your own nodes or on the test network. Do not attack nodes, pools or servers you do not run, and do not touch other people's funds.
