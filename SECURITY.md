# Security policy

## Reporting a vulnerability

Please report it privately, not in a public issue or pull request:

**[Report a vulnerability](https://github.com/sippulse/tfps/security/advisories/new)**

This opens a draft advisory that only you and the maintainers can see. It needs a GitHub
account.

Useful things to include:

- the TFPS version or commit, and the kernel and distribution
- what an attacker has to send or control, and what they get
- the packets, a capture or a test that shows it, with customer data removed

We will work on the fix with you in the advisory, agree on a publication date, and credit
you unless you ask us not to.

## Supported versions

Fixes go into the latest release. There are no maintenance branches for older versions.

## What counts

Reports we want include:

- traffic that gets past a rule that should have caught it
- traffic that gets a legitimate source blocked
- anything that crashes, stalls or exhausts the daemon from the network
- problems in the installer, the release files or the APIBAN feed handling
- a local user gaining access through TFPS

These are known limits:

- **Spoofed source addresses.** SIP over UDP lets a sender forge its address, so a verdict
  based only on what a source sent can be raised against somebody else. List trunks and
  important peers in `ignoreip`. `--no-enforce-one-way` reports such verdicts without
  blocking.
- **SIP over TLS and IPv6** are not inspected. SIP over TCP is, except when a sender hides it
  on purpose with segments the softswitch rejects.

If a forged packet gets an address in `ignoreip` blocked, or gets any address blocked while
`--no-enforce-one-way` is on, that is a vulnerability. Please report it.
