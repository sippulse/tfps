# Changelog

Releases before 0.4.0 are described on the
[releases page](https://github.com/sippulse/tfps/releases).

## 0.5.0 (2026-12-30)

TFPS now reads SIP over TCP. Thanks to Norm Brandinger, who wrote it.

### Before you upgrade

- **SIP over TCP is now judged**, by the same rules as UDP. Put trunks and other trusted
  peers that use TCP in `ignoreip`, as you did for UDP. To try it first, run with
  `--no-enforce` for a few days and read the `WOULD BLOCK` lines.
- Coming from 0.3.1 or older, read "Before you upgrade" under 0.4.0 too.

### Added

- **SIP over TCP.** TFPS puts the segments of a connection back in order, reads the messages
  in them and judges each one. Copies sent over HEP name the protocol. The `tcp=` blind spot
  now counts only what is not plain SIP, such as TLS. By Norm Brandinger.

### Changed

- The SIP parser is about twice as fast and reads every message as before. By Norm
  Brandinger.

## 0.4.0 (2026-12-30)

Better failed-login detection, fewer wrongful blocks and a safer installer. It also fixes
GHSA-5w8h-vh3q-p35x (moderate). Thanks to ConnexCS for the report.

### Before you upgrade

- **A broken `config.json` now stops the start** (exit code 2). Before, TFPS started with
  the defaults and ignored your `ignoreip`. Check the file first:
  `python3 -m json.tool /etc/tfps/config.json`. Unknown or misspelled fields also count as
  broken; the journal names the problem.
- **A map pinned by another program is used only if you set `drop_map`.** TFPS used to look
  for one at a fixed path. If the startup report of your current version says `shared map`,
  put the path it shows in `drop_map` before upgrading.
- **Display names no longer identify a scanner.** The user agent and the SIP URIs still do.
- **Rejected logins have two labels.** `auth-failed` means the source answered a challenge
  sent to it, so its address is real. `auth-unproven` means it did not, and
  `--no-enforce-one-way` reports it without blocking. Update any alert that matches only
  `auth-failed`.
- **Building from source needs `TFPS_FROM_SOURCE=1`.** A failed download is now an error.
- **Compiling the XDP program by hand needs `-mcpu=v3`.** The installer does it for you.
- `config.json` should be `chmod 600` if it holds your APIBAN key. TFPS warns if it is not.

To try it first, run with `--no-enforce` for a few days and read the `WOULD BLOCK` lines.

### Detection

- Failed logins are also counted in total, so rotating accounts no longer avoids the limit.
- A full peer table no longer switches off the login and registration-scan rules for new
  sources. The least useful entries make room.
- Messages that softswitches accept but TFPS skipped are now read: leading blank lines,
  lower-case versions, extra spaces, bytes that are not UTF-8.
- Folded headers in responses no longer hide a failed login.
- `403` to a REGISTER with credentials counts as a rejected login, towards the total only: it
  can also mean a device limit or a suspended account.
- A valid account can no longer hide extension scanning from the same source.

### Wrongful blocks

- Caller names, ordinary host names and telephone parameters such as `;npdi` no longer
  match the injection and scanner rules.
- An escaped quote in a display name can no longer plant a false URI.
- A shorter block no longer replaces a longer one, and blocks last the right time on a host
  that was suspended, such as a paused virtual machine.

### Installer, feed and service

- The installer ignores the current directory unless it was run from a checkout. Tarballs
  from a URL need https and a checksum.
- Releases are built without write access to the repository and carry a signed provenance
  attestation. INSTALL.md shows how to check it.
- The APIBAN feed is limited in size and pace, and only public addresses are accepted.
- The block log is limited to 600 rows a minute and 500,000 in total.
- The systemd unit has a tighter sandbox.

### Added

- **What blocked sources keep sending.** XDP reports a sample of what it drops, in
  `DROPPED` lines and `tfps_ctl dropped`, with exact totals per source. By Norm Brandinger.
- **HEP v3 forwarding** of SIP messages to a collector such as Homer (`--hep-send`), over
  UDP or TCP, with optional signing. The secret file must be `chmod 600`. By Norm
  Brandinger.
- `SECURITY.md`, with a private way to report vulnerabilities.

### Fixed

- An office is no longer blocked because its phones retransmit while the server is down.
  Five phones used to be enough. The volume rule no longer counts retransmissions,
  and accounts that registered from an address in the last 24 hours no longer count as a scan
  when it asks for them again.
- Packets are judged in the order they happened. In a burst, phones that had just registered
  could be blocked as a scan because the server's answers were read last. This affected only
  builds from `master` after v0.3.1.
- `tfps_ctl unban` holds. The source used to be blocked again by its next REGISTER, because
  the attempts that got it blocked still counted for ten minutes.
- Answers sent by a softswitch on the same host are now captured. By Norm Brandinger.

### Known limits

- A verdict based only on what a source sent can be raised with a forged address. Keep
  trunks in `ignoreip`.
- Large offices belong in `ignoreip`. Fifty authenticated requests in a minute from one
  address block it even if all are accepted, and so do ten or more accounts that register
  from it for the first time at the same instant.
- The installer checks the release checksum, not the attestation.
