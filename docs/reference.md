# Reference

Current user-facing behavior of the firmware source, tuxweb and the weather
proxy. The linked engineering records preserve dated experiments and should
not be read as claims about the currently installed version of a panel.

## Web server

tuxweb is a static ARM replacement for Barracuda, not a replacement for the
panel's alarm bus or touchscreen application. Its browser pages are compiled
from `tuxweb/ui/` and use the panel's web accounts.

| Feature | Behavior |
|---|---|
| Live status | Status, keypad LCD, countdown reported by the panel, link/offline warnings and zone information when available |
| Commands | Arm stay, away or instant; disarm uses the code pad. The interface waits for the panel's state rather than inventing a timer. |
| Session protection | HttpOnly, Secure and SameSite=Strict cookie; same-origin and CSRF checks for commands; sign-in backoff |
| API | Compatible status and arm/disarm calls, capability discovery, certificate installation and authenticated event stream |
| TLS | rustls, owner-controlled certificates and current source support for hybrid post-quantum key exchange with compatible clients |
| Integration | [Home Assistant integration](https://github.com/heidrickla/ha-tuxedo-touch); see its firmware and certificate guide |

The local browser screens are shown in [Screenshots](screenshots.md). The
browser UI and certificate-renewal changes are available in source: the
[release record](RELEASES.md) and [design/stage record](WEBSERVER-REPLACEMENT.md)
distinguish what has actually been flashed and verified. Do not assume a
successful CI run changes a physical panel.

## Weather

The optional weather proxy supplies the existing touchscreen weather widget.
It is not a weather page in tuxweb. It supports four implemented providers;
WeatherKit and Home Assistant are documented stubs. Setup, provider-specific
settings, error behavior and solar-time compatibility are in
[Weather proxy setup](WEATHER-PROXY-SETUP.md). The numeric solar parser has been
verified offline against stock ARM instructions, not a full physical-panel UI
or cached-weather test.

## Tools

| Tool | Purpose |
|---|---|
| `weather-proxy.py` | Local weather feeds and provider selection |
| `weather-proxy.service` | Optional unprivileged systemd service example |
| `tuxedo_push.py` | Read and decode event stream status |
| `tuxedo_api_console.py`, `tuxedo_console.py` | API and virtual-console clients |
| `tuxedo_status_probe.py`, `tuxedo_wake_experiment.py` | Status diagnostics and recorded experiments |
| `fw_extract.py`, `tuxedo_jffs2.py`, `tuxedo_jffs2_extract.py`, `tuxedo_hdr.py` | Inspect, extract and verify firmware images |
| `patches.tsv`, `apply-patches.py`, `build-image.sh` | Authoritative 285-site patch set (P1–P16) and reproducible image build |
| `push-image.sh`, `verify-panel.sh` | Staging and verification on compatible, owner-controlled hardware; see recovery guidance first |
| `commands.tsv`, `dispatch_tree.py` | IPC command dictionary and generation |
| `tls/tuxedo-ca.py` | Owner-managed certificate authority |
| `emu/`, `ci/` | Isolated fixtures and regression checks |

Never include real panel credentials, addresses, certificate keys or
provider secrets in screenshots, examples or commits.

## Engineering records

These are detailed, dated records, not installation instructions for new users.
The latest verified result or correction supersedes earlier observations.
The primary README and this reference describe current source; see
[release history](RELEASES.md) for deployed versions.

| Page | Covers |
|---|---|
| [Original research overview](TUXEDO-README.md) | Early conclusions and retractions |
| [Findings](TUXEDO-FINDINGS.md) | Status behavior and evidence |
| [Home Assistant enrichment](TUXEDO-HA-ENRICHMENT.md) | Integration and live data evidence |
| [Firmware internals](TUXEDO-FIRMWARE.md) | Image, flasher, kernel and OTA |
| [Build](TUXEDO-BUILD.md) | Source image and verification |
| [Patch release history](RELEASES.md) | Shipped, flashed and verified builds |
| [Web server replacement](WEBSERVER-REPLACEMENT.md) | Design, implementation stages and verification |
| [Push stream authentication](PUSH-STREAM-AUTH.md) | Patch design and dated operational evidence |
| [Verified findings](TUXEDO-VERIFIED.md), [audit bugs](TUXEDO-AUDIT-BUGS.md) | Security findings and review |
| [Lockout patch](TUXEDO-LOCKOUT-PATCH.md), [fix status](TUXEDO-FIX-STATUS.md) | Login fix and bug disposition |
| [Virtual console](TUXEDO-VIRTUAL-CONSOLE-BUGS.md), [zone data](TUXEDO-ZONE-PROGRAMMING.md) | Console and descriptor behavior |
| [Clock proposal](TUXEDO-NTP-PROPOSAL.md) | Date and time research, separate from weather |
| [Config exposure](CONFIG-EXPOSURE.md), [services](SERVICES-6800-9443.md), [outbound network](PANEL-OUTBOUND.md) | Service and configuration research |
| [Vendor tools](NEUTERED-TOOLS.md), [userland](MODERN-USERLAND.md), [kernel](KERNEL-VERDICT.md), [allocator](ALLOCATOR-REWORK.md) | Platform assessments |
| [Recovery baseline](RECOVERY-BACKUP.md), [live results](LIVE-RESULTS.md), [traps](TRAPS.md) | Recovery and measured results, including corrections |
| [Decompiler](DECOMPILER.md) | Analysis tool setup |
| [TLS threat model](../tls/THREAT-MODEL.md), [TLS setup](../tls/README.md) | TLS architecture and certificate management |
| [Build tuxweb](../tuxweb/BUILD.md), [emulator](../emu/README.md), [CI](../ci/README.md) | Toolchain, bench and checks |
