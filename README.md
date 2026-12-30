# Honeywell Tuxedo Touch WIFI firmware

[![Checks](https://github.com/heidrickla/tuxedo-touch-firmware/actions/workflows/ci.yml/badge.svg)](https://github.com/heidrickla/tuxedo-touch-firmware/actions/workflows/ci.yml) [![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)

Keep a Honeywell Tuxedo Touch WIFI useful on your local network with patched firmware, a Rust replacement web server (tuxweb), and an optional self-hosted weather proxy. No cloud account is required for local panel control.

| Status | Armed stay |
|---|---|
| ![tuxweb showing a simulated disarmed panel ready to arm](docs/images/tuxweb-status.png) | ![tuxweb showing a simulated armed stay panel and exit delay](docs/images/tuxweb-armed.png) |

The actual tuxweb browser UI running against a simulated panel. See [all screenshots](docs/screenshots.md).

## Get started

| If you want to… | Start here |
|---|---|
| Connect an existing panel to Home Assistant | [Honeywell Tuxedo Touch for Home Assistant](https://github.com/heidrickla/ha-tuxedo-touch) |
| Restore the touchscreen's weather widget | [Weather proxy setup](docs/WEATHER-PROXY-SETUP.md); a separate LAN service, no tuxweb replacement required |
| Try tuxweb without hardware | [Local demo and checks](docs/development.md#try-tuxweb-without-a-panel) |
| Build custom firmware for a compatible panel | [Firmware build and recovery](docs/TUXEDO-BUILD.md), [release/verification history](docs/RELEASES.md) and [backup and recovery](docs/RECOVERY-BACKUP.md) |

This is a source project, not an official Resideo update. The vendor firmware image is not bundled; obtain the matching stock image separately. Back up the panel and make sure touchscreen recovery is available before any firmware change.

## Requirements

| Need | Detail |
|---|---|
| Device | Honeywell Tuxedo Touch WIFI, stock `TUXW_V5.3.21.0_VA`; verified on a VISTA-21iP |
| Network | Local network; keep the panel and optional proxy off the public internet |
| Weather proxy | Always-on LAN host; Python 3.12+ recommended (standard library only); a provider key only when required |
| Development | Linux, Python 3.12+, numpy, Git; Rust 1.98.1 and the tools in [tuxweb build](tuxweb/BUILD.md) for the web server |
| Firmware work | Matching stock image and a recovery plan; [build documentation](docs/TUXEDO-BUILD.md) explains the additional tools |

## What you get

| Feature | What it does |
|---|---|
| Patched firmware | Reproducible stock-image patch set, including fixes to web login and the event stream |
| tuxweb | Local browser sign-in, status, keypad display, live changes and arm/disarm controls |
| Integration API | Compatible alarm state API and authenticated push stream for Home Assistant; owner-managed TLS and certificates |
| Weather widget | Current conditions, up to five forecast days, sunrise and sunset via a separate host |
| Development tools | Firmware extraction/build verification, offline regression fixtures and a simulated panel |

The weather proxy supports Open-Meteo (default, no key), NWS (US only, no key; solar times from Open-Meteo), Weather Underground / The Weather Company, and WeatherAPI.com. Apple WeatherKit and Home Assistant weather backends are **not implemented** yet. See [provider setup and limitations](docs/WEATHER-PROXY-SETUP.md#choosing-a-weather-provider).

## Documentation

| Page | Covers |
|---|---|
| [Weather proxy setup](docs/WEATHER-PROXY-SETUP.md) | Installation, provider keys, local configuration, verification and rollback |
| [Screenshots](docs/screenshots.md) | Actual browser screens from a simulated panel, with capture provenance |
| [Reference](docs/reference.md) | Features, supported behavior, limitations, tools and engineering document index |
| [Troubleshooting](docs/troubleshooting.md) | Weather errors, login behavior, browser and local build problems |
| [Development](docs/development.md) | Quick start, simulated panel, tests, contribution and publishing conventions |
| [Build and recovery](docs/TUXEDO-BUILD.md) | Stock image, build and verification process |
| [Release history](docs/RELEASES.md) | Previously flashed builds and distinct source-only changes |
| [Issues](https://github.com/heidrickla/tuxedo-touch-firmware/issues) | Bug reports and requests |
| [License](LICENSE) | GPL-3.0 |

Thanks to [Mark (@mark-ramsey-ri)](https://github.com/mark-ramsey-ri) for the weather proxy and provider framework ([#2](https://github.com/heidrickla/tuxedo-touch-firmware/pull/2), [#4](https://github.com/heidrickla/tuxedo-touch-firmware/pull/4)).
