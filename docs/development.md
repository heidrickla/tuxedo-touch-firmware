# Development

For the current feature overview and user-facing guides, see the [README](../README.md).

## Try tuxweb without a panel

From a clean Linux checkout with Python 3.12+, numpy and Git:

```bash
git clone https://github.com/heidrickla/tuxedo-touch-firmware
cd tuxedo-touch-firmware
bash ci/checks.sh
```

The final line should be `all checks passed`. With Rust 1.98.1 and openssl
installed, build the host executable and run the real web server against the
reactive fake panel in an isolated IPC namespace:

```bash
(cd tuxweb && cargo +1.98.1 build --locked)
unshare -Ur --ipc bash -c 'echo 64 > /proc/sys/fs/mqueue/msg_max && BIN=tuxweb/target/debug/tuxweb bash emu/ui-serve-test.sh'
```

Expect `OK ui-serve (plaintext)`. For the TLS case, set `TLS=1` before `BIN=`
inside the quoted command; the fixture generates its own certificate.
See [Screenshots](screenshots.md) for the provenance of the browser captures.
No panel or live credentials are needed.

## Weather proxy development

The proxy uses only the Python standard library. Run offline tests with:

```bash
python3 -m unittest discover -s tests -p test_weather_proxy.py
```

The shared regression gate also runs contributor-attribution tests. The
optional firmware-backed [solar verification harness](WEATHER-PROXY-SETUP.md#sunrisesunset-compatibility)
requires the matching stock ELF obtained separately; it does not contact a
panel. New providers return the normalized local-ISO weather shape and use the
shared builders, not provider-specific panel time formatting. Use sanitized
fixtures and dummy credentials in tests.

## Before you start

- Read `docs/TRAPS.md`. It holds the mechanisms that produced confident wrong answers here: measurement, ARM offset arithmetic, the panel's shell, the build VM, panel safety.
- `TRAPS.md` holds mechanisms, not procedures. Before deriving anything about panel behaviour, grep `docs/` for the noun (`SupervisionLog`, `RESTART`, `budget`). Live-panel procedure is in `docs/PUSH-STREAM-AUTH.md`.
- Regenerate a fact from its executable record before trusting a number written down once.

| Fact | Command |
|---|---|
| supervis event enum, and which events spend relaunch budget | `python3 probe/supervis_events.py <rootfs>/supervis` |
| every patch in `patches.tsv` against the running panel | `./verify-panel.sh <panel>` |
| IPC command dictionary (`commands.tsv`) | `python3 dispatch_tree.py <rootfs>/tuxedo` |

## Where things are

| Topic | File |
|---|---|
| Traps, measurement discipline, panel safety | `docs/TRAPS.md` |
| Live-panel procedure: deploy, rollback, restart budget, recovery | `docs/PUSH-STREAM-AUTH.md` |
| Build and reflash the root filesystem | `docs/TUXEDO-BUILD.md`, `ssh/BUILD.md` |
| tuxweb build and gates | `tuxweb/BUILD.md` |
| Emulation rig and bench tests | `emu/README.md` |
| Leak work: patch table, fix builder, probes | `leakfix/`, `patches.tsv` |
| Release and patch history | `docs/RELEASES.md`, `docs/TUXEDO-FIX-STATUS.md` |
| Replacing the web server | `docs/WEBSERVER-REPLACEMENT.md` |
| Regression checks | [ci/README.md](../ci/README.md) |
| Weather proxy | [Weather setup](WEATHER-PROXY-SETUP.md), `weather-proxy.py` |
| Browser screenshots | [Screenshots](screenshots.md) |

## The panel's relaunch budget

`supervis` allows 24 Barracuda relaunches per boot, then resets the panel in hardware. The count is cumulative over the whole uptime, and `kill -9` spends a unit too. Read it before the first restart:

```bash
ssh -i ~/.ssh/tuxedo_ed25519 root@<panel> 'grep -oE "BARRACUDA_RESTART-[0-9]+" /opt/tuxedo/configuration/SupervisionLog.txt | tail -1'
```

Details: `docs/TRAPS.md` section 6 and `docs/PUSH-STREAM-AUTH.md` R4.

## Checks before a push

| Gate | Command |
|---|---|
| regression checks | `bash ci/checks.sh` (install as a pre-push hook with `ci/install-hooks.sh`) |
| tuxweb | the table in `tuxweb/BUILD.md`: fmt, clippy `-D warnings`, nextest, `cargo deny check`, static ARM cross-build |
| tuxweb pages | `emu/ui-serve-test.sh` (see the isolated example above) |
| whole CI from a clean clone | `ci/dryrun.sh` |

## Conventions

- Commit messages follow Conventional Commits: `type(scope): description`.
- The maintainer prefers no agent attribution or co-author trailers in their own commits. External contributors may include attribution; CI does not reject it.
- Never send a verification tool's output to `/dev/null` or gate on a filtered log: judge a check by its exit status.
- Mark a statement `[CONFIRMED]` only after tracing every branch into and out of the mechanism.
- Anything that must work at boot runs under `qemu-user` in a chroot of the extracted root filesystem before it is flashed.
- Example addresses are RFC 5737: the panel is `203.0.113.5`. No real address, MAC or credential goes in a tracked file; `ci/pubscan.py` checks.
