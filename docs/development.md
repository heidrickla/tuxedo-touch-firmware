# Development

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
| Regression checks | `ci/README.md` |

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
| tuxweb pages | `emu/ui-serve-test.sh` (see the README example) |
| whole CI from a clean clone | `ci/dryrun.sh` |

## Conventions

- Commit messages follow Conventional Commits: `type(scope): description`.
- The maintainer prefers no agent attribution or co-author trailers in their own commits. External contributors may include attribution; CI does not reject it.
- Never send a verification tool's output to `/dev/null` or gate on a filtered log: judge a check by its exit status.
- Mark a statement `[CONFIRMED]` only after tracing every branch into and out of the mechanism.
- Anything that must work at boot runs under `qemu-user` in a chroot of the extracted root filesystem before it is flashed.
- Example addresses are RFC 5737: the panel is `203.0.113.5`. No real address, MAC or credential goes in a tracked file; `ci/pubscan.py` checks.
