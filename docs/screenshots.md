# Screenshots

The browser pages below are from the real tuxweb executable, not mockups. They
were captured in Chrome at a 420 × 820 CSS-pixel mobile viewport (2× resolution)
on December 30, 2026, using source commit
[`618b935`](https://github.com/heidrickla/tuxedo-touch-firmware/commit/618b935a1d290a2c3a6116158961ea68cd585016),
Rust 1.98.1 and the repository's simulated panel fixture.

| Sign in | Ready to arm |
|---|---|
| ![Sign-in page with empty username and password fields](images/tuxweb-login.png) | ![Disarmed simulated alarm, keypad display and arm buttons](images/tuxweb-status.png) |

| Armed stay | Disarm code pad |
|---|---|
| ![Armed stay and panel-provided exit delay on the simulated keypad](images/tuxweb-armed.png) | ![The disarm code pad, with the code field empty](images/tuxweb-disarm-pad.png) |

The test uses a throwaway `bench` account and fake panel IPC queues inside
isolated user, IPC and network namespaces. Only the synthetic panel was armed;
the code pad was opened but no real code was entered. The plaintext footer is
intentional for the local fixture, not a production configuration. Use HTTPS
with a trusted owner-managed certificate for actual deployment.

The weather feature restores the existing physical touchscreen's widget; it
is not a new tuxweb web page. These screenshots do not represent live weather
or a firmware flash. See [Weather proxy setup](WEATHER-PROXY-SETUP.md) for
provider setup and the independently testable XML feeds.

## Reproduce the bench

Follow [Development](development.md#try-tuxweb-without-a-panel). The existing
`emu/ui-serve-test.sh` uses the same fake account builder and reactive panel
fixture; it checks sign-in, state changes and commands without hardware.
Capture the real browser UI from an isolated loopback-only test server,
never from a real alarm or private account. If the UI has not changed, an
identical recapture is expected rather than a reason to rewrite the image.
