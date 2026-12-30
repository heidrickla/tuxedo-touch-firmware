# Building tuxweb

Build from the repository's `tuxweb/` directory on Linux. Use Rust 1.98.1
(the CI toolchain), Zig 0.16 on PATH, and the ARM target:

```bash
rustup target add --toolchain 1.98.1 arm-unknown-linux-musleabi
cargo +1.98.1 build --locked --release --target arm-unknown-linux-musleabi
tools/check-panel-binary target/arm-unknown-linux-musleabi/release/tuxweb
```

For a host build and an isolated browser demo, see
[Development](../docs/development.md#try-tuxweb-without-a-panel).
The [release record](../docs/RELEASES.md) distinguishes source builds from
firmware that has actually been flashed.

**The target is `arm-unknown-linux-musleabi`.** `armv6-unknown-linux-musleabihf`
is not a rustc target — only `arm-*` and `armv7-*` exist.

**`ring` and `aws-lc` need a C compiler with musl headers**, unlike pure-Rust code. `.cargo/config.toml` points `cc-rs` at `tools/armcc` and `tools/armar`, which run zig 0.16 (`zig` on `PATH`). Unset `CC_arm_unknown_linux_musleabi` and `AR_arm_unknown_linux_musleabi` if your shell still exports them: they win over the file. Ubuntu's `arm-linux-gnueabi-gcc` was enough for `ring` alone, but it compiles aws-lc against glibc and the link fails on `open64`, `__stat64_time64` and `__isoc23_strtol`. Linking is still `rust-lld` with `link-self-contained`.

The browser pages, CSS and JS live in `ui/` and are compiled into the binary (`include_str!` in `src/ui.rs`); the binary serves nothing from disk, so a change there needs a rebuild.

Output: `target/arm-unknown-linux-musleabi/release/tuxweb`, ~1.5 MB, `ELF 32-bit
LSB executable, ARM, EABI5, statically linked, stripped`.

## Gates

Run on Linux before a push; CI (`tuxweb` job) runs the same.

| Gate | Command |
|---|---|
| format | `cargo fmt --check` |
| lint | `cargo clippy --locked --all-targets -- -D warnings` |
| test | `cargo nextest run --locked --all-targets` (or local `cargo test --locked --all-targets`) |
| dependencies | `cargo deny check` (`deny.toml`) |
| cross-build | the build above, then `tools/check-panel-binary <binary>`: static ARM |

Code that is tested but not yet called from `main` carries
`#[cfg_attr(not(test), expect(dead_code, ...))]`; the expectation fails the lint once
`main` uses it, so remove the attribute then.
