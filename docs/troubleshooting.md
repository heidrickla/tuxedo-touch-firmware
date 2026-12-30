# Troubleshooting

Start with the component that is having trouble. The weather service is
independent of tuxweb and the Home Assistant integration.

## Weather

| Symptom | What to check |
|---|---|
| Blank weather widget | Test the proxy's current, forecast and sun feeds on the LAN first; follow [setup verification](WEATHER-PROXY-SETUP.md#step-3--verify-on-the-panel). The proxy listens on 10086 by default. |
| Current works but forecast returns 502 | The provider may have missing high/low temperatures (NWS can return only a night period for today). Unknown temperatures are not displayed as 0°F. Try a different supported provider or wait for a complete forecast. |
| Sun feed returns 502 | Missing, invalid or unrepresentable local sunrise/sunset data is rejected. NWS also depends on Open-Meteo for solar times. |
| Sunrise looks unusual | The stock parser requires a compatibility format for two-digit hours and noon/midnight. See [solar compatibility](WEATHER-PROXY-SETUP.md#sunrisesunset-compatibility). |
| Weather does not refresh | Opening the weather screen, a ZIP change or boot can trigger a fetch. The on-screen refresh button was not observed to fetch; cached data may remain. |
| Keyed provider fails to start | Check the exact provider's key option and whether the service user can read the key file. WeatherKit and Home Assistant are stubs. |
| Upstream request fails | The proxy logs the provider and error category, not upstream URLs or keys. Check network access and provider credentials privately. |

## Web server and integration

- The stock firmware can disable every web account after three failed logins;
  recover at the touchscreen. The patched firmware's lock is time-limited.
  tuxweb's browser sign-in has its own per-address backoff. See
  [lockout patch](TUXEDO-LOCKOUT-PATCH.md). Do not repeatedly retry passwords.
- Use HTTPS with your owner-managed certificate authority for production
  connections. See [TLS setup](../tls/README.md).
- For panel state, ECP and Home Assistant connection problems, use the
  integration's [documentation](https://github.com/heidrickla/ha-tuxedo-touch).
- Before any restart or flash, review the dated [recovery instructions](RECOVERY-BACKUP.md)
  and [release history](RELEASES.md). A simulated test is not a physical-panel
  acceptance test.

## Development

| Symptom | Fix |
|---|---|
| `mq_open ... Invalid argument` during the simulated test | Use the isolated IPC namespace in [Development](development.md#try-tuxweb-without-a-panel). |
| `ABORT: no tuxweb at ...` | Build tuxweb, then set `BIN` to the built executable. |
| `skip author-identifier scan` in a clean clone | Expected when no local identifier list exists; see [CI](../ci/README.md). |
| Rust ARM cross-build fails | Check the target and Zig compiler in [tuxweb build](../tuxweb/BUILD.md). |
