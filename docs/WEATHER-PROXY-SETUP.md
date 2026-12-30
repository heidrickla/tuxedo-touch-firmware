# Weather Proxy — Setup

How a Tuxedo Touch WIFI panel gets live weather from a small self-hosted proxy
on your network.

## Background

The panel's weather widget fetches XML feeds from `weather.tuxconnect.info`
(and `weather1` / `weather2`) over HTTP on **TCP port 10086**. Those feeds were
served by Resideo/AlarmNet, which has been shut down, so a stock panel shows no
weather.

[`weather-proxy.py`](../weather-proxy.py) is a drop-in replacement: it serves the
same three feeds, backed by [Open-Meteo](https://open-meteo.com/) (free, no API
key), and you point the panel at it with a single `/etc/hosts` entry — the same
redirect mechanism this image already uses to neutralize the other dead AlarmNet
hosts. No DNS server, no routing changes, no per-panel network config.

> The weather worker opens the **hostname** `weather.tuxconnect.info:10086`
> (confirmed by packet capture) — it never dials the old Resideo IPs. So there
> is nothing to "take over" at the IP layer, and a DNS server is not required;
> `/etc/hosts` alone does the job (NSS resolves `files` before `dns`).

Throughout this guide, `<proxy-ip>` is the LAN IP of the always-on host you run
the proxy on (e.g. `192.0.2.10`), and `<zip>` is your panel's ZIP (e.g. `10001`).

---

## Step 1 — Stand up the proxy

`weather-proxy.py` is Python 3.8+, standard library only. Run it on an always-on
host on your LAN and note that host's IP (that becomes `<proxy-ip>`).

It binds `127.0.0.1:10086` by default (safe), so you must pass your LAN address
for the panel to reach it. Port 10086 is unprivileged — no root needed:

```bash
python3 weather-proxy.py --bind <proxy-ip>          # serves 10086 on the LAN
# add more ports if you want, e.g. a browser-friendly 80:
python3 weather-proxy.py --bind <proxy-ip> --ports 10086,80
```

Supply `--lat <lat> --lon <lon>` to skip ZIP geocoding entirely.

Open-Meteo (keyless) is the default backend. To use another, pass `--provider`
(see [Choosing a provider](#choosing-a-weather-provider) below).

For an always-on install, a sample [`weather-proxy.service`](../weather-proxy.service)
systemd unit is included — it runs unprivileged under `DynamicUser=` in a
locked-down sandbox; set your LAN IP in its `ExecStart`. Keep the proxy on your
LAN only — do not expose it to the internet.

### Feeds it serves

| Path | Feed |
|------|------|
| `/<country>/cur/<zip>.xml` | Current conditions |
| `/<country>/for/<zip>.xml` | 5-day forecast |
| `/<country>/sun/<zip>.xml` | Sunrise / sunset |

The proxy geocodes the ZIP once (Nominatim), caches the coordinates, pulls live
data from the selected provider, and caches each result ~15 minutes.

### Sunrise/sunset compatibility

The V5.3.21.0 stock firmware has a fixed-offset parser: the hour is read
from byte 0 and the minute from byte 2. Its `fetch_today_sun_time()` consumer
adds 12 to the parsed sunset hour, ignoring the AM/PM suffix for numeric
calculations. `CWeatherCities::RefreshScreen()` uses the original text for
its labels. As a result, a visually correct `10:37 AM` formerly produced
10:00 for the panel's numeric sunrise. The proxy preserves standard text
for single-digit hours (`7:24 AM`) and uses a space for two-digit hours
(`10 37 AM`); midnight/noon use `0:MM AM/PM`. The latter formats are an
intentional compatibility compromise until the stock parser is fixed.

The sun feed returns HTTP 502 for missing, malformed, differently dated, or
unrepresentable events (sunrise in the afternoon or sunset in the morning),
rather than supplying a fabricated numeric time. A failed response does not
prove that the panel discards an old cached value. Verify time-based rules
on your own panel before relying on them, particularly after changing time
zones or at extreme latitudes.

The regular CI suite checks all 720 representable sunrise minutes and 720
sunset minutes. For independent verification with a locally obtained and
extracted **stock V5.3.21.0** ELF (not included in the repo), run:

```sh
python3 -m venv /tmp/tuxedo-solar-verify
/tmp/tuxedo-solar-verify/bin/pip install pyelftools unicorn
/tmp/tuxedo-solar-verify/bin/python ci/verify_solar_parser.py /path/to/stock/root/tuxedo
```

This executes the actual ARM numeric conversion slices and time consumer,
with only `strtol` stubbed through the host's libc. It pins the input ELF
SHA-256, checks a known failing colon time, and verifies all 1,440 corrected
individual times. It is not a complete Qt/UI or physical-panel test and
requires no panel access. No vendor binary is redistributed.


Check it directly before touching any panel:

```bash
curl http://<proxy-ip>:10086/US/cur/<zip>.xml
```

You should get XML back.

---

## Choosing a weather provider

Every provider is normalized to the same three feeds, so the panel never sees
the difference. Pick one with `--provider`. **No API key is ever bundled** —
keyed providers read their credential from a flag, a `*-file`, or an environment
variable (prefer the file/env so the key never shows up in `ps`).

| `--provider` | Key? | Notes |
|---|---|---|
| `open-meteo` *(default)* | no | Current + 5-day + sunrise/sunset. Non-commercial. |
| `nws` | no | US only. NWS station obs + forecast. NWS has no sun data, so sunrise/sunset are filled from Open-Meteo for the same coordinates. |
| `wunderground` | yes | The Weather Company v3 by geocode (a modern Weather Underground member key). One current + one daily call cover all three feeds. |
| `weatherapi` | yes | [weatherapi.com](https://www.weatherapi.com/docs/) forecast + astronomy. Check your plan covers 5 forecast days. |
| `weatherkit` | yes | **Stub / opt-in.** Apple WeatherKit; needs the operator's Apple Developer creds + server-side ES256 token signing, and Apple's mandatory attribution verified first. |
| `homeassistant` | yes | **Stub.** Reads a local Home Assistant weather entity + daily forecast; token kept server-side. |

Examples:

```bash
python3 weather-proxy.py --provider nws --bind <proxy-ip>
python3 weather-proxy.py --provider wunderground --bind <proxy-ip> \
        --wu-api-key-file /etc/weather-proxy/wu.key
WEATHERAPI_KEY=... python3 weather-proxy.py --provider weatherapi --bind <proxy-ip>
```

Keyed providers accept `--<name>-key`, `--<name>-key-file`, or the matching
environment variable (`WU_API_KEY`, `WEATHERAPI_KEY`). Home Assistant takes
`--ha-url`, `--ha-token` / `--ha-token-file` (`HA_TOKEN`) and `--ha-entity`.

---

## Step 2 — Point the weather hostnames at the proxy

This image ships `/etc/hosts` with the three weather hostnames **present but
commented out**, alongside the other redirect targets:

```
# Weather proxy. Uncomment these three and set the address ...
#10.0.0.1   weather.tuxconnect.info
#10.0.0.1   weather1.tuxconnect.info
#10.0.0.1   weather2.tuxconnect.info
```

Activate them = uncomment the three lines and set them to `<proxy-ip>`:

```
<proxy-ip>   weather.tuxconnect.info
<proxy-ip>   weather1.tuxconnect.info
<proxy-ip>   weather2.tuxconnect.info
```

Do this one of two ways.

### Option A — Bake it into the image (for a fresh flash)

Edit [`image/etc/hosts`](../image/etc/hosts) so the three weather lines are
uncommented and set to `<proxy-ip>`, then build and flash. A freshly flashed
panel gets weather out of the box, with no per-panel steps.

### Option B — Activate on an already-running panel (no reflash)

Edit `/etc/hosts` on the panel over SSH. The panel's `sed` has no `-i`, so write
through a temp file (replace `<proxy-ip>`):

```sh
sed -e 's|.*weather\.tuxconnect\.info.*|<proxy-ip>   weather.tuxconnect.info|' \
    -e 's|.*weather1\.tuxconnect\.info.*|<proxy-ip>   weather1.tuxconnect.info|' \
    -e 's|.*weather2\.tuxconnect\.info.*|<proxy-ip>   weather2.tuxconnect.info|' \
    /etc/hosts > /tmp/hosts.new && cat /tmp/hosts.new > /etc/hosts
grep weather /etc/hosts        # confirm the three lines now point at <proxy-ip>
```

The change is picked up on the next lookup — no reboot needed to resolve it.

---

## Step 3 — Verify on the panel

The panel refetches weather on **boot**, on a **ZIP change**, and when the
**weather screen is opened**. The on-screen refresh button makes **no** network
call, so use one of those to force a fresh pull. To confirm the panel reaches
the proxy by hostname:

```sh
getent hosts weather.tuxconnect.info                    # -> <proxy-ip>
curl -s http://weather.tuxconnect.info:10086/US/cur/<zip>.xml | head
```

---

## Rollback

Weather delivery is opt-in, so removing it is just undoing Step 2 and stopping
the proxy — the panel firmware is otherwise untouched.

- **Running panel:** re-comment the three weather lines in `/etc/hosts` (prefix
  each with `#`, or restore the shipped values) and the widget returns to its
  stock (dark) state on the next fetch. Nothing else changes.
- **Image:** leave the three weather lines in `image/etc/hosts` commented (their
  shipped state) and reflash.
- **Proxy host:** `sudo systemctl disable --now weather-proxy` (or stop the
  process). No other services were added.

## Data sources & attribution

Each provider carries its own terms. Use the one whose terms fit your use.

- **Open-Meteo** (default): the free API is for **non-commercial** use
  ([terms](https://open-meteo.com/en/terms)); data is CC-BY 4.0
  ([license](https://open-meteo.com/en/license)), credit *"Weather data by
  Open-Meteo.com"*.
- **NWS / NOAA** ([api.weather.gov](https://www.weather.gov/documentation/services-web-api)):
  US-government, public-domain data; the API asks for a descriptive `User-Agent`
  with contact info (`--user-agent`).
- **Weather Underground / The Weather Company**
  ([PWS API](https://www.wunderground.com/pws-api)): governed by your content-
  licensing agreement and the [TWC terms](https://trust.weather.com/privacy/terms-of-use).
- **WeatherAPI.com** ([docs](https://www.weatherapi.com/docs/)): per their terms;
  free plans require attribution to *WeatherAPI.com*.
- **Apple WeatherKit** ([terms](https://developer.apple.com/weatherkit/)):
  attribution is **mandatory** (the Apple Weather mark + legal link). Verify the
  legacy widget can display it before enabling that provider.
- **Geocoding:** [Nominatim / OpenStreetMap](https://operations.osmfoundation.org/policies/nominatim/),
  used only to resolve a ZIP to coordinates. The proxy honours the usage policy:
  ≤1 request/second process-wide, results cached, and a descriptive `User-Agent`
  (override with `--user-agent`); the endpoint is configurable (`--geocoder`),
  and `--lat/--lon` skips it entirely. Geocoding data © OpenStreetMap
  contributors (ODbL).

> The legacy widget has no on-screen credit line, so attribution here is in the
> proxy/startup logs and this doc. If you enable a provider whose terms require a
> **visible** on-device credit (Apple WeatherKit in particular), confirm you can
> satisfy that before using it.

---

## Not covered here

- **Panel date/time (clock sync)** is a separate concern and intentionally out
  of scope for this feature — the panel's clock is nominally driven by the
  VISTA-21iP over the alarm bus (see
  [`TUXEDO-NTP-PROPOSAL.md`](TUXEDO-NTP-PROPOSAL.md)).
