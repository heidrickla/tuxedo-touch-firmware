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

```bash
# Serves HTTP on ports 80 and 10086 (10086 is the port the panel uses).
# No DNS responder needed — the /etc/hosts step below is the delivery path.
sudo python3 weather-proxy.py
```

For an always-on install, a sample [`weather-proxy.service`](../weather-proxy.service)
systemd unit is included. Keep the proxy on your LAN only — do not expose it to
the internet.

### Feeds it serves

| Path | Feed |
|------|------|
| `/<country>/cur/<zip>.xml` | Current conditions |
| `/<country>/for/<zip>.xml` | 5-day forecast |
| `/<country>/sun/<zip>.xml` | Sunrise / sunset |

The proxy geocodes the ZIP once (Nominatim), caches the coordinates, pulls live
data from Open-Meteo, and caches each result ~15 minutes.

Check it directly before touching any panel:

```bash
curl http://<proxy-ip>:10086/US/cur/<zip>.xml
```

You should get XML back.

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

## Optional — DNS instead of /etc/hosts

If you cannot edit `/etc/hosts` (e.g. a deployment where the image is fixed),
`weather-proxy.py --dns --weather-ip <proxy-ip> --upstream-dns <router-ip>`
runs a small DNS responder: it answers the three weather hostnames with
`<proxy-ip>` and forwards everything else to your router. Then point the panel's
DNS at the proxy. This is **not** needed for the `/etc/hosts` path above.

---

## Not covered here

- **Panel date/time (clock sync)** is a separate concern and intentionally out
  of scope for this feature — the panel's clock is nominally driven by the
  VISTA-21iP over the alarm bus (see
  [`TUXEDO-NTP-PROPOSAL.md`](TUXEDO-NTP-PROPOSAL.md)).
