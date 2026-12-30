#!/usr/bin/env python3
"""
Weather proxy for Tuxedo Touch panels.

Serves the XML weather feeds that the panel's /tuxedo application expects,
backed by Open-Meteo (free, no API key).  Run this on any machine on the
LAN and point the panel's /etc/hosts at it:

    <this-ip>  weather.tuxconnect.info
    <this-ip>  weather1.tuxconnect.info
    <this-ip>  weather2.tuxconnect.info

The panel requests three feeds per ZIP code:

    GET or POST  /<country>/cur/<zip>.xml   current conditions
    GET or POST  /<country>/for/<zip>.xml   5-day forecast
    GET or POST  /<country>/sun/<zip>.xml   sunrise / sunset

This server geocodes the ZIP on first request (via Nominatim), caches the
coordinates, then fetches live weather from Open-Meteo and returns XML in
the format the panel's QXmlStreamReader parser expects.

Usage:
    python3 weather-proxy.py                      # port 80 (needs root/admin)
    python3 weather-proxy.py --port 8080          # unprivileged port
    python3 weather-proxy.py --lat 29.76 --lon -95.37   # skip geocoding
"""

from __future__ import annotations

import argparse
import json
import math
import re
import socket
import socketserver
import struct
import sys
import threading
import time
import xml.etree.ElementTree as ET
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.request import urlopen, Request
from urllib.error import URLError
from urllib.parse import quote

# ---------------------------------------------------------------------------
# Geocoding cache:  zip -> (lat, lon, city, state)
# ---------------------------------------------------------------------------

_geo_cache: dict[str, tuple[float, float, str, str]] = {}
_fixed_coords: tuple[float, float] | None = None


def geocode_zip(zipcode: str, country: str = "us") -> tuple[float, float, str, str]:
    if zipcode in _geo_cache:
        return _geo_cache[zipcode]

    if _fixed_coords:
        result = (_fixed_coords[0], _fixed_coords[1], "", "")
        _geo_cache[zipcode] = result
        return result

    cc = {"us": "us", "ca": "ca"}.get(country.lower(), country.lower())
    url = (
        "https://nominatim.openstreetmap.org/search"
        f"?postalcode={quote(zipcode)}&country={quote(cc)}"
        "&format=json&limit=1&addressdetails=1"
    )
    req = Request(url, headers={"User-Agent": "TuxedoWeatherProxy/1.0"})
    try:
        with urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())
    except (URLError, json.JSONDecodeError, OSError) as exc:
        print(f"geocode failed for {zipcode}: {exc}", file=sys.stderr)
        raise

    if not data:
        raise ValueError(f"no results for ZIP {zipcode}")

    hit = data[0]
    lat = float(hit["lat"])
    lon = float(hit["lon"])
    addr = hit.get("address", {})
    city = addr.get("city") or addr.get("town") or addr.get("village") or ""
    state = addr.get("state", "")
    result = (lat, lon, city, state)
    _geo_cache[zipcode] = result
    return result


# ---------------------------------------------------------------------------
# Open-Meteo fetch
# ---------------------------------------------------------------------------

_weather_cache: dict[str, tuple[float, dict]] = {}
CACHE_TTL = 900  # 15 minutes


def fetch_openmeteo(lat: float, lon: float) -> dict:
    key = f"{lat:.4f},{lon:.4f}"
    now = time.time()
    if key in _weather_cache:
        ts, data = _weather_cache[key]
        if now - ts < CACHE_TTL:
            return data

    url = (
        f"https://api.open-meteo.com/v1/forecast"
        f"?latitude={lat}&longitude={lon}"
        "&current=temperature_2m,relative_humidity_2m,"
        "weather_code,wind_speed_10m,wind_direction_10m"
        "&daily=temperature_2m_max,temperature_2m_min,"
        "weather_code,precipitation_probability_max,"
        "sunrise,sunset"
        "&temperature_unit=fahrenheit"
        "&wind_speed_unit=mph"
        "&timezone=auto"
        "&forecast_days=6"
    )
    req = Request(url, headers={"User-Agent": "TuxedoWeatherProxy/1.0"})
    with urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read())

    _weather_cache[key] = (now, data)
    return data


# ---------------------------------------------------------------------------
# WMO weather code  ->  panel icon number + condition text
# ---------------------------------------------------------------------------

WMO_MAP: dict[int, tuple[int, str]] = {
    0:  (1,  "Sunny"),
    1:  (2,  "Mostly Sunny"),
    2:  (4,  "Mostly Cloudy"),
    3:  (7,  "Cloudy"),
    45: (14, "Fog"),
    48: (14, "Fog"),
    51: (5,  "Light Rain"),
    53: (5,  "Rain"),
    55: (5,  "Heavy Rain"),
    56: (13, "Freezing Drizzle"),
    57: (13, "Freezing Rain"),
    61: (5,  "Light Rain"),
    63: (5,  "Rain"),
    65: (5,  "Heavy Rain"),
    66: (13, "Freezing Rain"),
    67: (13, "Freezing Rain"),
    71: (6,  "Light Snow"),
    73: (12, "Snow"),
    75: (12, "Heavy Snow"),
    77: (12, "Snow"),
    80: (5,  "Rain Showers"),
    81: (5,  "Rain Showers"),
    82: (5,  "Heavy Showers"),
    85: (6,  "Snow Showers"),
    86: (12, "Heavy Snow"),
    95: (9,  "Thunderstorms"),
    96: (9,  "Thunderstorms"),
    99: (9,  "Thunderstorms"),
}


def wmo_to_icon(code: int) -> tuple[int, str]:
    return WMO_MAP.get(code, (7, "Cloudy"))


def degrees_to_compass(deg: float) -> str:
    dirs = ["N", "NNE", "NE", "ENE", "E", "ESE", "SE", "SSE",
            "S", "SSW", "SW", "WSW", "W", "WNW", "NW", "NNW"]
    idx = round(deg / 22.5) % 16
    return dirs[idx]


# ---------------------------------------------------------------------------
# XML builders
# ---------------------------------------------------------------------------

def build_current_xml(weather: dict, city: str, state: str) -> str:
    cur = weather["current"]
    icon_num, condition = wmo_to_icon(cur["weather_code"])
    temp = round(cur["temperature_2m"])
    rhumid = cur["relative_humidity_2m"]
    wspeed = round(cur["wind_speed_10m"])
    wdir = degrees_to_compass(cur["wind_direction_10m"])

    root = ET.Element("current")
    ET.SubElement(root, "location").text = f"{city or 'Unknown City'}, {state}"
    ET.SubElement(root, "temp").text = str(temp)
    ET.SubElement(root, "rhumid").text = str(rhumid)
    ET.SubElement(root, "wind_dir").text = wdir
    ET.SubElement(root, "windspeed").text = str(wspeed)
    ET.SubElement(root, "icon").text = str(icon_num)

    return _xml_to_string(root)


def build_forecast_xml(weather: dict) -> str:
    daily = weather["daily"]
    root = ET.Element("forecast")

    for i in range(min(5, len(daily["time"]))):
        day_el = ET.SubElement(root, "day")
        hi = round(daily["temperature_2m_max"][i])
        lo = round(daily["temperature_2m_min"][i])
        icon_num, condition = wmo_to_icon(daily["weather_code"][i])

        # The firmware's forecast parser (disassembled at 0x58ef8) reads a
        # <name> label per <day> and shows it under each tile; without it tiles
        # 1-3 were blank (tile 0 renders "Today"). It reads name/high/low/icon
        # in that order and ignores <pop>. Use the weekday abbreviation.
        name = "Today" if i == 0 else _weekday_abbr(daily["time"][i])
        ET.SubElement(day_el, "name").text = name
        ET.SubElement(day_el, "high").text = str(hi)
        ET.SubElement(day_el, "low").text = str(lo)
        ET.SubElement(day_el, "icon").text = str(icon_num)

    return _xml_to_string(root)


def _weekday_abbr(iso: str) -> str:
    """ISO date -> 3-letter weekday (e.g. 'Wed'); '' on bad input."""
    try:
        return time.strftime("%a", time.strptime(iso.split("T")[0], "%Y-%m-%d"))
    except (ValueError, IndexError):
        return ""


def build_sun_xml(weather: dict) -> str:
    daily = weather["daily"]

    # The firmware's sun/astronomy parser (disassembled) routes the feed by the
    # substring "city", then walks a <day> element reading <date>, <sunrise> and
    # <sunset> child elements. The time values are parsed as "H:MM ..." with the
    # hour at offset 0 and the minute at a FIXED offset +2, so the hour must be a
    # single digit (no leading zero); _iso_to_12h already yields e.g. "7:24 AM".
    # A plain <sun> root is never routed to a parser (hence sunrise/sunset stayed
    # blank and the panel sat on "Requesting weather data").
    root = ET.Element("city")
    day_el = ET.SubElement(root, "day")

    sunrise_iso = daily["sunrise"][0] if daily["sunrise"] else ""
    sunset_iso = daily["sunset"][0] if daily["sunset"] else ""

    ET.SubElement(day_el, "date").text = sunrise_iso.split("T")[0] if sunrise_iso else ""
    ET.SubElement(day_el, "sunrise").text = _iso_to_12h(sunrise_iso)
    ET.SubElement(day_el, "sunset").text = _iso_to_12h(sunset_iso)

    return _xml_to_string(root)


def _iso_to_12h(iso: str) -> str:
    if not iso:
        return "N/A"
    try:
        parts = iso.split("T")
        hm = parts[1] if len(parts) > 1 else parts[0]
        h, m = int(hm.split(":")[0]), int(hm.split(":")[1])
        ap = "AM" if h < 12 else "PM"
        h12 = h % 12 or 12
        return f"{h12}:{m:02d} {ap}"
    except (ValueError, IndexError):
        return "N/A"


def _xml_to_string(root: ET.Element) -> str:
    return ET.tostring(root, encoding="unicode")


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------

_PATH_RE = re.compile(
    r"^/([a-z]{2})/(cur|for|sun)/(\d{4,10})\.xml$", re.IGNORECASE
)


class WeatherHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _log_raw(self, body=b""):
        hdrs = "".join(f"\n    {k}: {v}" for k, v in self.headers.items())
        extra = f"\n    [body {len(body)}B] {body!r}" if body else ""
        print(f"[{self.log_date_time_string()}] {self.client_address[0]} "
              f"RAW: {self.command} {self.path} {self.request_version}"
              f"{hdrs}{extra}", file=sys.stderr, flush=True)

    def do_GET(self):
        self._log_raw()
        self._handle()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length) if length > 0 else b""
        self._log_raw(body)
        self._handle()

    def _handle(self):
        m = _PATH_RE.match(self.path)
        if not m:
            print(f"  -> 404 (no match for {self.path})", file=sys.stderr, flush=True)
            self.send_error(404, "Not Found")
            return

        country, feed, zipcode = m.group(1), m.group(2), m.group(3)

        try:
            lat, lon, city, state = geocode_zip(zipcode, country)
            weather = fetch_openmeteo(lat, lon)
        except Exception as exc:
            print(f"error serving {self.path}: {exc}", file=sys.stderr)
            self.send_error(502, "Weather backend unavailable")
            return

        if feed == "cur":
            body = build_current_xml(weather, city, state)
        elif feed == "for":
            body = build_forecast_xml(weather)
        elif feed == "sun":
            body = build_sun_xml(weather)
        else:
            self.send_error(404, "Unknown feed")
            return

        payload = body.encode("utf-8")
        # Write a minimal raw HTTP response. The panel's /tuxedo weather worker
        # reads into a small fixed buffer and does not parse Content-Length; it
        # reads until the connection closes. So: keep headers tiny (no Server/
        # Date) and close the connection after sending.
        head = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/xml\r\n"
            b"Content-Length: " + str(len(payload)).encode("ascii") + b"\r\n"
            b"Connection: close\r\n"
            b"\r\n"
        )
        self.close_connection = True
        self.wfile.write(head + payload)
        print(f"  -> 200 {feed} ({len(head) + len(payload)}B total, "
              f"{len(payload)}B body)", file=sys.stderr, flush=True)

    def log_message(self, fmt, *args):
        msg = fmt % args
        print(f"[{self.log_date_time_string()}] {self.client_address[0]} "
              f"{self.requestline} -> {msg}", file=sys.stderr)


# ---------------------------------------------------------------------------
# DNS responder (optional)
#
# Weather delivery normally uses the panel's /etc/hosts, which maps the weather
# hostnames to this proxy (NSS checks `files` before `dns`), so NO DNS server is
# required -- this is the path the panels use.  This responder is an OPTIONAL
# alternative for setups that cannot bake /etc/hosts: point the panel's DNS at
# this host and it answers the weather hostnames with our own IP and forwards
# everything else to the real upstream.
# ---------------------------------------------------------------------------

_DNS_HOSTS = {
    "weather.tuxconnect.info",
    "weather1.tuxconnect.info",
    "weather2.tuxconnect.info",
}
_DNS_WEATHER_IP = ""   # set at runtime from --weather-ip
_DNS_UPSTREAM = ""     # set at runtime from --upstream-dns


def _dns_qname(data: bytes):
    """Return (name, offset_after_qname). Offset is where QTYPE/QCLASS begin."""
    i = 12
    labels = []
    while i < len(data):
        n = data[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0:          # compression pointer -- not expected in a query
            return None, i
        labels.append(data[i + 1:i + 1 + n].decode("latin1", "replace"))
        i += 1 + n
    return ".".join(labels), i


def _dns_build_a(query: bytes, end_q: int, ip: str) -> bytes:
    tid = query[:2]
    flags = b"\x81\x80"                       # response, RD+RA, no error
    counts = b"\x00\x01\x00\x01\x00\x00\x00\x00"   # QD=1 AN=1 NS=0 AR=0
    question = query[12:end_q + 4]            # qname + qtype(2) + qclass(2)
    answer = (b"\xc0\x0c"                     # pointer to the question name
              b"\x00\x01\x00\x01"             # TYPE=A CLASS=IN
              b"\x00\x00\x00\x3c"             # TTL=60
              b"\x00\x04" + socket.inet_aton(ip))
    return tid + flags + counts + question + answer


class _DNSHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        if len(data) < 12:
            return
        name, end = _dns_qname(data)
        qtype = None
        if name is not None and end + 4 <= len(data):
            qtype, _qclass = struct.unpack_from(">HH", data, end)
        if name and qtype == 1 and name.lower() in _DNS_HOSTS:
            sock.sendto(_dns_build_a(data, end, _DNS_WEATHER_IP), self.client_address)
            print(f"[dns] {self.client_address[0]} {name} A -> {_DNS_WEATHER_IP}",
                  file=sys.stderr, flush=True)
            return
        # forward everything else to the real upstream, relay the reply
        fwd = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            fwd.settimeout(3)
            fwd.sendto(data, (_DNS_UPSTREAM, 53))
            reply, _ = fwd.recvfrom(4096)
            sock.sendto(reply, self.client_address)
        except Exception as exc:
            print(f"[dns] forward failed for {name!r}: {exc}", file=sys.stderr, flush=True)
        finally:
            fwd.close()


class _ThreadingUDPServer(socketserver.ThreadingMixIn, socketserver.UDPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_dns(bind: str, port: int, weather_ip: str, upstream: str):
    global _DNS_WEATHER_IP, _DNS_UPSTREAM
    _DNS_WEATHER_IP = weather_ip
    _DNS_UPSTREAM = upstream
    srv = _ThreadingUDPServer((bind, port), _DNSHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"DNS responder on {bind}:{port} "
          f"(weather hosts -> {weather_ip}, forward -> {upstream})",
          file=sys.stderr, flush=True)
    return srv


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description="Weather proxy for Tuxedo Touch")
    ap.add_argument("--port", type=int, default=80,
                    help="legacy single HTTP port (merged into --ports)")
    ap.add_argument("--ports", default="",
                    help="comma-separated HTTP ports to serve weather on; "
                         "default includes 80 and 10086 (the Tuxedo weather port)")
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--lat", type=float, help="fixed latitude (skip geocoding)")
    ap.add_argument("--lon", type=float, help="fixed longitude (skip geocoding)")
    ap.add_argument("--dns", action="store_true",
                    help="also run a DNS responder (weather hosts -> --weather-ip)")
    ap.add_argument("--dns-port", type=int, default=53)
    ap.add_argument("--dns-bind", default="",
                    help="address the DNS responder binds (default: --weather-ip)")
    ap.add_argument("--weather-ip", default="",
                    help="with --dns: IP returned for the weather hostnames "
                         "(this proxy's LAN IP). Required when --dns is set.")
    ap.add_argument("--upstream-dns", default="",
                    help="with --dns: forward non-weather DNS queries here "
                         "(usually your router). Required when --dns is set.")
    args = ap.parse_args()

    global _fixed_coords
    if args.lat is not None and args.lon is not None:
        _fixed_coords = (args.lat, args.lon)
        print(f"using fixed coordinates: {args.lat}, {args.lon}", file=sys.stderr)

    if args.dns:
        # The DNS responder is optional; the panels normally reach the proxy
        # via /etc/hosts and need no DNS server. If you do enable it, both
        # addresses must be supplied (nothing is baked in).
        if not args.weather_ip or not args.upstream_dns:
            ap.error("--dns requires --weather-ip (this proxy's LAN IP) "
                     "and --upstream-dns (your router)")
        # Bind DNS to the proxy's own LAN IP (not 0.0.0.0) to avoid clashing
        # with a local stub resolver (systemd-resolved) on 127.0.0.x:53.
        dns_bind = args.dns_bind or args.weather_ip
        start_dns(dns_bind, args.dns_port, args.weather_ip, args.upstream_dns)

    # The Tuxedo weather worker connects to the weather host on port 10086
    # (confirmed by packet capture: the panel opens weather.tuxconnect.info:10086,
    # not :80). Serve every port in --ports so both the panel (10086) and manual
    # curl/health checks (80) are answered.
    if args.ports.strip():
        tokens = args.ports.split(",")
    else:
        # Default: the legacy --port (80) plus 10086, the port the Tuxedo
        # weather worker actually connects to.
        tokens = [str(args.port), "10086"]
    http_ports = []
    for tok in tokens:
        tok = tok.strip()
        if tok and int(tok) not in http_ports:
            http_ports.append(int(tok))

    servers = []
    for p in http_ports:
        srv = HTTPServer((args.bind, p), WeatherHandler)
        servers.append(srv)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        print(f"weather proxy listening on {args.bind}:{p}", file=sys.stderr)

    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    for srv in servers:
        srv.server_close()


if __name__ == "__main__":
    main()
