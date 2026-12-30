#!/usr/bin/env python3
"""
Weather proxy for Tuxedo Touch panels.

Serves the three XML weather feeds the panel's /tuxedo app expects, backed by
Open-Meteo (free, no API key). Run it on a LAN host and point the panel's
/etc/hosts at it (see docs/WEATHER-PROXY-SETUP.md):

    <this-ip>  weather.tuxconnect.info
    <this-ip>  weather1.tuxconnect.info
    <this-ip>  weather2.tuxconnect.info

Feeds (per country + ZIP):

    GET or POST  /<country>/cur/<zip>.xml   current conditions
    GET or POST  /<country>/for/<zip>.xml   5-day forecast
    GET or POST  /<country>/sun/<zip>.xml   sunrise / sunset

Data sources & attribution
--------------------------
* Weather:   Open-Meteo (https://open-meteo.com). The free API is for
             NON-COMMERCIAL use (https://open-meteo.com/en/terms); the data is
             licensed CC-BY 4.0 (https://open-meteo.com/en/license) and requires
             attribution: "Weather data by Open-Meteo.com".
* Geocoding: Nominatim / OpenStreetMap, only when a ZIP must be resolved
             (https://operations.osmfoundation.org/policies/nominatim/). This
             proxy honours the policy: at most ~1 request/second process-wide
             (enforced below), results are cached, a descriptive User-Agent is
             sent (override with --user-agent), and the endpoint is configurable
             (--geocoder). Geocoding data (c) OpenStreetMap contributors, ODbL.
             Pass --lat/--lon to skip geocoding entirely.

Safe defaults: the server binds 127.0.0.1:10086. For a panel to reach it, bind
the LAN address explicitly, e.g. --bind 192.0.2.10. --ports adds ports
(e.g. --ports 10086,80).

Usage:
    python3 weather-proxy.py --bind 192.0.2.10
    python3 weather-proxy.py --lat 29.76 --lon -95.37 --bind 192.0.2.10
"""

from __future__ import annotations

import argparse
from datetime import datetime
import json
import re
import sys
import threading
import time
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

# --- tunables ---------------------------------------------------------------
DEFAULT_PORT = 10086        # the port the panel's weather worker connects to
DEFAULT_BIND = "127.0.0.1"  # safe default; pass --bind <lan-ip> for the panel
MAX_WORKERS = 8             # cap concurrent request threads
SOCKET_TIMEOUT = 5          # per-connection idle timeout (seconds)
MAX_BODY = 4096             # POST body cap (bytes)
CACHE_TTL = 900             # weather cache lifetime (15 minutes)
MAX_CACHE = 256             # bound each cache / lock map
NOMINATIM_MIN_INTERVAL = 1.0  # min seconds between geocode calls (policy)

# Overridable at runtime (see main()).
USER_AGENT = "TuxedoWeatherProxy/1.0 (+https://github.com/heidrickla/tuxedo-touch-firmware)"
GEOCODER_URL = "https://nominatim.openstreetmap.org/search"
OPENMETEO_URL = "https://api.open-meteo.com/v1/forecast"

ATTRIBUTION = ("Weather data by Open-Meteo.com (CC-BY 4.0); "
               "geocoding (c) OpenStreetMap contributors (ODbL)")


# ---------------------------------------------------------------------------
# Shared caches (thread-safe, bounded) + per-key coalescing locks
# ---------------------------------------------------------------------------

_cache_lock = threading.Lock()
_geo_cache: dict[tuple[str, str], tuple[float, float, str, str]] = {}
_weather_cache: dict[tuple[float, float], tuple[float, dict]] = {}
_key_locks: dict[tuple, threading.Lock] = {}
_fixed_coords: tuple[float, float] | None = None

_nominatim_lock = threading.Lock()
_nominatim_last = 0.0


def _bound(d: dict) -> None:
    """Evict oldest insertions so the map stays under MAX_CACHE."""
    while len(d) > MAX_CACHE:
        d.pop(next(iter(d)))


def _key_lock(key: tuple) -> threading.Lock:
    """One lock per cache key, so concurrent work for the same key coalesces."""
    with _cache_lock:
        lk = _key_locks.get(key)
        if lk is None:
            lk = threading.Lock()
            _key_locks[key] = lk
            _bound(_key_locks)
        return lk


# ---------------------------------------------------------------------------
# Geocoding: (country, zip) -> (lat, lon, city, state)
# ---------------------------------------------------------------------------

def geocode_zip(zipcode: str, country: str = "us") -> tuple[float, float, str, str]:
    cc = country.lower()
    key = (cc, zipcode)

    with _cache_lock:
        hit = _geo_cache.get(key)
        if hit is not None:
            return hit

    if _fixed_coords is not None:
        result = (_fixed_coords[0], _fixed_coords[1], "", "")
        with _cache_lock:
            _geo_cache[key] = result
            _bound(_geo_cache)
        return result

    lk = _key_lock(("geo",) + key)
    with lk:
        with _cache_lock:                 # re-check after acquiring the key lock
            hit = _geo_cache.get(key)
            if hit is not None:
                return hit
        result = _nominatim_lookup(zipcode, cc)
        with _cache_lock:
            _geo_cache[key] = result
            _bound(_geo_cache)
        return result


def _nominatim_lookup(zipcode: str, cc: str) -> tuple[float, float, str, str]:
    # Honour Nominatim's >=1 request/second policy, process-wide.
    global _nominatim_last
    with _nominatim_lock:
        wait = NOMINATIM_MIN_INTERVAL - (time.time() - _nominatim_last)
        if wait > 0:
            time.sleep(wait)
        _nominatim_last = time.time()

    url = (f"{GEOCODER_URL}?postalcode={quote(zipcode)}&country={quote(cc)}"
           "&format=json&limit=1&addressdetails=1")
    req = Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())
    except (URLError, json.JSONDecodeError, OSError) as exc:
        print(f"geocode failed for {zipcode}: {exc}", file=sys.stderr)
        raise

    if not data:
        raise ValueError(f"no results for ZIP {zipcode}")

    hit = data[0]
    lat, lon = float(hit["lat"]), float(hit["lon"])
    addr = hit.get("address", {})
    city = addr.get("city") or addr.get("town") or addr.get("village") or ""
    state = addr.get("state", "")
    return (lat, lon, city, state)


# ---------------------------------------------------------------------------
# Open-Meteo fetch (cached, coalesced)
# ---------------------------------------------------------------------------

def fetch_openmeteo(lat: float, lon: float) -> dict:
    key = (round(lat, 4), round(lon, 4))

    with _cache_lock:
        hit = _weather_cache.get(key)
        if hit is not None and time.time() - hit[0] < CACHE_TTL:
            return hit[1]

    lk = _key_lock(("wx",) + key)
    with lk:
        with _cache_lock:                 # re-check; another thread may have filled it
            hit = _weather_cache.get(key)
            if hit is not None and time.time() - hit[0] < CACHE_TTL:
                return hit[1]
        data = _openmeteo_http(lat, lon)
        with _cache_lock:
            _weather_cache[key] = (time.time(), data)
            _bound(_weather_cache)
        return data


def _openmeteo_http(lat: float, lon: float) -> dict:
    url = (
        f"{OPENMETEO_URL}?latitude={lat}&longitude={lon}"
        "&current=temperature_2m,relative_humidity_2m,"
        "weather_code,wind_speed_10m,wind_direction_10m"
        "&daily=temperature_2m_max,temperature_2m_min,"
        "weather_code,precipitation_probability_max,sunrise,sunset"
        "&temperature_unit=fahrenheit&wind_speed_unit=mph"
        "&timezone=auto&forecast_days=6"
    )
    req = Request(url, headers={"User-Agent": USER_AGENT})
    with urlopen(req, timeout=15) as resp:
        return json.loads(resp.read())


# ---------------------------------------------------------------------------
# WMO weather code -> panel icon number + condition text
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


def wmo_to_icon(code) -> tuple[int, str]:
    try:
        return WMO_MAP.get(int(code), (7, "Cloudy"))
    except (TypeError, ValueError):
        return (7, "Cloudy")


def degrees_to_compass(deg) -> str:
    try:
        deg = float(deg)
    except (TypeError, ValueError):
        return ""
    dirs = ["N", "NNE", "NE", "ENE", "E", "ESE", "SE", "SSE",
            "S", "SSW", "SW", "WSW", "W", "WNW", "NW", "NNW"]
    return dirs[round(deg / 22.5) % 16]


def _round(value, default=0) -> int:
    try:
        return round(float(value))
    except (TypeError, ValueError):
        return default


# ---------------------------------------------------------------------------
# XML builders
#
# A missing *required* field raises (the handler turns that into a controlled
# 502 rather than leaving the panel waiting); optional fields degrade to a safe
# default so a partial upstream payload still renders.
# ---------------------------------------------------------------------------

def build_current_xml(weather: dict, city: str, state: str) -> str:
    cur = (weather or {}).get("current") or {}
    if cur.get("temperature_2m") is None:
        raise ValueError("current feed: missing temperature")

    icon_num, _ = wmo_to_icon(cur.get("weather_code"))
    root = ET.Element("current")
    ET.SubElement(root, "location").text = f"{city or 'Unknown City'}, {state}".rstrip(", ")
    ET.SubElement(root, "temp").text = str(_round(cur.get("temperature_2m")))
    ET.SubElement(root, "rhumid").text = str(_round(cur.get("relative_humidity_2m")))
    ET.SubElement(root, "wind_dir").text = degrees_to_compass(cur.get("wind_direction_10m"))
    ET.SubElement(root, "windspeed").text = str(_round(cur.get("wind_speed_10m")))
    ET.SubElement(root, "icon").text = str(icon_num)
    return _xml_to_string(root)


def build_forecast_xml(weather: dict) -> str:
    daily = (weather or {}).get("daily") or {}
    times = daily.get("time") or []
    if not times:
        raise ValueError("forecast feed: no daily data")

    highs = daily.get("temperature_2m_max") or []
    lows = daily.get("temperature_2m_min") or []
    codes = daily.get("weather_code") or []

    root = ET.Element("forecast")
    for i in range(min(5, len(times))):
        day_el = ET.SubElement(root, "day")
        icon_num, _ = wmo_to_icon(codes[i] if i < len(codes) else None)

        # The firmware's forecast parser (disassembled at 0x58ef8) reads a
        # <name> label per <day> and shows it under each tile; without it tiles
        # 1-3 were blank (tile 0 renders "Today"). It reads name/high/low/icon
        # in that order and ignores <pop>. Use the weekday abbreviation.
        name = "Today" if i == 0 else _weekday_abbr(times[i])
        ET.SubElement(day_el, "name").text = name
        ET.SubElement(day_el, "high").text = str(_round(highs[i] if i < len(highs) else None))
        ET.SubElement(day_el, "low").text = str(_round(lows[i] if i < len(lows) else None))
        ET.SubElement(day_el, "icon").text = str(icon_num)
    return _xml_to_string(root)


def _weekday_abbr(iso: str) -> str:
    """ISO date -> 3-letter weekday (e.g. 'Wed'); '' on bad input."""
    try:
        return time.strftime("%a", time.strptime(iso.split("T")[0], "%Y-%m-%d"))
    except (ValueError, IndexError, AttributeError):
        return ""


def build_sun_xml(weather: dict) -> str:
    daily = (weather or {}).get("daily") or {}
    sunrise_list = daily.get("sunrise") or []
    sunset_list = daily.get("sunset") or []
    if not sunrise_list or not sunset_list:
        raise ValueError("sun feed: missing sunrise or sunset")
    sunrise = _parse_solar_time(sunrise_list[0])
    sunset = _parse_solar_time(sunset_list[0])
    if sunrise.date() != sunset.date() or sunrise >= sunset:
        raise ValueError("sun feed: events must be ordered on the same local day")
    days = daily.get("time") or []
    if days and days[0] != sunrise.date().isoformat():
        raise ValueError("sun feed: events do not match forecast date")

    # Stock firmware stores the full strings for display but separately uses
    # the decimal prefixes at byte 0 and byte 2 for the automation clock. The
    # sunset consumer then adds 12 to the parsed hour; it ignores AM/PM.
    # Never fabricate a sunrise/sunset time for missing or unrepresentable data.
    root = ET.Element("city")
    day_el = ET.SubElement(root, "day")
    ET.SubElement(day_el, "date").text = sunrise.date().isoformat()
    ET.SubElement(day_el, "sunrise").text = _panel_solar_time(sunrise, sunset=False)
    ET.SubElement(day_el, "sunset").text = _panel_solar_time(sunset, sunset=True)
    return _xml_to_string(root)


def _parse_solar_time(iso: str) -> datetime:
    if not isinstance(iso, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}", iso):
        raise ValueError("sun feed: expected local ISO date and minute")
    return datetime.strptime(iso, "%Y-%m-%dT%H:%M")


def _panel_solar_time(value: datetime, *, sunset: bool) -> str:
    """Encode a local time for the stock fixed-offset decimal parser.

    Two-digit hours need a space in place of the colon, so strtol(s+2)
    skips whitespace rather than stopping on a colon. Preserve the usual
    colon for single-digit hours. Zero is needed for midnight/noon because
    the panel uses raw sunrise hour and adds 12 to sunset hour.
    """
    if (value.hour >= 12) != sunset:
        raise ValueError("sun feed: panel cannot represent this AM/PM event")
    hour = value.hour % 12
    separator = ":" if hour < 10 else " "
    return f"{hour}{separator}{value.minute:02d} {'PM' if sunset else 'AM'}"


def _xml_to_string(root: ET.Element) -> str:
    return ET.tostring(root, encoding="unicode")


# ---------------------------------------------------------------------------
# HTTP server + handler
# ---------------------------------------------------------------------------

_PATH_RE = re.compile(r"^/([a-z]{2})/(cur|for|sun)/(\d{4,10})\.xml$", re.IGNORECASE)


class WeatherServer(ThreadingHTTPServer):
    """Threaded server with a hard cap on concurrent request threads."""
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler):
        self._slots = threading.BoundedSemaphore(MAX_WORKERS)
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            # Too many concurrent clients: drop this one rather than queue it.
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class WeatherHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = SOCKET_TIMEOUT          # StreamRequestHandler applies this per connection

    def do_GET(self):
        self.close_connection = True
        self._handle()

    def do_POST(self):
        self.close_connection = True
        # Strict request framing: no chunked bodies, exactly one numeric
        # Content-Length, capped size, and a complete read.
        if self.headers.get("Transfer-Encoding"):
            self.send_error(400, "Invalid request framing")
            return
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) > 1:
            self.send_error(400, "Invalid request framing")
            return
        value = lengths[0].strip() if lengths else "0"
        if not re.fullmatch(r"\d{1,5}", value):
            self.send_error(400, "Invalid Content-Length")
            return
        length = int(value)
        if length > MAX_BODY:
            self.send_error(413, "Request too large")
            return
        try:
            body = self.rfile.read(length)
        except OSError:
            return
        if len(body) != length:
            self.send_error(400, "Incomplete request")
            return
        self._handle()

    def _handle(self):
        m = _PATH_RE.match(self.path)
        if not m:
            self.send_error(404, "Not Found")
            return

        country, feed, zipcode = m.group(1), m.group(2), m.group(3)
        try:
            lat, lon, city, state = geocode_zip(zipcode, country)
            weather = fetch_openmeteo(lat, lon)
            if feed == "cur":
                body = build_current_xml(weather, city, state)
            elif feed == "for":
                body = build_forecast_xml(weather)
            else:  # "sun"
                body = build_sun_xml(weather)
        except Exception as exc:
            print(f"error serving {self.path}: {exc}", file=sys.stderr)
            self.send_error(502, "Weather backend unavailable")
            return

        payload = body.encode("utf-8")
        # Minimal raw response: the panel's weather worker reads into a small
        # fixed buffer, does not parse Content-Length, and reads until close.
        # Keep headers tiny (no Server/Date) and close after sending.
        head = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/xml\r\n"
            b"Content-Length: " + str(len(payload)).encode("ascii") + b"\r\n"
            b"Connection: close\r\n"
            b"\r\n"
        )
        try:
            self.wfile.write(head + payload)
        except OSError:
            pass

    def log_message(self, fmt, *args):
        # Compact one-line access log; never dump headers or body (may be
        # sensitive and is attacker-controlled).
        print(f"[{self.log_date_time_string()}] {self.client_address[0]} "
              f"{self.requestline}", file=sys.stderr)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    global _fixed_coords, USER_AGENT, GEOCODER_URL

    ap = argparse.ArgumentParser(description="Weather proxy for Tuxedo Touch panels")
    ap.add_argument("--bind", default=DEFAULT_BIND,
                    help=f"address to bind (default {DEFAULT_BIND}; set your LAN "
                         "IP so the panel can reach it)")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT,
                    help=f"HTTP port (default {DEFAULT_PORT}, the Tuxedo weather port)")
    ap.add_argument("--ports", default="",
                    help="comma-separated HTTP ports (overrides --port), e.g. 10086,80")
    ap.add_argument("--lat", type=float, help="fixed latitude (skip geocoding)")
    ap.add_argument("--lon", type=float, help="fixed longitude (skip geocoding)")
    ap.add_argument("--user-agent", default=USER_AGENT,
                    help="User-Agent sent to Nominatim / Open-Meteo")
    ap.add_argument("--geocoder", default=GEOCODER_URL,
                    help="Nominatim-compatible geocoder endpoint")
    args = ap.parse_args()

    USER_AGENT = args.user_agent
    GEOCODER_URL = args.geocoder

    if args.lat is not None and args.lon is not None:
        _fixed_coords = (args.lat, args.lon)
        print(f"using fixed coordinates: {args.lat}, {args.lon}", file=sys.stderr)
    elif (args.lat is None) != (args.lon is None):
        ap.error("--lat and --lon must be given together")

    if args.ports.strip():
        ports = []
        for tok in args.ports.split(","):
            tok = tok.strip()
            if tok and int(tok) not in ports:
                ports.append(int(tok))
    else:
        ports = [args.port]

    print(ATTRIBUTION, file=sys.stderr)
    servers = []
    for p in ports:
        srv = WeatherServer((args.bind, p), WeatherHandler)
        servers.append(srv)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        print(f"weather proxy listening on {args.bind}:{p}", file=sys.stderr)
    if args.bind in ("127.0.0.1", "localhost", "::1"):
        print("note: bound to localhost only; pass --bind <LAN-ip> so the "
              "panel can reach it", file=sys.stderr)

    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    for srv in servers:
        srv.server_close()


if __name__ == "__main__":
    main()
