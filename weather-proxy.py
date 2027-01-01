#!/usr/bin/env python3
"""
Weather proxy for Tuxedo Touch panels.

Serves the three XML weather feeds the panel's /tuxedo app expects, backed by a
selectable weather provider. Run it on a LAN host and point the panel's
/etc/hosts at it (see docs/WEATHER-PROXY-SETUP.md):

    <this-ip>  weather.tuxconnect.info
    <this-ip>  weather1.tuxconnect.info
    <this-ip>  weather2.tuxconnect.info

Feeds (per country + ZIP):

    GET or POST  /<country>/cur/<zip>.xml   current conditions
    GET or POST  /<country>/for/<zip>.xml   5-day forecast
    GET or POST  /<country>/sun/<zip>.xml   sunrise / sunset

Providers (choose with --provider, default open-meteo)
-----------------------------------------------------
Each provider turns an upstream API into one normalized shape (see
NormalizedWeather below); the XML builders are provider-agnostic. Keyless
providers work out of the box; keyed ones stay inactive until their credential
is supplied, and no key is ever bundled in this file.

    open-meteo     keyless. Current + 5-day + sunrise/sunset. The default.
    nws            keyless (US only). Current station obs + daily forecast from
                   api.weather.gov. NWS has no sun data, so sunrise/sunset are
                   filled from Open-Meteo for the same coordinates.
    wunderground   key'd. The Weather Company v3 (api.weather.com) by geocode:
                   current + daily (sunrise/sunset ride along in the forecast).
                   Needs --wu-api-key / WU_API_KEY / --wu-api-key-file.
    weatherapi     key'd. weatherapi.com forecast.json (current + forecast +
                   astronomy). Needs --weatherapi-key / WEATHERAPI_KEY. Check
                   your plan covers 5 forecast days.
    weatherkit     key'd, opt-in, STUB. Apple WeatherKit REST API. Requires the
                   operator's own Apple Developer credentials and server-side
                   ES256 token signing; attribution requirements must be met
                   before enabling. See WeatherKitProvider.
    homeassistant  key'd, STUB. Reads a local Home Assistant weather entity's
                   current state + daily forecast. Needs --ha-url, --ha-token
                   (kept server-side, never logged) and --ha-entity. See
                   HomeAssistantProvider.

Data sources & attribution
--------------------------
* Open-Meteo (https://open-meteo.com): the free API is for NON-COMMERCIAL use
  (https://open-meteo.com/en/terms); data is CC-BY 4.0
  (https://open-meteo.com/en/license), attribute "Weather data by Open-Meteo.com".
* Geocoding: Nominatim / OpenStreetMap, only when a ZIP must be resolved
  (https://operations.osmfoundation.org/policies/nominatim/). This proxy honours
  the policy: <=1 request/second process-wide, cached results, a descriptive
  User-Agent (--user-agent), a configurable endpoint (--geocoder). Geocoding
  data (c) OpenStreetMap contributors, ODbL. --lat/--lon skips geocoding.
* NWS / NOAA (https://api.weather.gov): US public-domain data; the API asks for
  a descriptive User-Agent with contact info (--user-agent).
* The Weather Company / Weather Underground (https://www.wunderground.com/pws-api):
  governed by your content-licensing agreement and
  https://trust.weather.com/privacy/terms-of-use.
* weatherapi.com (https://www.weatherapi.com/docs/): per their terms; free plans
  require attribution to WeatherAPI.com.
* Apple WeatherKit (https://developer.apple.com/weatherkit/): attribution is
  MANDATORY and must be verified satisfiable before enabling that provider.

Safe defaults: the server binds 127.0.0.1:10086. For a panel to reach it, bind
the LAN address explicitly, e.g. --bind 192.0.2.10. --ports adds ports
(e.g. --ports 10086,80).

Usage:
    python3 weather-proxy.py --bind 192.0.2.10
    python3 weather-proxy.py --provider nws --bind 192.0.2.10
    python3 weather-proxy.py --provider wunderground --bind 192.0.2.10 \
                             --wu-api-key-file /etc/weather-proxy/wu.key
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

# --- tunables ---------------------------------------------------------------
DEFAULT_PORT = 10086        # the port the panel's weather worker connects to
DEFAULT_BIND = "127.0.0.1"  # safe default; pass --bind <lan-ip> for the panel
DEFAULT_PROVIDER = "open-meteo"
MAX_WORKERS = 8             # cap concurrent request threads
SOCKET_TIMEOUT = 5          # per-connection idle timeout (seconds)
MAX_BODY = 4096             # POST body cap (bytes)
CACHE_TTL = 900             # weather cache lifetime (15 minutes)
MAX_CACHE = 256             # bound each cache / lock map
NOMINATIM_MIN_INTERVAL = 1.0  # min seconds between geocode calls (policy)
HTTP_TIMEOUT = 15           # upstream fetch timeout (seconds)

# Overridable at runtime (see main()).
USER_AGENT = "TuxedoWeatherProxy/1.0 (+https://github.com/heidrickla/tuxedo-touch-firmware)"
GEOCODER_URL = "https://nominatim.openstreetmap.org/search"
OPENMETEO_URL = "https://api.open-meteo.com/v1/forecast"

ATTRIBUTION = ("Weather data by Open-Meteo.com (CC-BY 4.0); "
               "geocoding (c) OpenStreetMap contributors (ODbL)")

# The chosen provider instance (set in main()).
PROVIDER: "Provider" = None  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Normalized weather shape
#
# Every provider returns this dict; the XML builders consume only this, so a
# new backend never touches the builders. Icons are ALREADY the panel's icon
# numbers (each provider maps its own codes). Sunrise/sunset are kept as a
# LOCAL ISO minute string ("YYYY-MM-DDTHH:MM"); the firmware's wire-format
# quirks live only in build_sun_xml / _panel_solar_time, not in each provider.
#
#   {
#     "city": str, "state": str,              # provider-supplied, may be ""
#     "current": {
#        "temp": float, "humidity": float,
#        "wind_dir_deg": float|None, "wind_speed": float, "icon": int,
#     } | None,
#     "daily": [                              # ordered, today first
#        {"date": "YYYY-MM-DD", "name": "Today"|"Wed",
#         "high": float, "low": float, "icon": int,
#         "sunrise": "2026-12-30T07:24", "sunset": "2026-12-30T17:31"},
#        ...
#     ],
#   }
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Shared caches (thread-safe, bounded) + per-key coalescing locks
# ---------------------------------------------------------------------------

_cache_lock = threading.Lock()
_geo_cache: dict[tuple[str, str], tuple[float, float, str, str]] = {}
_weather_cache: dict[tuple, tuple[float, dict]] = {}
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
# HTTP helper
# ---------------------------------------------------------------------------

def http_json(url: str, headers: dict | None = None, timeout: int = HTTP_TIMEOUT) -> dict:
    """GET a URL and parse JSON. Raises on transport/parse error."""
    hdrs = {"User-Agent": USER_AGENT}
    if headers:
        hdrs.update(headers)
    req = Request(url, headers=hdrs)
    with urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read())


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
    try:
        data = http_json(url, timeout=10)
    except (URLError, json.JSONDecodeError, OSError) as exc:
        # Log the error type only, never the raw message (defensive: keep every
        # upstream failure path free of URLs/credentials).
        print(f"geocode failed for {zipcode} ({type(exc).__name__})", file=sys.stderr)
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
# Shared conversion / formatting helpers
# ---------------------------------------------------------------------------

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


def c_to_f(c):
    try:
        return float(c) * 9.0 / 5.0 + 32.0
    except (TypeError, ValueError):
        return None


def kmh_to_mph(k):
    try:
        return float(k) * 0.621371
    except (TypeError, ValueError):
        return None


def _weekday_abbr(iso: str) -> str:
    """ISO date -> 3-letter weekday (e.g. 'Wed'); '' on bad input."""
    try:
        return time.strftime("%a", time.strptime(iso.split("T")[0], "%Y-%m-%d"))
    except (ValueError, IndexError, AttributeError):
        return ""


# Providers normalize sunrise/sunset to a LOCAL ISO minute string
# ("YYYY-MM-DDTHH:MM"); the shared build_sun_xml parses it and emits the exact
# wire format the stock firmware's numeric clock needs (see _panel_solar_time).
# Keeping provider data as local ISO until the common builder means the
# firmware's quirks live in exactly one place.

def iso_local_minute(value) -> str:
    """Any ISO-ish local timestamp -> 'YYYY-MM-DDTHH:MM', else '' (unusable)."""
    if not isinstance(value, str):
        return ""
    m = re.match(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}):(\d{2})", value)
    return f"{m.group(1)}T{m.group(2)}:{m.group(3)}" if m else ""


def ampm_to_iso(date: str, text: str) -> str:
    """'2026-12-30' + '07:24 AM' -> '2026-12-30T07:24', else '' (unusable)."""
    if not (isinstance(date, str) and isinstance(text, str)):
        return ""
    m = re.match(r"\s*(\d{1,2}):(\d{2})\s*([AaPp][Mm])", text.strip())
    if not m:
        return ""
    h, mn, ap = int(m.group(1)), int(m.group(2)), m.group(3).upper()
    if ap == "PM" and h < 12:
        h += 12
    elif ap == "AM" and h == 12:
        h = 0
    return f"{date}T{h:02d}:{mn:02d}"


# ---------------------------------------------------------------------------
# XML builders (consume the normalized shape only)
#
# A missing *required* field raises (the handler turns that into a controlled
# 502 rather than leaving the panel waiting); optional fields degrade to a safe
# default so a partial upstream payload still renders.
# ---------------------------------------------------------------------------

def build_current_xml(weather: dict, city: str, state: str) -> str:
    cur = (weather or {}).get("current") or {}
    if cur.get("temp") is None:
        raise ValueError("current feed: missing temperature")

    city = city or (weather or {}).get("city") or ""
    state = state or (weather or {}).get("state") or ""
    root = ET.Element("current")
    ET.SubElement(root, "location").text = f"{city or 'Unknown City'}, {state}".rstrip(", ")
    ET.SubElement(root, "temp").text = str(_round(cur.get("temp")))
    ET.SubElement(root, "rhumid").text = str(_round(cur.get("humidity")))
    ET.SubElement(root, "wind_dir").text = degrees_to_compass(cur.get("wind_dir_deg"))
    ET.SubElement(root, "windspeed").text = str(_round(cur.get("wind_speed")))
    ET.SubElement(root, "icon").text = str(int(cur.get("icon") or 7))
    return _xml_to_string(root)


def build_forecast_xml(weather: dict) -> str:
    daily = (weather or {}).get("daily") or []
    if not daily:
        raise ValueError("forecast feed: no daily data")

    root = ET.Element("forecast")
    for i, day in enumerate(daily[:5]):
        # Never turn an unknown temperature into a real 0 F -- the panel would
        # render a false reading (e.g. NWS gives only a nighttime period for
        # "today", so no daytime high). Reject the incomplete forecast with a
        # controlled error (-> 502) instead.
        high, low = day.get("high"), day.get("low")
        if high is None or low is None:
            raise ValueError(f"forecast feed: day {i} missing high/low")

        day_el = ET.SubElement(root, "day")
        # The firmware's forecast parser (disassembled at 0x58ef8) reads a
        # <name> label per <day> and shows it under each tile; without it tiles
        # 1-3 were blank (tile 0 renders "Today"). It reads name/high/low/icon
        # in that order and ignores <pop>.
        name = "Today" if i == 0 else (day.get("name") or _weekday_abbr(day.get("date", "")))
        ET.SubElement(day_el, "name").text = name
        ET.SubElement(day_el, "high").text = str(_round(high))
        ET.SubElement(day_el, "low").text = str(_round(low))
        ET.SubElement(day_el, "icon").text = str(int(day.get("icon") or 7))
    return _xml_to_string(root)


def build_sun_xml(weather: dict) -> str:
    # The firmware routes this feed by the substring "city", then reads <date>,
    # <sunrise>, <sunset>. It stores the display strings but *separately* reads
    # decimal prefixes at byte 0 and byte 2 for the automation clock, adding 12
    # to the sunset hour and ignoring AM/PM (verified against the stock ARM
    # routines in ci/verify_solar_parser.py). _panel_solar_time encodes exactly
    # that. Never fabricate a time for missing/unrepresentable data -- the
    # numeric parser reads "N/A" as 0 -- so reject with a controlled error.
    daily = (weather or {}).get("daily") or []
    if not daily:
        raise ValueError("sun feed: no daily data")
    day = daily[0]
    sunrise = _parse_solar_time(day.get("sunrise"))
    sunset = _parse_solar_time(day.get("sunset"))
    if (sunrise.date().isoformat() != day.get("date")
            or sunset.date() != sunrise.date() or sunrise >= sunset):
        raise ValueError("sun feed: inconsistent local date/time")

    root = ET.Element("city")
    day_el = ET.SubElement(root, "day")
    ET.SubElement(day_el, "date").text = day["date"]
    ET.SubElement(day_el, "sunrise").text = _panel_solar_time(sunrise, sunset=False)
    ET.SubElement(day_el, "sunset").text = _panel_solar_time(sunset, sunset=True)
    return _xml_to_string(root)


def _parse_solar_time(iso) -> datetime:
    if not isinstance(iso, str) or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}", iso):
        raise ValueError("sun feed: expected local ISO date and minute")
    return datetime.strptime(iso, "%Y-%m-%dT%H:%M")


def _panel_solar_time(value: datetime, *, sunset: bool) -> str:
    """Encode a local time for the stock fixed-offset decimal parser.

    Two-digit hours need a space in place of the colon, so strtol(s+2)
    skips whitespace rather than stopping on a colon. Preserve the usual
    colon for single-digit hours. The panel uses the raw sunrise hour and
    adds 12 to the sunset hour, so an AM sunset / PM sunrise is unrepresentable.
    """
    if (value.hour >= 12) != sunset:
        raise ValueError("sun feed: panel cannot represent this AM/PM event")
    hour = value.hour % 12
    separator = ":" if hour < 10 else " "
    return f"{hour}{separator}{value.minute:02d} {'PM' if sunset else 'AM'}"


def _xml_to_string(root: ET.Element) -> str:
    return ET.tostring(root, encoding="unicode")


# ---------------------------------------------------------------------------
# Icon maps
#
# The panel's <icon> integer is an INDEX into a bitmap pointer table in the
# firmware (base 0xd089a8 in TUXW_V5.3.21.0; renderer does bitmap=base[icon]).
# It is NOT the number in the bitmap's filename -- e.g. "9_storm.png" is reached
# by codes 12-14, while code 9 is a NULL hole that renders a BLANK tile. Indices
# 0, 9 and 10 (and >=27) are holes; never emit them. Both the current and
# forecast feeds resolve through this same table. Valid code -> glyph:
#   1 sunny | 2,3 mostly sunny | 4 cloudy | 5 sunny | 6 mostly cloudy | 7,8 cloudy
#   11 fog  | 12-14 storm | 15-17 thunderstorm | 18 rain
#   19,20,21,23 chance of snow | 22,26 snow | 24 icy | 25 sleet
# Canonical codes emitted below: sunny 1, mostly-sunny 2, partly-cloudy 3,
# mostly-cloudy 6, cloudy 7, fog/haze 11, rain 18, storm 12, thunderstorm 15,
# snow 22, flurries 19, sleet 25, freezing/ice 24; unknown -> 7.
# ---------------------------------------------------------------------------

# Valid (non-hole) panel icon indices -- emitting anything else blanks the tile.
PANEL_ICON_HOLES = frozenset({0, 9, 10})
PANEL_ICON_VALID = frozenset(c for c in range(1, 27) if c not in PANEL_ICON_HOLES)

# WMO weather code -> (panel icon number, text). Used by Open-Meteo.
WMO_MAP: dict[int, tuple[int, str]] = {
    0: (1, "Sunny"), 1: (2, "Mostly Sunny"), 2: (3, "Partly Cloudy"),
    3: (7, "Cloudy"), 45: (11, "Fog"), 48: (11, "Fog"),
    51: (18, "Light Drizzle"), 53: (18, "Drizzle"), 55: (18, "Heavy Drizzle"),
    56: (24, "Freezing Drizzle"), 57: (24, "Freezing Rain"),
    61: (18, "Light Rain"), 63: (18, "Rain"), 65: (18, "Heavy Rain"),
    66: (24, "Freezing Rain"), 67: (24, "Freezing Rain"),
    71: (19, "Light Snow"), 73: (22, "Snow"), 75: (22, "Heavy Snow"),
    77: (19, "Snow Grains"), 80: (18, "Rain Showers"), 81: (18, "Rain Showers"),
    82: (12, "Heavy Showers"), 85: (19, "Snow Showers"), 86: (22, "Heavy Snow"),
    95: (15, "Thunderstorms"), 96: (15, "Thunderstorms"), 99: (15, "Thunderstorms"),
}


def wmo_to_icon(code) -> int:
    try:
        return WMO_MAP.get(int(code), (7, ""))[0]
    except (TypeError, ValueError):
        return 7


# The Weather Company / Weather Underground iconCode (0-47) -> panel icon.
TWC_ICON_MAP: dict[int, int] = {
    0: 15, 1: 15, 2: 15, 3: 15, 4: 15,       # tornado / tropical / hurricane / storms
    5: 25, 6: 25, 7: 25,                     # rain+snow / rain+sleet / wintry mix
    8: 24, 9: 18, 10: 24, 11: 18, 12: 18,    # freezing drizzle / drizzle / freezing rain / rain
    13: 19, 14: 19, 15: 22, 16: 22,          # flurries / snow showers / blowing snow / snow
    17: 25, 18: 25,                          # hail / sleet
    19: 11, 20: 11, 21: 11, 22: 11,          # dust / fog / haze / smoke
    23: 7, 24: 7, 25: 24, 26: 7,             # breezy / windy / frigid-ice / cloudy
    27: 6, 28: 6, 29: 3, 30: 3,              # mostly cloudy / partly cloudy
    31: 1, 32: 1, 33: 2, 34: 2,              # clear / sunny / fair
    35: 25, 36: 1,                           # mixed rain+hail / hot
    37: 15, 38: 15, 39: 18, 40: 12,          # isolated/scattered t-storms / showers / heavy rain
    41: 19, 42: 22, 43: 22,                  # scattered snow showers / heavy snow / blowing snow
    44: 7,                                   # N/A
    45: 18, 46: 19, 47: 15,                  # night showers / snow showers / t-storms
}


def twc_to_icon(code) -> int:
    try:
        return TWC_ICON_MAP.get(int(code), 7)
    except (TypeError, ValueError):
        return 7


# NWS icon-URL / shortForecast keyword -> panel icon. Checked in order.
_NWS_KEYWORDS: list[tuple[str, int]] = [
    ("tsra", 15), ("thunder", 15),
    ("fzra", 24), ("freezing", 24), ("sleet", 25), ("ice", 24),
    ("blizzard", 22), ("flurr", 19), ("snow", 22),
    ("rain_showers", 18), ("showers", 18), ("rain", 18), ("drizzle", 18),
    ("fog", 11), ("haze", 11), ("smoke", 11), ("dust", 11),
    ("ovc", 7), ("overcast", 7),
    # Match the specific sky-cover descriptions before generic "cloudy".
    ("bkn", 6), ("mostly cloudy", 6),
    ("sct", 3), ("partly cloudy", 3), ("partly sunny", 3),
    ("few", 2), ("mostly sunny", 2), ("mostly clear", 2), ("cloudy", 7),
    ("skc", 1), ("clear", 1), ("sunny", 1), ("fair", 1), ("hot", 1),
    ("wind", 7),
]


def nws_to_icon(text) -> int:
    t = (text or "").lower()
    for kw, icon in _NWS_KEYWORDS:
        if kw in t:
            return icon
    return 7


# weatherapi.com condition code -> panel icon.
WEATHERAPI_ICON_MAP: dict[int, int] = {
    1000: 1,                                   # Sunny / Clear
    1003: 3,                                   # Partly cloudy
    1006: 6, 1009: 7,                          # Cloudy / Overcast
    1030: 11, 1135: 11, 1147: 11,              # Mist / Fog / Freezing fog
    1063: 18, 1150: 18, 1153: 18, 1180: 18, 1183: 18, 1186: 18, 1189: 18,
    1192: 18, 1195: 18, 1240: 18, 1243: 18, 1246: 18,  # rain
    1066: 19, 1210: 19, 1213: 19, 1255: 19,    # light snow / flurries
    1114: 22, 1117: 22, 1216: 22, 1219: 22, 1222: 22, 1225: 22, 1258: 22,  # snow
    1072: 24, 1168: 24, 1171: 24, 1198: 24, 1201: 24,  # freezing drizzle / rain
    1069: 25, 1204: 25, 1207: 25, 1237: 25, 1249: 25, 1252: 25, 1261: 25, 1264: 25,  # sleet / ice pellets
    1087: 15, 1273: 15, 1276: 15, 1279: 15, 1282: 15,  # thunder
}


def weatherapi_to_icon(code) -> int:
    try:
        return WEATHERAPI_ICON_MAP.get(int(code), 7)
    except (TypeError, ValueError):
        return 7


# ---------------------------------------------------------------------------
# Providers
# ---------------------------------------------------------------------------

class Provider:
    """A weather backend. fetch(lat, lon) returns the normalized shape."""
    name = "base"
    requires_key = False
    attribution = ""

    def fetch(self, lat: float, lon: float) -> dict:
        raise NotImplementedError


class OpenMeteoProvider(Provider):
    name = "open-meteo"
    attribution = "Weather data by Open-Meteo.com"

    def fetch(self, lat: float, lon: float) -> dict:
        return _openmeteo_normalized(lat, lon)


def _openmeteo_raw(lat: float, lon: float) -> dict:
    url = (
        f"{OPENMETEO_URL}?latitude={lat}&longitude={lon}"
        "&current=temperature_2m,relative_humidity_2m,"
        "weather_code,wind_speed_10m,wind_direction_10m"
        "&daily=temperature_2m_max,temperature_2m_min,"
        "weather_code,sunrise,sunset"
        "&temperature_unit=fahrenheit&wind_speed_unit=mph"
        "&timezone=auto&forecast_days=6"
    )
    return http_json(url)


def _openmeteo_normalized(lat: float, lon: float) -> dict:
    raw = _openmeteo_raw(lat, lon)
    cur = raw.get("current") or {}
    daily = raw.get("daily") or {}
    times = daily.get("time") or []
    highs = daily.get("temperature_2m_max") or []
    lows = daily.get("temperature_2m_min") or []
    codes = daily.get("weather_code") or []
    sunrise = daily.get("sunrise") or []
    sunset = daily.get("sunset") or []

    out_daily = []
    for i, date in enumerate(times):
        out_daily.append({
            "date": (date or "").split("T")[0],
            "name": _weekday_abbr(date),
            "high": highs[i] if i < len(highs) else None,
            "low": lows[i] if i < len(lows) else None,
            "icon": wmo_to_icon(codes[i] if i < len(codes) else None),
            "sunrise": iso_local_minute(sunrise[i] if i < len(sunrise) else ""),
            "sunset": iso_local_minute(sunset[i] if i < len(sunset) else ""),
        })

    current = None
    if cur.get("temperature_2m") is not None:
        current = {
            "temp": cur.get("temperature_2m"),
            "humidity": cur.get("relative_humidity_2m"),
            "wind_dir_deg": cur.get("wind_direction_10m"),
            "wind_speed": cur.get("wind_speed_10m"),
            "icon": wmo_to_icon(cur.get("weather_code")),
        }
    return {"city": "", "state": "", "current": current, "daily": out_daily}


def _openmeteo_sun(lat: float, lon: float) -> list[dict]:
    """Daily sunrise/sunset only (used to fill providers that lack sun data)."""
    url = (f"{OPENMETEO_URL}?latitude={lat}&longitude={lon}"
           "&daily=sunrise,sunset&timezone=auto&forecast_days=6")
    daily = (http_json(url).get("daily") or {})
    times = daily.get("time") or []
    sr = daily.get("sunrise") or []
    ss = daily.get("sunset") or []
    out = []
    for i, date in enumerate(times):
        out.append({
            "date": (date or "").split("T")[0],
            "sunrise": iso_local_minute(sr[i] if i < len(sr) else ""),
            "sunset": iso_local_minute(ss[i] if i < len(ss) else ""),
        })
    return out


class NWSProvider(Provider):
    """US National Weather Service (api.weather.gov), keyless, public domain.

    NWS carries no sunrise/sunset, so those come from Open-Meteo for the same
    coordinates (a keyless 'separate source' as documented).
    """
    name = "nws"
    attribution = "Weather data from the US National Weather Service (NWS)"
    base = "https://api.weather.gov"

    def fetch(self, lat: float, lon: float) -> dict:
        point = http_json(f"{self.base}/points/{lat:.4f},{lon:.4f}")
        props = point.get("properties") or {}
        rel = (props.get("relativeLocation") or {}).get("properties") or {}
        city, state = rel.get("city", ""), rel.get("state", "")

        current = self._current(props.get("observationStations"))
        daily = self._forecast(props.get("forecast"))

        # Fill sunrise/sunset from Open-Meteo, matched by date.
        try:
            sun = {d["date"]: d for d in _openmeteo_sun(lat, lon)}
            for d in daily:
                s = sun.get(d["date"])
                if s:
                    d["sunrise"], d["sunset"] = s["sunrise"], s["sunset"]
        except (URLError, OSError, ValueError, KeyError):
            pass  # a missing sun feed must not sink current + forecast

        return {"city": city, "state": state, "current": current, "daily": daily}

    def _current(self, stations_url):
        if not stations_url:
            return None
        try:
            stations = http_json(stations_url)
            sid = ((stations.get("features") or [{}])[0]
                   .get("properties", {}).get("stationIdentifier"))
            if not sid:
                return None
            obs = (http_json(f"{self.base}/stations/{sid}/observations/latest")
                   .get("properties") or {})
        except (URLError, OSError, ValueError, KeyError, IndexError):
            return None
        temp_f = c_to_f((obs.get("temperature") or {}).get("value"))
        if temp_f is None:
            return None
        return {
            "temp": temp_f,
            "humidity": (obs.get("relativeHumidity") or {}).get("value"),
            "wind_dir_deg": (obs.get("windDirection") or {}).get("value"),
            "wind_speed": kmh_to_mph((obs.get("windSpeed") or {}).get("value")),
            "icon": nws_to_icon(obs.get("textDescription") or (obs.get("icon") or "")),
        }

    def _forecast(self, forecast_url):
        if not forecast_url:
            return []
        periods = (http_json(forecast_url).get("properties") or {}).get("periods") or []
        # NWS periods are day/night halves; fold to one entry per calendar date.
        days: dict[str, dict] = {}
        order: list[str] = []
        for p in periods:
            date = (p.get("startTime") or "").split("T")[0]
            if not date:
                continue
            if date not in days:
                days[date] = {"date": date, "name": _weekday_abbr(date),
                              "high": None, "low": None, "icon": None,
                              "sunrise": "", "sunset": ""}
                order.append(date)
            d = days[date]
            temp = p.get("temperature")
            if p.get("isDaytime"):
                d["high"] = temp
                d["icon"] = nws_to_icon(p.get("shortForecast") or p.get("icon") or "")
            else:
                d["low"] = temp
                if d["icon"] is None:
                    d["icon"] = nws_to_icon(p.get("shortForecast") or p.get("icon") or "")
        return [days[k] for k in order]


class WundergroundProvider(Provider):
    """The Weather Company v3 (api.weather.com) by geocode -- the API a modern
    Weather Underground member key is authorized for. One current call + one
    daily-forecast call cover all three feeds (sunrise/sunset ride along in the
    forecast). No station ID required."""
    name = "wunderground"
    requires_key = True
    attribution = "Weather data from Weather Underground / The Weather Company"
    base = "https://api.weather.com"

    def __init__(self, api_key: str):
        if not api_key:
            raise ValueError("wunderground: no API key")
        self._key = api_key

    def _q(self, lat, lon):
        return (f"geocode={lat:.4f},{lon:.4f}&units=e&language=en-US"
                f"&format=json&apiKey={quote(self._key)}")

    def fetch(self, lat: float, lon: float) -> dict:
        cur = http_json(f"{self.base}/v3/wx/observations/current?{self._q(lat, lon)}")
        day = http_json(f"{self.base}/v3/wx/forecast/daily/5day?{self._q(lat, lon)}")

        current = None
        if cur.get("temperature") is not None:
            current = {
                "temp": cur.get("temperature"),
                "humidity": cur.get("relativeHumidity"),
                "wind_dir_deg": cur.get("windDirection"),
                "wind_speed": cur.get("windSpeed"),
                "icon": twc_to_icon(cur.get("iconCode")),
            }

        dates = day.get("validTimeLocal") or []
        dow = day.get("dayOfWeek") or []
        highs = day.get("calendarDayTemperatureMax") or day.get("temperatureMax") or []
        lows = day.get("calendarDayTemperatureMin") or day.get("temperatureMin") or []
        sunrise = day.get("sunriseTimeLocal") or []
        sunset = day.get("sunsetTimeLocal") or []
        # Daytime daypart holds the icon; daypart entries are [day0, night0, ...].
        dp = (day.get("daypart") or [{}])
        dp_icons = (dp[0].get("iconCode") if dp and dp[0] else None) or []

        daily = []
        for i, dt in enumerate(dates):
            daily.append({
                "date": (dt or "").split("T")[0],
                "name": (dow[i][:3] if i < len(dow) and dow[i] else _weekday_abbr(dt)),
                "high": highs[i] if i < len(highs) else None,
                "low": lows[i] if i < len(lows) else None,
                "icon": twc_to_icon(dp_icons[i * 2] if i * 2 < len(dp_icons) else None),
                "sunrise": iso_local_minute(sunrise[i] if i < len(sunrise) else ""),
                "sunset": iso_local_minute(sunset[i] if i < len(sunset) else ""),
            })
        return {"city": "", "state": "", "current": current, "daily": daily}


class WeatherAPIProvider(Provider):
    """weatherapi.com forecast.json: current + forecast + astronomy in one call.
    Needs a free (or paid) operator key; verify your plan covers 5 forecast
    days. Attribution to WeatherAPI.com is required on free plans."""
    name = "weatherapi"
    requires_key = True
    attribution = "Powered by WeatherAPI.com"
    base = "https://api.weatherapi.com/v1"

    def __init__(self, api_key: str):
        if not api_key:
            raise ValueError("weatherapi: no API key")
        self._key = api_key

    def fetch(self, lat: float, lon: float) -> dict:
        url = (f"{self.base}/forecast.json?key={quote(self._key)}"
               f"&q={lat:.4f},{lon:.4f}&days=5&aqi=no&alerts=no")
        data = http_json(url)
        loc = data.get("location") or {}
        cur = data.get("current") or {}
        current = None
        if cur.get("temp_f") is not None:
            current = {
                "temp": cur.get("temp_f"),
                "humidity": cur.get("humidity"),
                "wind_dir_deg": cur.get("wind_degree"),
                "wind_speed": cur.get("wind_mph"),
                "icon": weatherapi_to_icon((cur.get("condition") or {}).get("code")),
            }
        daily = []
        for fd in (data.get("forecast") or {}).get("forecastday") or []:
            d = fd.get("day") or {}
            astro = fd.get("astro") or {}
            daily.append({
                "date": fd.get("date", ""),
                "name": _weekday_abbr(fd.get("date", "")),
                "high": d.get("maxtemp_f"),
                "low": d.get("mintemp_f"),
                "icon": weatherapi_to_icon((d.get("condition") or {}).get("code")),
                "sunrise": ampm_to_iso(fd.get("date", ""), astro.get("sunrise", "")),
                "sunset": ampm_to_iso(fd.get("date", ""), astro.get("sunset", "")),
            })
        return {"city": loc.get("name", ""), "state": loc.get("region", ""),
                "current": current, "daily": daily}


class WeatherKitProvider(Provider):
    """Apple WeatherKit REST API (https://developer.apple.com/documentation/weatherkitrestapi).

    STUB -- opt-in and not wired up. Enabling it requires, on the operator's own
    Apple Developer account:
      * a Services ID, a WeatherKit key (.p8) + key id, and the team id;
      * server-side ES256 (ECDSA P-256) JWT signing of a bearer token -- Python's
        standard library has no ES256, so this needs PyJWT+cryptography or an
        equivalent, which is why it is not implemented in this stdlib-only proxy;
      * satisfying Apple's MANDATORY attribution (the Apple Weather mark + a legal
        link). Verify the legacy widget can show that attribution before enabling.

    Endpoint shape (for reference):
      GET https://weatherkit.apple.com/api/v1/weather/en/<lat>/<lon>
          ?dataSets=currentWeather,forecastDaily
          Authorization: Bearer <signed-JWT>
    """
    name = "weatherkit"
    requires_key = True
    attribution = " Apple Weather"

    def __init__(self, *_, **__):
        raise NotImplementedError(
            "weatherkit provider is a stub: it needs Apple Developer credentials, "
            "ES256 JWT signing (PyJWT+cryptography), and verified attribution. See "
            "WeatherKitProvider's docstring.")

    def fetch(self, lat: float, lon: float) -> dict:  # pragma: no cover
        raise NotImplementedError


class HomeAssistantProvider(Provider):
    """Home Assistant weather entity (https://www.home-assistant.io/integrations/weather/).

    STUB -- interface only. When wired, it would read a configured entity's
    current state and call the weather.get_forecasts service for the daily
    forecast, against a local HA instance:

      GET  <ha-url>/api/states/<entity_id>
      POST <ha-url>/api/services/weather/get_forecasts   {"type":"daily",...}
           Authorization: Bearer <long-lived-token>   (kept server-side, never logged)

    HA weather state/forecast already carry temperature, humidity, wind and a
    condition string (sunny, cloudy, rainy, ...), which map to panel icons; sun
    times come from HA's sun.sun entity or Open-Meteo for the same coordinates.
    Nice when the operator already has their own station/provider in HA.
    """
    name = "homeassistant"
    requires_key = True
    attribution = "Weather data via Home Assistant"

    def __init__(self, url: str = "", token: str = "", entity: str = ""):
        if not (url and token and entity):
            raise ValueError(
                "homeassistant provider is a stub and also needs --ha-url, "
                "--ha-token and --ha-entity; wiring is not implemented yet.")
        raise NotImplementedError(
            "homeassistant provider is a stub: see HomeAssistantProvider's docstring.")

    def fetch(self, lat: float, lon: float) -> dict:  # pragma: no cover
        raise NotImplementedError


PROVIDERS = {
    "open-meteo": OpenMeteoProvider,
    "nws": NWSProvider,
    "wunderground": WundergroundProvider,
    "weatherapi": WeatherAPIProvider,
    "weatherkit": WeatherKitProvider,
    "homeassistant": HomeAssistantProvider,
}


# ---------------------------------------------------------------------------
# Cached, coalesced fetch through the chosen provider
# ---------------------------------------------------------------------------

def fetch_weather(lat: float, lon: float) -> dict:
    key = (PROVIDER.name, round(lat, 4), round(lon, 4))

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
        data = PROVIDER.fetch(lat, lon)
        with _cache_lock:
            _weather_cache[key] = (time.time(), data)
            _bound(_weather_cache)
        return data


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
            weather = fetch_weather(lat, lon)
            if feed == "cur":
                body = build_current_xml(weather, city, state)
            elif feed == "for":
                body = build_forecast_xml(weather)
            else:  # "sun"
                body = build_sun_xml(weather)
        except Exception as exc:
            # Never log the raw exception string: for keyed providers (TWC,
            # weatherapi) the upstream URL carries the API key in a query
            # parameter, and it can appear in an HTTPError/URLError message.
            # Log the provider and error *type* only; the client sees a generic
            # 502 with no detail.
            print(f"{PROVIDER.name}: {feed} request failed "
                  f"({type(exc).__name__})", file=sys.stderr)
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
# Provider construction
# ---------------------------------------------------------------------------

def _resolve_secret(cli_value: str | None, env_name: str, file_path: str | None) -> str:
    """Resolve a secret from --flag, a *-file, or an env var. Never printed."""
    if cli_value:
        return cli_value
    if file_path:
        with open(file_path, "r", encoding="utf-8") as fh:
            return fh.read().strip()
    return os.environ.get(env_name, "")


def make_provider(args) -> Provider:
    name = args.provider
    cls = PROVIDERS.get(name)
    if cls is None:
        raise SystemExit(f"unknown provider '{name}'; choose from {', '.join(PROVIDERS)}")

    if name == "wunderground":
        return cls(_resolve_secret(args.wu_api_key, "WU_API_KEY", args.wu_api_key_file))
    if name == "weatherapi":
        return cls(_resolve_secret(args.weatherapi_key, "WEATHERAPI_KEY", args.weatherapi_key_file))
    if name == "homeassistant":
        token = _resolve_secret(args.ha_token, "HA_TOKEN", args.ha_token_file)
        return cls(args.ha_url, token, args.ha_entity)
    if name == "weatherkit":
        return cls()
    return cls()  # open-meteo, nws


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    global _fixed_coords, USER_AGENT, GEOCODER_URL, PROVIDER

    ap = argparse.ArgumentParser(description="Weather proxy for Tuxedo Touch panels")
    ap.add_argument("--provider", default=DEFAULT_PROVIDER, choices=list(PROVIDERS),
                    help=f"weather backend (default {DEFAULT_PROVIDER})")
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
                    help="User-Agent sent to upstream APIs")
    ap.add_argument("--geocoder", default=GEOCODER_URL,
                    help="Nominatim-compatible geocoder endpoint")
    # Per-provider credentials (never baked in; file/env preferred).
    ap.add_argument("--wu-api-key", help="Weather Underground / TWC API key")
    ap.add_argument("--wu-api-key-file", help="file holding the WU API key")
    ap.add_argument("--weatherapi-key", help="weatherapi.com API key")
    ap.add_argument("--weatherapi-key-file", help="file holding the weatherapi.com key")
    ap.add_argument("--ha-url", default="", help="Home Assistant base URL")
    ap.add_argument("--ha-token", help="Home Assistant long-lived token")
    ap.add_argument("--ha-token-file", help="file holding the HA token")
    ap.add_argument("--ha-entity", default="", help="HA weather entity id")
    args = ap.parse_args()

    USER_AGENT = args.user_agent
    GEOCODER_URL = args.geocoder

    if args.lat is not None and args.lon is not None:
        _fixed_coords = (args.lat, args.lon)
        print(f"using fixed coordinates: {args.lat}, {args.lon}", file=sys.stderr)
    elif (args.lat is None) != (args.lon is None):
        ap.error("--lat and --lon must be given together")

    try:
        PROVIDER = make_provider(args)
    except (ValueError, NotImplementedError) as exc:
        raise SystemExit(f"provider '{args.provider}': {exc}")

    if args.ports.strip():
        ports = []
        for tok in args.ports.split(","):
            tok = tok.strip()
            if tok and int(tok) not in ports:
                ports.append(int(tok))
    else:
        ports = [args.port]

    print(f"provider: {PROVIDER.name}", file=sys.stderr)
    if PROVIDER.attribution:
        print(f"attribution: {PROVIDER.attribution.strip()}", file=sys.stderr)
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
