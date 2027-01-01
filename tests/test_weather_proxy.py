#!/usr/bin/env python3
"""Regression tests for weather-proxy.py (stdlib unittest, no dependencies).

Run from the repo root:

    python -m unittest discover -s tests
"""

import argparse
import importlib.util
import io
import json
import os
import re
import socket
import sys
import threading
import time
import unittest
import xml.etree.ElementTree as ET
from urllib.error import URLError

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIXTURES = os.path.join(HERE, "fixtures")


def _load_proxy():
    path = os.path.join(ROOT, "weather-proxy.py")
    spec = importlib.util.spec_from_file_location("weather_proxy", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


wp = _load_proxy()


def _fixture_json(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as f:
        return json.load(f)


def _expected(name):
    with open(os.path.join(FIXTURES, "expected", name), encoding="utf-8") as f:
        return f.read().strip()


SAMPLE = _fixture_json("openmeteo_sample.json")           # raw Open-Meteo payload
WU_CUR = _fixture_json("wu_current.json")
WU_DAY = _fixture_json("wu_daily.json")


def _reset_state():
    with wp._cache_lock:
        wp._geo_cache.clear()
        wp._weather_cache.clear()
        wp._key_locks.clear()
    wp._fixed_coords = None
    wp._nominatim_last = 0.0


def _use_openmeteo(raw=SAMPLE):
    """Point the module at the Open-Meteo provider with a mocked HTTP layer."""
    wp._openmeteo_raw = lambda lat, lon: raw
    wp.PROVIDER = wp.OpenMeteoProvider()


def _normalized_from_openmeteo(raw=SAMPLE):
    wp._openmeteo_raw = lambda lat, lon: raw
    return wp.OpenMeteoProvider().fetch(0.0, 0.0)


def _sun_day(sunrise, sunset, date="2026-12-30"):
    """A one-day normalized payload for the sun builder."""
    return {"daily": [{"date": date, "sunrise": sunrise, "sunset": sunset}]}


# ---------------------------------------------------------------------------
# Icon maps
# ---------------------------------------------------------------------------

class IconMapTests(unittest.TestCase):
    def test_wmo(self):
        self.assertEqual(wp.wmo_to_icon(0), 1)       # clear -> sunny
        self.assertEqual(wp.wmo_to_icon(95), 15)     # thunderstorm
        self.assertEqual(wp.wmo_to_icon(3), 7)       # overcast -> cloudy
        self.assertEqual(wp.wmo_to_icon(None), 7)
        self.assertEqual(wp.wmo_to_icon("x"), 7)

    def test_twc(self):
        self.assertEqual(wp.twc_to_icon(32), 1)      # sunny
        self.assertEqual(wp.twc_to_icon(4), 15)      # thunderstorms
        self.assertEqual(wp.twc_to_icon(16), 22)     # snow
        self.assertEqual(wp.twc_to_icon(999), 7)

    def test_nws_keywords(self):
        self.assertEqual(wp.nws_to_icon("Sunny"), 1)
        self.assertEqual(wp.nws_to_icon("Chance Rain Showers"), 18)
        self.assertEqual(wp.nws_to_icon("Thunderstorm"), 15)
        self.assertEqual(wp.nws_to_icon("Areas of Fog"), 11)
        self.assertEqual(wp.nws_to_icon(""), 7)

    def test_nws_specific_conditions_precede_generic_keywords(self):
        # NWS scattered/partly sunny uses the partly-cloudy glyph; broken
        # clouds use mostly cloudy. Precipitation still outranks cloud cover.
        cases = {
            "Partly Cloudy": 3,
            "Partly Sunny": 3,
            "Mostly Cloudy": 6,
            "Cloudy": 7,
            "Overcast": 7,
            "Mostly Sunny": 2,
            "Snow Flurries": 19,
            "Blizzard": 22,
            "Mostly Cloudy then Rain": 18,
            "Partly Cloudy then Thunderstorms": 15,
            "https://api.weather.gov/icons/land/day/sct": 3,
            "https://api.weather.gov/icons/land/night/bkn": 6,
        }
        for text, icon in cases.items():
            with self.subTest(text=text):
                self.assertEqual(wp.nws_to_icon(text), icon)

    def test_weatherapi(self):
        self.assertEqual(wp.weatherapi_to_icon(1000), 1)
        self.assertEqual(wp.weatherapi_to_icon(1189), 18)   # rain
        self.assertEqual(wp.weatherapi_to_icon(1066), 19)   # light snow
        self.assertEqual(wp.weatherapi_to_icon(0), 7)

    def test_no_map_emits_a_blank_hole(self):
        # The panel renders <icon> by indexing a firmware bitmap table; indices
        # 0, 9, 10 (and >=27) are NULL holes that draw a BLANK tile. No provider
        # map -- nor the builders' fallback -- may ever emit one.
        emitted = set()
        emitted.update(i for i, _ in wp.WMO_MAP.values())
        emitted.update(wp.TWC_ICON_MAP.values())
        emitted.update(i for _, i in wp._NWS_KEYWORDS)
        emitted.update(wp.WEATHERAPI_ICON_MAP.values())
        emitted.add(7)  # build_current_xml / build_forecast_xml default
        self.assertTrue(emitted.isdisjoint(wp.PANEL_ICON_HOLES),
                        f"hole codes emitted: {sorted(emitted & wp.PANEL_ICON_HOLES)}")
        self.assertTrue(emitted <= wp.PANEL_ICON_VALID,
                        f"out-of-range codes: {sorted(emitted - wp.PANEL_ICON_VALID)}")


# ---------------------------------------------------------------------------
# Local-ISO normalization helpers
# ---------------------------------------------------------------------------

class IsoHelperTests(unittest.TestCase):
    def test_iso_local_minute(self):
        self.assertEqual(wp.iso_local_minute("2026-12-30T07:24"), "2026-12-30T07:24")
        self.assertEqual(wp.iso_local_minute("2026-12-30T07:31:08-0600"),
                         "2026-12-30T07:31")        # strips seconds + offset
        self.assertEqual(wp.iso_local_minute(""), "")
        self.assertEqual(wp.iso_local_minute(None), "")

    def test_ampm_to_iso(self):
        self.assertEqual(wp.ampm_to_iso("2026-12-30", "07:24 AM"), "2026-12-30T07:24")
        self.assertEqual(wp.ampm_to_iso("2026-12-30", "5:32 PM"), "2026-12-30T17:32")
        self.assertEqual(wp.ampm_to_iso("2026-12-30", "12:05 AM"), "2026-12-30T00:05")
        self.assertEqual(wp.ampm_to_iso("2026-12-30", "bad"), "")


# ---------------------------------------------------------------------------
# XML builders (consume the normalized shape)
# ---------------------------------------------------------------------------

class BuilderTests(unittest.TestCase):
    def test_current_matches_fixture(self):
        n = _normalized_from_openmeteo()
        self.assertEqual(wp.build_current_xml(n, "Springfield", "Illinois"),
                         _expected("cur.xml"))

    def test_forecast_matches_fixture(self):
        out = wp.build_forecast_xml(_normalized_from_openmeteo())
        self.assertEqual(out, _expected("for.xml"))
        self.assertEqual(out.count("<name>"), 5)
        self.assertIn("<name>Today</name>", out)

    def test_sun_matches_fixture(self):
        out = wp.build_sun_xml(_normalized_from_openmeteo())
        self.assertEqual(out, _expected("sun.xml"))
        self.assertTrue(out.startswith("<city>"))

    def test_missing_optional_fields_degrade(self):
        out = wp.build_current_xml({"current": {"temp": 50}}, "", "")
        self.assertIn("<temp>50</temp>", out)
        self.assertIn("<rhumid>0</rhumid>", out)
        self.assertIn("<icon>7</icon>", out)

    def test_current_missing_required_raises(self):
        with self.assertRaises(ValueError):
            wp.build_current_xml({"current": {}}, "", "")

    def test_forecast_rejects_missing_temp(self):
        # Unknown temperature must NOT become a real 0 F; reject instead.
        with self.assertRaises(ValueError):
            wp.build_forecast_xml({"daily": []})
        with self.assertRaises(ValueError):          # night-only "today": no high
            wp.build_forecast_xml({"daily": [{"date": "2026-12-30", "name": "Today",
                                              "high": None, "low": 40, "icon": 1}]})
        with self.assertRaises(ValueError):          # a later day truncated
            wp.build_forecast_xml({"daily": [
                {"date": "2026-12-30", "high": 60, "low": 40, "icon": 1},
                {"date": "2026-12-31", "high": None, "low": None, "icon": 1}]})


# ---------------------------------------------------------------------------
# Solar wire contract (verbatim merged helpers, adapted to the list shape)
# ---------------------------------------------------------------------------

class SolarContractTests(unittest.TestCase):
    def test_round_trip_against_stock_numeric_contract(self):
        # The stock parser reads decimal prefixes at byte 0 and byte 2 and adds
        # 12 to the sunset hour, ignoring AM/PM. Cover every representable
        # minute, not just the single-digit golden string.
        def decode(value, sunset=False):
            def prefix(s):
                m = re.match(r"\s*([+-]?[0-9]+)", s)
                return int(m.group(1)) if m else 0
            return prefix(value) + (12 if sunset else 0), prefix(value[2:])

        for hour in range(12):
            for minute in range(60):
                weather = _sun_day(f"2026-12-30T{hour:02d}:{minute:02d}",
                                   f"2026-12-30T{hour + 12:02d}:{minute:02d}")
                day = ET.fromstring(wp.build_sun_xml(weather)).find("day")
                self.assertEqual(decode(day.findtext("sunrise")), (hour, minute))
                self.assertEqual(decode(day.findtext("sunset"), True),
                                 (hour + 12, minute))
        # Two-digit hours use a space so strtol(s+2) skips it, not a colon.
        self.assertEqual(
            wp._panel_solar_time(wp._parse_solar_time("2026-12-30T10:37"),
                                 sunset=False), "10 37 AM")

    def test_rejects_missing_invalid_or_unrepresentable(self):
        for data in (
                {"daily": []},                                       # no data
                _sun_day(None, "2026-12-30T18:30"),                  # null time
                _sun_day("2026-12-30T12:30", "2026-12-30T18:30"),    # PM sunrise
                _sun_day("2026-12-30T06:30", "2026-12-30T11:30"),    # AM sunset
                _sun_day("2026-12-30T06:30", "2026-12-31T18:30"),    # cross-day
                _sun_day("2026-12-30T06:99", "2026-12-30T18:30"),    # bad minute
                _sun_day("2026-12-30T06:30", "2026-12-30T18:30",
                         date="2026-12-31")):                        # date mismatch
            with self.subTest(data=data), self.assertRaises(ValueError):
                wp.build_sun_xml(data)


# ---------------------------------------------------------------------------
# Provider mappings
# ---------------------------------------------------------------------------

class OpenMeteoProviderTests(unittest.TestCase):
    def test_raw_to_normalized(self):
        n = _normalized_from_openmeteo()
        self.assertEqual(n["current"]["temp"], 60.4)
        self.assertEqual(n["current"]["icon"], 2)
        self.assertEqual(len(n["daily"]), 6)
        self.assertEqual(n["daily"][0]["sunrise"], "2026-12-30T07:24")   # local ISO


class WundergroundProviderTests(unittest.TestCase):
    def setUp(self):
        self._orig = wp.http_json
        wp.http_json = lambda url, headers=None, timeout=15: (
            WU_CUR if "observations/current" in url else WU_DAY)

    def tearDown(self):
        wp.http_json = self._orig

    def test_mapping(self):
        n = wp.WundergroundProvider("DUMMY").fetch(39.78, -89.65)
        self.assertEqual(n["current"]["temp"], 63)
        self.assertEqual(n["current"]["icon"], 1)
        self.assertEqual(wp.degrees_to_compass(n["current"]["wind_dir_deg"]), "SSE")
        self.assertEqual(len(n["daily"]), 6)
        self.assertEqual(n["daily"][0]["high"], 63)
        self.assertEqual(n["daily"][1]["name"], "Thu")
        # iconCode 38 (scattered t-storms) used to map to 9 -- a NULL hole that
        # rendered a BLANK tile; it now maps to 15 (thunderstorm), a real glyph.
        self.assertEqual([d["icon"] for d in n["daily"][:5]], [1, 2, 3, 7, 15])
        self.assertEqual(n["daily"][0]["sunrise"], "2026-12-30T07:31")   # local ISO
        # And it formats correctly through the shared builder.
        out = wp.build_sun_xml(n)
        self.assertIn("<sunrise>7:31 AM</sunrise>", out)
        self.assertIn("<sunset>5:32 PM</sunset>", out)

    def test_no_key_raises(self):
        with self.assertRaises(ValueError):
            wp.WundergroundProvider("")


class NwsProviderTests(unittest.TestCase):
    def setUp(self):
        self._orig = wp.http_json
        pts = _fixture_json("nws_points.json")
        sta = _fixture_json("nws_stations.json")
        obs = _fixture_json("nws_obs.json")
        fc = _fixture_json("nws_forecast.json")
        sun = {"daily": {"time": ["2026-12-30", "2026-12-31", "2027-01-01"],
                         "sunrise": ["2026-12-30T07:31", "2026-12-31T07:31",
                                     "2027-01-01T07:31"],
                         "sunset": ["2026-12-30T17:32", "2026-12-31T17:32",
                                    "2027-01-01T17:32"]}}

        def dispatch(url, headers=None, timeout=15):
            if "observations/latest" in url:
                return obs
            if url.endswith("/stations"):
                return sta
            if url.endswith("/forecast"):
                return fc
            if "open-meteo" in url:
                return sun
            if "/points/" in url:
                return pts
            raise AssertionError("unexpected url: " + url)

        wp.http_json = dispatch

    def tearDown(self):
        wp.http_json = self._orig

    def test_current_units_and_location(self):
        n = wp.NWSProvider().fetch(39.78, -89.65)
        self.assertEqual(n["city"], "Springfield")
        self.assertEqual(n["state"], "IL")
        self.assertEqual(wp._round(n["current"]["temp"]), 63)       # 17.2 C -> 62.96 F
        self.assertEqual(wp._round(n["current"]["wind_speed"]), 13)  # 20.9 km/h
        self.assertEqual(n["current"]["icon"], 2)

    def test_forecast_folds_day_night(self):
        n = wp.NWSProvider().fetch(39.78, -89.65)
        self.assertEqual(len(n["daily"]), 3)
        self.assertEqual([d["high"] for d in n["daily"]], [63, 68, 74])
        self.assertEqual([d["low"] for d in n["daily"]], [46, 57, 62])
        self.assertEqual(n["daily"][0]["sunrise"], "2026-12-30T07:31")   # from OM
        self.assertIn("<sunrise>7:31 AM</sunrise>", wp.build_sun_xml(n))


# ---------------------------------------------------------------------------
# Provider selection + credential resolution
# ---------------------------------------------------------------------------

def _args(**over):
    base = dict(provider="open-meteo", wu_api_key=None, wu_api_key_file=None,
                weatherapi_key=None, weatherapi_key_file=None,
                ha_url="", ha_token=None, ha_token_file=None, ha_entity="")
    base.update(over)
    return argparse.Namespace(**base)


class ProviderSelectionTests(unittest.TestCase):
    def setUp(self):
        for k in ("WU_API_KEY", "WEATHERAPI_KEY", "HA_TOKEN"):
            os.environ.pop(k, None)

    def test_keyless(self):
        self.assertIsInstance(wp.make_provider(_args(provider="open-meteo")),
                              wp.OpenMeteoProvider)
        self.assertIsInstance(wp.make_provider(_args(provider="nws")),
                              wp.NWSProvider)

    def test_wunderground_needs_key(self):
        with self.assertRaises(ValueError):
            wp.make_provider(_args(provider="wunderground"))
        self.assertIsInstance(
            wp.make_provider(_args(provider="wunderground", wu_api_key="k")),
            wp.WundergroundProvider)

    def test_key_from_env(self):
        os.environ["WU_API_KEY"] = "envkey"
        try:
            self.assertIsInstance(
                wp.make_provider(_args(provider="wunderground")),
                wp.WundergroundProvider)
        finally:
            os.environ.pop("WU_API_KEY", None)

    def test_key_from_file(self):
        import tempfile
        fd, path = tempfile.mkstemp()
        os.write(fd, b"  filekey\n")
        os.close(fd)
        try:
            self.assertIsInstance(
                wp.make_provider(_args(provider="weatherapi", weatherapi_key_file=path)),
                wp.WeatherAPIProvider)
        finally:
            os.unlink(path)

    def test_stub_providers_raise(self):
        with self.assertRaises(NotImplementedError):
            wp.make_provider(_args(provider="weatherkit"))
        with self.assertRaises(ValueError):
            wp.make_provider(_args(provider="homeassistant"))


# ---------------------------------------------------------------------------
# Path routing
# ---------------------------------------------------------------------------

class PathTests(unittest.TestCase):
    def test_good_paths(self):
        for p in ("/US/cur/62704.xml", "/ca/for/90210.xml", "/us/sun/1001.xml"):
            self.assertTrue(wp._PATH_RE.match(p), p)

    def test_bad_paths(self):
        for p in ("/US/xxx/62704.xml", "/U/cur/62704.xml", "/US/cur/abc.xml",
                  "/US/cur/62704", "/cur/62704.xml", "/US/cur/62704.xml/../x"):
            self.assertIsNone(wp._PATH_RE.match(p), p)


# ---------------------------------------------------------------------------
# Caching: (provider, country, zip) keys, coalescing, TTL
# ---------------------------------------------------------------------------

class CacheTests(unittest.TestCase):
    def setUp(self):
        _reset_state()
        _use_openmeteo()

    def test_geocode_cached_by_country_zip(self):
        calls = []
        wp._nominatim_lookup = lambda z, cc: (calls.append((z, cc)) or (1.0, 2.0, "C", "S"))
        wp.geocode_zip("62704", "US")
        wp.geocode_zip("62704", "us")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0], ("62704", "us"))
        wp.geocode_zip("62704", "ca")
        self.assertEqual(len(calls), 2)

    def test_fixed_coords_skip_geocoding(self):
        wp._fixed_coords = (29.76, -95.37)
        wp._nominatim_lookup = lambda z, cc: self.fail("should not geocode")
        lat, lon, city, state = wp.geocode_zip("62704", "US")
        self.assertEqual((lat, lon), (29.76, -95.37))

    def test_concurrent_fetch_coalesces(self):
        n = {"c": 0}

        def fake(lat, lon):
            n["c"] += 1
            time.sleep(0.2)
            return SAMPLE
        wp._openmeteo_raw = fake
        ts = [threading.Thread(target=wp.fetch_weather, args=(1.2345, 2.3456))
              for _ in range(8)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(n["c"], 1)

    def test_cache_ttl_expiry(self):
        n = {"c": 0}
        wp._openmeteo_raw = lambda lat, lon: (n.__setitem__("c", n["c"] + 1) or SAMPLE)
        wp.fetch_weather(5.0, 6.0)
        self.assertEqual(n["c"], 1)
        wp.fetch_weather(5.0, 6.0)
        self.assertEqual(n["c"], 1)
        with wp._cache_lock:
            key = (wp.PROVIDER.name, round(5.0, 4), round(6.0, 4))
            ts, data = wp._weather_cache[key]
            wp._weather_cache[key] = (ts - wp.CACHE_TTL - 1, data)
        wp.fetch_weather(5.0, 6.0)
        self.assertEqual(n["c"], 2)

    def test_upstream_failure_propagates(self):
        def boom(lat, lon):
            raise OSError("upstream down")
        wp._openmeteo_raw = boom
        with self.assertRaises(OSError):
            wp.fetch_weather(7.0, 8.0)


# ---------------------------------------------------------------------------
# Live server: status codes, framing, and the raw 200 response
# ---------------------------------------------------------------------------

class ServerTests(unittest.TestCase):
    def setUp(self):
        _reset_state()
        wp._fixed_coords = (29.76, -95.37)
        _use_openmeteo()
        self.srv = wp.WeatherServer(("127.0.0.1", 0), wp.WeatherHandler)
        self.port = self.srv.server_address[1]
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.t.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def _send(self, raw: bytes) -> bytes:
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            s.sendall(raw)
            buf = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
        except socket.timeout:
            pass
        finally:
            s.close()
        return buf

    def _status(self, raw: bytes) -> int:
        resp = self._send(raw)
        return int(resp.split(b"\r\n", 1)[0].split(b" ")[1])

    @staticmethod
    def _req(method, path, headers=""):
        return (f"{method} {path} HTTP/1.1\r\nHost: x\r\n{headers}"
                "Connection: close\r\n\r\n").encode()

    def test_get_current_200(self):
        resp = self._send(self._req("GET", "/US/cur/62704.xml"))
        self.assertIn(b"200 OK", resp.split(b"\r\n", 1)[0])
        body = resp.split(b"\r\n\r\n", 1)[1].decode().strip()
        self.assertTrue(body.startswith("<current>"))
        self.assertIn("<temp>60</temp>", body)
        self.assertIn("<icon>2</icon>", body)
        self.assertIn("<windspeed>12</windspeed>", body)

    def test_post_forecast_200(self):
        resp = self._send(self._req("POST", "/US/for/62704.xml", "Content-Length: 0\r\n"))
        self.assertIn(b"200 OK", resp.split(b"\r\n", 1)[0])
        self.assertIn(b"<forecast>", resp)

    def test_unknown_path_404(self):
        self.assertEqual(self._status(self._req("GET", "/US/xxx/62704.xml")), 404)

    def test_transfer_encoding_rejected_400(self):
        self.assertEqual(
            self._status(self._req("POST", "/US/cur/62704.xml",
                                   "Transfer-Encoding: chunked\r\n")), 400)

    def test_duplicate_content_length_400(self):
        self.assertEqual(
            self._status(self._req("POST", "/US/cur/62704.xml",
                                   "Content-Length: 0\r\nContent-Length: 5\r\n")), 400)

    def test_non_numeric_content_length_400(self):
        self.assertEqual(
            self._status(self._req("POST", "/US/cur/62704.xml",
                                   "Content-Length: abc\r\n")), 400)

    def test_oversize_body_413(self):
        self.assertEqual(
            self._status(self._req("POST", "/US/cur/62704.xml",
                                   "Content-Length: 5000\r\n")), 413)

    def test_invalid_solar_payload_502(self):
        # A successful upstream fetch with no usable sun must reject, not emit
        # a fabricated time the numeric parser would read as zero.
        wp._openmeteo_raw = lambda lat, lon: {
            "current": {"temperature_2m": 60},
            "daily": {"time": ["2026-12-30"], "temperature_2m_max": [60],
                      "temperature_2m_min": [40], "weather_code": [1],
                      "sunrise": [], "sunset": []}}
        resp = self._send(self._req("GET", "/US/sun/62704.xml"))
        self.assertIn(b"502", resp.split(b"\r\n", 1)[0])
        self.assertNotIn(b"<sunrise>", resp)

    def test_upstream_failure_502(self):
        wp._openmeteo_raw = lambda lat, lon: (_ for _ in ()).throw(OSError("down"))
        self.assertEqual(self._status(self._req("GET", "/US/cur/62704.xml")), 502)


# ---------------------------------------------------------------------------
# Credential hygiene: an API key must never reach the logs or the client
# ---------------------------------------------------------------------------

class CredentialLeakTests(unittest.TestCase):
    SECRET = "SECRETKEY0bd13d"

    def setUp(self):
        _reset_state()
        wp._fixed_coords = (29.76, -95.37)
        # A keyed provider whose upstream call fails with the key embedded in
        # the exception string (as a real HTTPError URL would carry it).
        wp.PROVIDER = wp.WundergroundProvider(self.SECRET)
        wp.http_json = lambda url, headers=None, timeout=15: (_ for _ in ()).throw(
            URLError(f"<urlopen error api.weather.com/...apiKey={self.SECRET}>"))
        self.srv = wp.WeatherServer(("127.0.0.1", 0), wp.WeatherHandler)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        _reset_state()

    def test_key_absent_from_logs_and_response(self):
        req = ("GET /US/cur/62704.xml HTTP/1.1\r\nHost: x\r\n"
               "Connection: close\r\n\r\n").encode()
        buf = io.StringIO()
        old = sys.stderr
        sys.stderr = buf
        try:
            s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
            s.sendall(req)
            resp = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                resp += chunk
            s.close()
        finally:
            sys.stderr = old
        self.assertIn(b"502", resp.split(b"\r\n", 1)[0])
        self.assertNotIn(self.SECRET.encode(), resp)         # not in client error
        self.assertNotIn(self.SECRET, buf.getvalue())        # not in logs
        self.assertIn("wunderground", buf.getvalue())        # provider logged
        self.assertIn("URLError", buf.getvalue())            # type logged


# ---------------------------------------------------------------------------
# Image guard: shipped /etc/hosts weather entries must stay commented
# ---------------------------------------------------------------------------

class ImageHostsTests(unittest.TestCase):
    def test_weather_entries_commented_in_image(self):
        path = os.path.join(ROOT, "image", "etc", "hosts")
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        weather = [ln for ln in lines if "tuxconnect.info" in ln]
        self.assertEqual(len(weather), 3, "expected 3 weather host lines")
        for ln in weather:
            self.assertTrue(ln.lstrip().startswith("#"),
                            f"weather host line must ship commented: {ln!r}")


if __name__ == "__main__":
    unittest.main()
