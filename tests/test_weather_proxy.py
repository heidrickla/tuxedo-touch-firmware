#!/usr/bin/env python3
"""Regression tests for weather-proxy.py (stdlib unittest, no dependencies).

Run from the repo root:

    python -m unittest discover -s tests
"""

import importlib.util
import json
import os
import socket
import threading
import time
import unittest
import re
import xml.etree.ElementTree as ET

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


SAMPLE = _fixture_json("openmeteo_sample.json")


def _reset_state():
    with wp._cache_lock:
        wp._geo_cache.clear()
        wp._weather_cache.clear()
        wp._key_locks.clear()
    wp._fixed_coords = None
    wp._nominatim_last = 0.0


# ---------------------------------------------------------------------------
# XML builders vs. golden fixtures
# ---------------------------------------------------------------------------

class BuilderTests(unittest.TestCase):
    def test_current_matches_fixture(self):
        self.assertEqual(wp.build_current_xml(SAMPLE, "Springfield", "Illinois"),
                         _expected("cur.xml"))

    def test_forecast_matches_fixture(self):
        out = wp.build_forecast_xml(SAMPLE)
        self.assertEqual(out, _expected("for.xml"))
        # Every tile carries a <name> (tiles 1-3 were blank without it).
        self.assertEqual(out.count("<name>"), 5)
        self.assertIn("<name>Today</name>", out)

    def test_sun_matches_fixture_and_hour_format(self):
        out = wp.build_sun_xml(SAMPLE)
        self.assertEqual(out, _expected("sun.xml"))
        # Root must be <city> and times single-digit-hour "H:MM AM/PM".
        self.assertTrue(out.startswith("<city>"))
        self.assertRegex(out, r"<sunrise>\d:\d\d (AM|PM)</sunrise>")

    def test_missing_optional_fields_degrade(self):
        out = wp.build_current_xml({"current": {"temperature_2m": 50}}, "", "")
        self.assertIn("<temp>50</temp>", out)
        self.assertIn("<rhumid>0</rhumid>", out)   # null humidity -> 0
        self.assertIn("<icon>7</icon>", out)       # null code -> default icon

    def test_missing_required_field_raises(self):
        with self.assertRaises(ValueError):
            wp.build_current_xml({"current": {}}, "", "")
        with self.assertRaises(ValueError):
            wp.build_forecast_xml({"daily": {"time": []}})

    def test_solar_times_round_trip_against_stock_numeric_contract(self):
        # Stock parser calls decimal strtol at offsets 0 and 2; its consumer
        # adds 12 unconditionally for sunset. Cover all representable minutes,
        # not merely the visual XML strings in the golden fixture.
        def decode(value, sunset=False):
            def decimal_prefix(s):
                match = re.match(r"\s*([+-]?[0-9]+)", s)
                return int(match.group(1)) if match else 0
            return decimal_prefix(value) + (12 if sunset else 0), decimal_prefix(value[2:])

        for hour in range(12):
            for minute in range(60):
                weather = {"daily": {"sunrise": [f"2026-12-30T{hour:02d}:{minute:02d}"],
                                     "sunset": [f"2026-12-30T{hour + 12:02d}:{minute:02d}"]}}
                day = ET.fromstring(wp.build_sun_xml(weather)).find("day")
                self.assertEqual(decode(day.findtext("sunrise")), (hour, minute))
                self.assertEqual(decode(day.findtext("sunset"), True), (hour + 12, minute))
        self.assertEqual(wp._panel_solar_time(wp._parse_solar_time("2026-12-30T10:37"),
                                              sunset=False), "10 37 AM")

    def test_solar_feed_rejects_missing_invalid_or_unrepresentable_times(self):
        for data in ({},
                     {"sunrise": [None], "sunset": ["2026-12-30T18:30"]},
                     {"sunrise": ["2026-12-30T12:30"], "sunset": ["2026-12-30T18:30"]},
                     {"sunrise": ["2026-12-30T06:30"], "sunset": ["2026-12-30T11:30"]},
                     {"sunrise": ["2026-12-30T06:30"], "sunset": ["2026-12-31T18:30"]},
                     {"sunrise": ["2026-12-30T06:99"], "sunset": ["2026-12-30T18:30"]},
                     {"time": ["2026-12-31"], "sunrise": ["2026-12-30T06:30"],
                      "sunset": ["2026-12-30T18:30"]}):
            with self.subTest(data=data), self.assertRaises(ValueError):
                wp.build_sun_xml({"daily": data})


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
# Caching: (country, zip) key, coalescing, TTL
# ---------------------------------------------------------------------------

class CacheTests(unittest.TestCase):
    def setUp(self):
        _reset_state()

    def test_geocode_cached_by_country_zip(self):
        calls = []
        wp._nominatim_lookup = lambda z, cc: (calls.append((z, cc)) or (1.0, 2.0, "C", "S"))
        wp.geocode_zip("62704", "US")
        wp.geocode_zip("62704", "us")   # same normalized key -> no new lookup
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0], ("62704", "us"))
        wp.geocode_zip("62704", "ca")   # different country -> new lookup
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
        wp._openmeteo_http = fake
        ts = [threading.Thread(target=wp.fetch_openmeteo, args=(1.2345, 2.3456))
              for _ in range(8)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(n["c"], 1)

    def test_cache_ttl_expiry(self):
        n = {"c": 0}
        wp._openmeteo_http = lambda lat, lon: (n.__setitem__("c", n["c"] + 1) or SAMPLE)
        wp.fetch_openmeteo(5.0, 6.0)
        self.assertEqual(n["c"], 1)
        wp.fetch_openmeteo(5.0, 6.0)          # cached
        self.assertEqual(n["c"], 1)
        # Age the entry past the TTL.
        with wp._cache_lock:
            key = (round(5.0, 4), round(6.0, 4))
            ts, data = wp._weather_cache[key]
            wp._weather_cache[key] = (ts - wp.CACHE_TTL - 1, data)
        wp.fetch_openmeteo(5.0, 6.0)          # refetched
        self.assertEqual(n["c"], 2)

    def test_upstream_failure_propagates(self):
        def boom(lat, lon):
            raise OSError("upstream down")
        wp._openmeteo_http = boom
        with self.assertRaises(OSError):
            wp.fetch_openmeteo(7.0, 8.0)


# ---------------------------------------------------------------------------
# Live server: status codes, framing, and the raw 200 response
# ---------------------------------------------------------------------------

class ServerTests(unittest.TestCase):
    def setUp(self):
        _reset_state()
        wp._fixed_coords = (29.76, -95.37)        # skip geocoding
        wp._openmeteo_http = lambda lat, lon: SAMPLE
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
        # Served with fixed coords (no geocoded city), so assert the structural
        # fields rather than the geocoded-location golden file.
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
        wp._openmeteo_http = lambda lat, lon: {"daily": {"sunrise": [], "sunset": []}}
        response = self._send(self._req("GET", "/US/sun/62704.xml"))
        self.assertIn(b"502", response.split(b"\r\n", 1)[0])
        self.assertNotIn(b"<sunrise>", response)

    def test_upstream_failure_502(self):
        def boom(lat, lon):
            raise OSError("down")
        wp._openmeteo_http = boom
        _reset_state()
        wp._fixed_coords = (29.76, -95.37)
        wp._openmeteo_http = boom
        self.assertEqual(self._status(self._req("GET", "/US/cur/62704.xml")), 502)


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
