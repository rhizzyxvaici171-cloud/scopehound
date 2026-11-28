import unittest

import _bootstrap  # noqa: F401
from scopehound.checks import run_checks
from scopehound.dns import build_query, parse_response, encode_name
from scopehound.models import HttpInfo, Service, TlsInfo
from scopehound.portscan import parse_ports
from scopehound.profiler import _classify, _normalise, _same_target


class Ports(unittest.TestCase):
    def test_keywords(self):
        self.assertGreater(len(parse_ports("top")), 20)
        self.assertEqual(len(parse_ports("all")), 65535)

    def test_ranges_and_lists(self):
        self.assertEqual(parse_ports("80,443,8000-8002"), [80, 443, 8000, 8001, 8002])

    def test_dedupe_and_sort(self):
        self.assertEqual(parse_ports("443,80,443"), [80, 443])

    def test_out_of_range(self):
        with self.assertRaises(ValueError):
            parse_ports("70000")


class DnsWire(unittest.TestCase):
    def test_roundtrip_query_header(self):
        q = build_query("example.com", 1, 0x1234)
        self.assertEqual(q[:2], b"\x12\x34")
        self.assertIn(b"\x07example\x03com\x00", q)

    def test_encode_rejects_long_label(self):
        with self.assertRaises(ValueError):
            encode_name("a" * 64 + ".com")

    def test_parse_a_record(self):
        # build a minimal response: id, flags, qd=1, an=1
        import struct
        header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        q = encode_name("example.com") + struct.pack("!HH", 1, 1)
        ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + bytes([93, 184, 216, 34])
        qid, rcode, answers = parse_response(header + q + ans)
        self.assertEqual(qid, 0x1234)
        self.assertEqual(rcode, 0)
        self.assertEqual(answers[0].value, "93.184.216.34")


class Classify(unittest.TestCase):
    def test_api_vs_page_vs_asset(self):
        self.assertEqual(_classify("/api/v2/users"), "api")
        self.assertEqual(_classify("/graphql"), "api")
        self.assertEqual(_classify("/about"), "page")
        self.assertEqual(_classify("/static/app.js"), "asset")

    def test_same_target(self):
        self.assertTrue(_same_target("https://example.com/a", "example.com"))
        self.assertFalse(_same_target("https://evil.com/a", "example.com"))

    def test_normalise_skips_schemes(self):
        self.assertIsNone(_normalise("mailto:a@b.com", "/"))
        self.assertIsNone(_normalise("javascript:void(0)", "/"))
        self.assertEqual(_normalise("/api/x", "/"), "/api/x")


class Checks(unittest.TestCase):
    def test_dangerous_service_flagged(self):
        svc = Service(host="h", ip="1.1.1.1", port=6379, name="redis", banner="redis_version:5.0.7")
        f = run_checks([svc])
        self.assertTrue(any(x.check == "exposed-redis" and x.severity == "critical" for x in f))

    def test_expired_cert_is_high(self):
        svc = Service(host="h", ip="1.1.1.1", port=443, name="https", tls=True)
        svc.tls_info = TlsInfo(verified=False, error="certificate has expired", days_left=-3)
        f = run_checks([svc])
        self.assertTrue(any(x.check == "tls-expired" and x.severity == "high" for x in f))

    def test_admin_open_is_high_authed_is_medium(self):
        svc = Service(host="h", ip="1.1.1.1", port=3000, name="http")
        svc.http = HttpInfo(url="http://h:3000/", status=200, title="Grafana")
        svc._headers = {}
        self.assertTrue(any(x.check == "admin-surface" and x.severity == "high"
                            for x in run_checks([svc])))
        svc2 = Service(host="h", ip="1.1.1.1", port=3000, name="http")
        svc2.http = HttpInfo(url="http://h:3000/", status=401, title="Grafana")
        svc2._headers = {"www-authenticate": "Basic"}
        self.assertTrue(any(x.check == "admin-surface" and x.severity == "medium"
                            for x in run_checks([svc2])))


if __name__ == "__main__":
    unittest.main()
