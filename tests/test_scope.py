"""The scope guard is the safety-critical part, so it gets the most tests."""
import os
import tempfile
import unittest

import _bootstrap  # noqa: F401
from scopehound.scope import Guard, Scope, ScopeError


class ScopeParsing(unittest.TestCase):
    def test_hosts_wildcards_networks(self):
        s = Scope.parse("# authorization: engagement ACME-1, approved by CISO\n"
                        "example.com\n*.example.com\n203.0.113.0/24\n198.51.100.7\n!vpn.example.com\n")
        s.validate()
        self.assertIn("example.com", s.hosts)
        self.assertIn("example.com", s.wildcards)
        self.assertIn("vpn.example.com", s.excluded_hosts)
        self.assertEqual(len(s.networks), 2)  # /24 and the single /32
        self.assertTrue(s.authorization)

    def test_empty_scope_rejected(self):
        with self.assertRaises(ScopeError):
            Scope.parse("# authorization: x goes here\n").validate()

    def test_missing_authorization_rejected(self):
        with self.assertRaises(ScopeError):
            Scope.parse("example.com\n").validate()

    def test_bare_wildcard_rejected(self):
        with self.assertRaises(ScopeError):
            Scope.parse("ex*ample.com")


class HostMatching(unittest.TestCase):
    def setUp(self):
        self.s = Scope.parse("# authorization: ok, approved\napi.example.com\n*.example.com\n"
                             "!secret.example.com\n")

    def test_exact_and_wildcard(self):
        self.assertTrue(self.s.host_allowed("api.example.com")[0])
        self.assertTrue(self.s.host_allowed("www.example.com")[0])
        self.assertTrue(self.s.host_allowed("a.b.example.com")[0])

    def test_apex_not_matched_by_wildcard(self):
        self.assertFalse(self.s.host_allowed("example.com")[0])

    def test_exclusion_wins(self):
        self.assertFalse(self.s.host_allowed("secret.example.com")[0])

    def test_unrelated_and_suffix_tricks(self):
        self.assertFalse(self.s.host_allowed("evil.com")[0])
        self.assertFalse(self.s.host_allowed("example.com.evil.com")[0])
        self.assertFalse(self.s.host_allowed("notexample.com")[0])

    def test_case_and_trailing_dot(self):
        self.assertTrue(self.s.host_allowed("API.Example.com.")[0])


class IpMatching(unittest.TestCase):
    def setUp(self):
        self.s = Scope.parse("# authorization: ok, approved\nexample.com\n*.example.com\n"
                             "203.0.113.0/24\n!203.0.113.5\n")

    def test_listed_network(self):
        self.assertTrue(self.s.ip_allowed("203.0.113.9")[0])

    def test_excluded_address(self):
        self.assertFalse(self.s.ip_allowed("203.0.113.5")[0])

    def test_address_outside_networks(self):
        self.assertFalse(self.s.ip_allowed("8.8.8.8")[0])

    def test_in_scope_host_to_public_ip_allowed(self):
        ok, _ = self.s.ip_allowed("93.184.216.34", via_host="www.example.com")
        self.assertTrue(ok)

    def test_in_scope_host_to_internal_ip_blocked(self):
        # DNS rebinding guard: a public name resolving to a private range is refused.
        for ip in ("10.0.0.5", "127.0.0.1", "169.254.1.1", "192.168.1.1"):
            ok, why = self.s.ip_allowed(ip, via_host="www.example.com")
            self.assertFalse(ok, ip)

    def test_strict_ip_mode(self):
        self.s.strict_ip = True
        self.assertFalse(self.s.ip_allowed("93.184.216.34", via_host="www.example.com")[0])


class GuardAudit(unittest.TestCase):
    def test_guard_blocks_and_logs(self):
        s = Scope.parse("# authorization: ok, approved\n203.0.113.0/24\n")
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "audit.jsonl")
            g = Guard(s, audit_path=log)
            self.assertTrue(g.check("connect", "203.0.113.7", 80))
            self.assertFalse(g.check("connect", "8.8.8.8", 80))
            self.assertEqual((g.allowed, g.blocked), (1, 1))
            import json
            with open(log, encoding="utf-8") as fh:
                lines = [json.loads(x) for x in fh]
            self.assertEqual(lines[0]["decision"], "allow")
            self.assertEqual(lines[1]["decision"], "block")

    def test_guard_checks_host_then_ip(self):
        s = Scope.parse("# authorization: ok, approved\n*.example.com\n")
        g = Guard(s)
        # out-of-scope host, even if the IP would resolve, is blocked
        self.assertFalse(g.check("connect", "93.184.216.34", 80, host="evil.com"))


if __name__ == "__main__":
    unittest.main()
