"""End-to-end: run the built-in lab on loopback and scan it, exercising the whole pipeline
including reverse-engineering. Loopback only, so it is safe and authorized by definition."""
import asyncio
import unittest

import _bootstrap  # noqa: F401
from scopehound.engine import Engine
from scopehound.lab import LAB_SERVICES, _handle
from scopehound.scope import Guard, Scope


async def _start_lab():
    servers = []
    for port, kind, _desc in LAB_SERVICES:
        srv = await asyncio.start_server(lambda r, w, k=kind: _handle(r, w, k), "127.0.0.1", port)
        servers.append(srv)
    return servers


async def _run():
    servers = await _start_lab()
    try:
        scope = Scope.parse("# authorization: self-test, loopback lab owned by me\n127.0.0.1/32\n")
        guard = Guard(scope)
        engine = Engine(scope, guard, ports="6379,8081-8083", discover=False,
                        reverse_engineer=True, timeout=2.0)
        result = await engine.run()
        return result, engine.profiles, guard
    finally:
        for s in servers:
            s.close()
        await asyncio.gather(*(s.wait_closed() for s in servers), return_exceptions=True)


class LabEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.result, cls.profiles, cls.guard = asyncio.run(_run())
        except OSError as exc:
            raise unittest.SkipTest(f"could not bind lab ports: {exc}")

    def test_services_found(self):
        ports = {s.port for s in self.result.services}
        self.assertEqual(ports, {6379, 8081, 8082, 8083})

    def test_redis_is_critical(self):
        self.assertTrue(any(f.check == "exposed-redis" and f.severity == "critical"
                            for f in self.result.findings))

    def test_admin_interface_flagged(self):
        self.assertTrue(any(f.check == "admin-surface" for f in self.result.findings))

    def test_js_secret_found(self):
        self.assertTrue(any(f.check == "js-secret" for f in self.result.findings))

    def test_reverse_engineering_recovers_api(self):
        app = self.profiles.get("127.0.0.1:8082")
        self.assertIsNotNone(app)
        self.assertIn("/api/v2/products", app.api_endpoints)
        self.assertIn("/graphql", app.api_endpoints)
        self.assertIn("/admin", app.robots_disallow)

    def test_nothing_out_of_scope_touched(self):
        self.assertEqual(self.guard.blocked, 0)
        self.assertGreater(self.guard.allowed, 0)


if __name__ == "__main__":
    unittest.main()
