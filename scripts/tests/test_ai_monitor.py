import base64
import argparse
import datetime as dt
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).parents[1] / "ai-monitor.py"
SPEC = importlib.util.spec_from_file_location("ai_monitor", MODULE_PATH)
ai_monitor = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = ai_monitor
SPEC.loader.exec_module(ai_monitor)


def result(stream_id, client, start, port=7070):
    return {
        "Stream": {
            "ID": stream_id,
            "Protocol": "TCP",
            "Client": {"Host": client, "Port": 12345, "Bytes": 10},
            "Server": {"Host": "10.10.1.1", "Port": port, "Bytes": 20},
            "FirstPacket": start,
            "LastPacket": start,
            "Index": "test",
        },
        "Tags": [],
    }


class AIMonitorTests(unittest.TestCase):
    def test_monitor_client_uses_configured_username(self):
        client = ai_monitor.MonitorClient("http://127.0.0.1:6753", "custom-user", "secret")
        encoded = client.headers["Authorization"].removeprefix("Basic ")
        self.assertEqual(base64.b64decode(encoded), b"custom-user:secret")

    def test_parse_dotenv_does_not_execute_values(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env"
            path.write_text(
                "# comment\nPKAPPA2_USER_PASSWORD='quoted value'\n"
                "BAD-KEY=no\nDANGEROUS=$(touch /tmp/never)\n",
                encoding="utf-8",
            )
            values = ai_monitor.parse_dotenv(path)
        self.assertEqual(values["PKAPPA2_USER_PASSWORD"], "quoted value")
        self.assertEqual(values["DANGEROUS"], "$(touch /tmp/never)")
        self.assertNotIn("BAD-KEY", values)

    def test_duration_parser(self):
        self.assertEqual(ai_monitor.parse_duration("15m"), dt.timedelta(minutes=15))
        with self.assertRaises(Exception):
            ai_monitor.parse_duration("tomorrow")

    def test_service_tag_wins_over_capture_source(self):
        tags = [{"Name": "service/Poetica", "Definition": "sport:7070"}]
        capture = {"Sources": [{"Name": "Poetica", "Ports": [9999], "Running": True}]}
        name, query = ai_monitor.resolve_service_query("poetica", None, tags, capture)
        self.assertEqual(name, "Poetica")
        self.assertEqual(query, 'service:"Poetica"')

    def test_capture_source_becomes_port_query(self):
        capture = {"Sources": [{"Name": "API", "Ports": [8080, 7070, 8080]}]}
        name, query = ai_monitor.resolve_service_query("api", None, [], capture)
        self.assertEqual(name, "API")
        self.assertEqual(query, "sport:7070,8080")

    def test_client_ip_chains_include_exact_one_second_and_isolate_clients(self):
        streams = [
            result(1, "10.0.0.1", "2026-12-02T10:00:00Z"),
            result(2, "10.0.0.2", "2026-12-02T10:00:00.500Z"),
            result(3, "10.0.0.1", "2026-12-02T10:00:01Z"),
            result(4, "10.0.0.1", "2026-12-02T10:00:02.001Z"),
        ]
        chains = ai_monitor.group_chains(streams, "client-ip")
        ids = sorted(sorted(item["Stream"]["ID"] for item in chain) for chain in chains)
        self.assertEqual(ids, [[1, 3], [2], [4]])

    def test_default_nat_port_grouping_uses_tuple_and_exact_one_second(self):
        streams = [
            result(1, "203.0.113.10", "2026-12-02T10:00:00Z"),
            result(2, "203.0.113.10", "2026-12-02T10:00:01Z"),
            result(3, "203.0.113.10", "2026-12-02T10:00:02.001Z"),
            result(4, "203.0.113.10", "2026-12-02T10:00:00.500Z"),
        ]
        streams[3]["Stream"]["Client"]["Port"] = 54321
        chains = ai_monitor.group_chains(streams)
        self.assertEqual(
            [[item["Stream"]["ID"] for item in chain] for chain in chains],
            [[3], [4], [1, 2]],
        )

    def test_cookie_fingerprints_and_one_second_grouping(self):
        def detail(cookie, response=False):
            header = (
                f"HTTP/1.1 200 OK\r\nSet-Cookie: sid={cookie}; HttpOnly\r\n\r\n"
                if response
                else f"GET / HTTP/1.1\r\nCookie: sid={cookie}; theme=dark\r\n\r\n"
            )
            return {
                "Data": [
                    {
                        "Direction": 1 if response else 0,
                        "Content": base64.b64encode(header.encode()).decode(),
                    }
                ]
            }

        key_a = ai_monitor.cookie_fingerprints(detail("alpha"))
        key_a_response = ai_monitor.cookie_fingerprints(detail("alpha", True))
        key_b = ai_monitor.cookie_fingerprints(detail("beta"))
        self.assertTrue(key_a & key_a_response)
        self.assertFalse(key_a & key_b)
        self.assertNotIn("alpha", "".join(key_a))

        streams = [
            result(1, "203.0.113.10", "2026-12-02T10:00:00Z"),
            result(2, "203.0.113.10", "2026-12-02T10:00:01Z"),
            result(3, "203.0.113.10", "2026-12-02T10:00:02.001Z"),
            result(4, "203.0.113.10", "2026-12-02T10:00:00.500Z"),
        ]
        cookie_keys = {1: key_a, 2: key_a_response, 3: key_a, 4: key_b}
        chains = ai_monitor.group_chains(streams, "cookie", cookie_keys)
        self.assertEqual(
            [[item["Stream"]["ID"] for item in chain] for chain in chains],
            [[3], [4], [1, 2]],
        )

    def test_redaction_removes_flags_and_authentication(self):
        raw = (
            b"Authorization: Bearer abc\r\nCookie: sid=old\r\n\r\n"
            b'{"password":"hunter2","value":"ABCDEFGHIJKLMNOPQRSTUVWXYZ12345="}'
        )
        cleaned, counts = ai_monitor.redact_payload(raw)
        self.assertNotIn(b"Bearer abc", cleaned)
        self.assertNotIn(b"sid=old", cleaned)
        self.assertNotIn(b"hunter2", cleaned)
        self.assertNotIn(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ12345=", cleaned)
        self.assertGreaterEqual(counts.secrets, 3)
        self.assertEqual(counts.flags, 1)

    def test_render_stream_bounds_and_encodes_redacted_data(self):
        raw = b"A" * 100 + b" Authorization: secret"
        detail = {
            "Stream": result(1, "10.0.0.1", "2026-12-02T10:00:00Z")["Stream"],
            "Data": [{"Direction": 0, "Content": base64.b64encode(raw).decode()}],
        }
        rendered, _ = ai_monitor.render_stream(detail, 64)
        decoded = base64.b64decode(rendered["chunks"][0]["contentBase64"])
        self.assertLessEqual(len(decoded), 64 + len(b"\n... <TRUNCATED> ...\n"))
        self.assertTrue(rendered["chunks"][0]["truncated"])

    def test_create_bundle_end_to_end_without_network(self):
        captured = (
            b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=private\r\n\r\n"
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZ12345="
        )
        search_result = result(7, "10.0.0.7", "2026-12-02T10:00:00Z")

        class FakeClient:
            def json(self, method, path, body=None):
                if path == "/api/tags":
                    return [{"Name": "service/API", "Definition": "sport:7070"}]
                if path == "/api/capture/sources":
                    return {"Sources": []}
                if path.startswith("/api/search.json"):
                    return {"Results": [search_result], "MoreResults": False}
                if path.startswith("/api/stream/7.json"):
                    return {
                        "Stream": search_result["Stream"],
                        "Tags": ["service/API"],
                        "Converters": [],
                        "ActiveConverter": "",
                        "Data": [
                            {
                                "Direction": 1,
                                "Content": base64.b64encode(captured).decode(),
                            }
                        ],
                    }
                raise AssertionError((method, path, body))

            def download(self, path, destination):
                self.requested = path
                ai_monitor.secure_write(destination, b"raw-pcap-with-private-data")

        with tempfile.TemporaryDirectory() as directory:
            args = argparse.Namespace(
                service="API",
                query=None,
                since=dt.timedelta(days=3650),
                max_pages=1,
                max_streams=10,
                max_chains=5,
                group_by="cookie",
                max_stream_bytes=4096,
                max_context_bytes=8192,
                converter="auto",
                output=directory,
                no_pcaps=False,
                archive=True,
            )
            bundle = ai_monitor.create_bundle(args, FakeClient())
            context = (bundle / "context.md").read_text(encoding="utf-8")
            self.assertNotIn("sid=private", context)
            self.assertNotIn("ABCDEFGHIJKLMNOPQRSTUVWXYZ12345=", context)
            self.assertIn("<REDACTED_SECRET>", context)
            self.assertIn("<REDACTED_FLAG>", context)
            self.assertEqual((bundle / "pcaps" / "stream-7.pcap").read_bytes(), b"raw-pcap-with-private-data")
            self.assertEqual((bundle / "context.md").stat().st_mode & 0o777, 0o600)
            self.assertTrue(bundle.with_suffix(".tar.gz").is_file())
            manifest = (bundle / "manifest.json").read_text(encoding="utf-8")
            self.assertIn('"groupBy": "cookie"', manifest)


if __name__ == "__main__":
    unittest.main()
