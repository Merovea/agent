import base64
import io
import json
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from merovea_agent.cli import run
from merovea_agent.client import (
    AgentClient,
    AgentError,
    Response,
    UrllibTransport,
    credentials_path,
    normalize_email,
    solve_challenge,
    tidy_domain,
)


class FakeTransport:
    def __init__(self, responses):
        self.responses = list(responses)
        self.requests = []

    def send(self, method, url, headers, body=None):
        self.requests.append(
            {
                "method": method,
                "url": url,
                "headers": headers,
                "body": json.loads(body) if body is not None else None,
            }
        )
        status, payload = self.responses.pop(0)
        encoded = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        return Response(status, encoded)


def credentials_file(directory, **overrides):
    path = Path(directory) / "agent.json"
    path.write_text(
        json.dumps(
            {
                "baseUrl": "https://example.test/api",
                "accessToken": "access",
                "refreshToken": "refresh",
                "accessExpiresAt": 9_999_999_999_000,
                "refreshExpiresAt": 9_999_999_999_000,
                "scopes": ["findings:read"],
                **overrides,
            }
        ),
        encoding="utf-8",
    )
    return path


class CredentialsPathTests(unittest.TestCase):
    def test_windows_uses_appdata(self):
        path = credentials_path({"APPDATA": "C:/Users/x/AppData/Roaming"}, "Windows", "C:/Users/x")
        self.assertEqual(Path("C:/Users/x/AppData/Roaming/merovea/agent.json"), path)

    def test_macos_uses_application_support(self):
        path = credentials_path({}, "Darwin", "/Users/x")
        self.assertEqual(Path("/Users/x/Library/Application Support/merovea/agent.json"), path)

    def test_linux_uses_xdg(self):
        path = credentials_path({"XDG_CONFIG_HOME": "/home/x/.cfg"}, "Linux", "/home/x")
        self.assertEqual(Path("/home/x/.cfg/merovea/agent.json"), path)

    def test_override_wins(self):
        path = credentials_path({"MEROVEA_AGENT_CONFIG": "/tmp/a.json"}, "Linux", "/home/x")
        self.assertEqual(Path("/tmp/a.json"), path)


class TransportTests(unittest.TestCase):
    def test_network_failure_becomes_agent_error(self):
        with mock.patch(
            "urllib.request.urlopen",
            side_effect=urllib.error.URLError("name resolution failed"),
        ):
            with self.assertRaises(AgentError) as raised:
                UrllibTransport().send("GET", "https://example.test/api/jobs", {})
        self.assertIn("network error: name resolution failed", str(raised.exception))


class CliTests(unittest.TestCase):
    def client(self, directory, transport, output):
        return AgentClient(
            path=credentials_file(directory),
            transport=transport,
            clock=lambda: 1_000.0,
            sleep=lambda seconds: None,
            browser_open=lambda url: True,
            output=output.append,
        )

    def test_min_depth_filters_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            transport = FakeTransport(
                [
                    (
                        200,
                        {
                            "findings": [
                                {"title": "lead", "depth": "observed"},
                                {"title": "real", "depth": "impact"},
                            ]
                        },
                    )
                ]
            )
            output = []
            code = run(
                ["findings", "a-1", "--min-depth", "impact", "--json"],
                self.client(directory, transport, output),
                output.append,
            )
            self.assertEqual(code, 0)
            self.assertEqual([json.loads(output[0])[0]["title"]], ["real"])
            self.assertEqual(
                transport.requests[0]["url"], "https://example.test/api/jobs/a-1/findings"
            )

    def test_refreshes_on_401_then_retries(self):
        with tempfile.TemporaryDirectory() as directory:
            transport = FakeTransport(
                [
                    (401, {"error": "expired"}),
                    (200, {"access_token": "new", "refresh_token": "new-refresh", "expires_in": 3600}),
                    (200, {"jobs": [{"id": "a-1", "status": "complete"}]}),
                ]
            )
            output = []
            code = run(
                ["assessments", "list", "--json"],
                self.client(directory, transport, output),
                output.append,
            )
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(output[0])[0]["id"], "a-1")
            self.assertEqual(transport.requests[1]["url"], "https://example.test/api/oauth/token")
            self.assertEqual(
                transport.requests[2]["headers"]["authorization"], "Bearer new"
            )

    def test_report_writes_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            transport = FakeTransport([(200, b"%PDF-1.7")])
            output = []
            target = Path(directory) / "report.pdf"
            code = run(
                ["report", "a-1", "--format", "pdf", "--out", str(target)],
                self.client(directory, transport, output),
                output.append,
            )
            self.assertEqual(code, 0)
            self.assertEqual(target.read_bytes(), b"%PDF-1.7")

    def test_status_prints_account(self):
        with tempfile.TemporaryDirectory() as directory:
            transport = FakeTransport(
                [(200, {"email": "a@example.test", "organizationId": "org-1", "role": "customer"})]
            )
            output = []
            code = run(["status"], self.client(directory, transport, output), output.append)
            self.assertEqual(code, 0)
            self.assertIn("Account: a@example.test", output[0])
            self.assertIn("Organization: org-1", output[1])


class LoginTests(unittest.TestCase):
    def test_device_flow_saves_tokens_and_account(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "agent.json"
            transport = FakeTransport(
                [
                    (
                        200,
                        {
                            "device_code": "device",
                            "user_code": "ABCD-EFGH",
                            "verification_uri_complete": "https://example.test/connect?code=ABCD-EFGH",
                            "interval": 2,
                        },
                    ),
                    (
                        200,
                        {
                            "access_token": "access",
                            "refresh_token": "refresh",
                            "expires_in": 3600,
                            "refresh_expires_in": 2592000,
                            "scope": "assessments:read findings:read",
                        },
                    ),
                    (200, {"email": "a@example.test", "organizationId": "org-1"}),
                ]
            )
            output = []
            client = AgentClient(
                path=path,
                transport=transport,
                clock=lambda: 1_000.0,
                sleep=lambda seconds: None,
                browser_open=lambda url: True,
                output=output.append,
            )
            client.login(base_url="https://example.test/api", device_name="test")
            saved = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(saved["accessToken"], "access")
            self.assertEqual(saved["account"]["email"], "a@example.test")
            self.assertEqual(saved["scopes"], ["assessments:read", "findings:read"])
            self.assertIn("ABCD-EFGH", output[1])


if __name__ == "__main__":
    unittest.main()

EXPOSURE_CHALLENGE = {
    "parameters": {
        "algorithm": "PBKDF2/SHA-256",
        "cost": 1000,
        "keyLength": 32,
        "nonce": "0123456789abcdef0123456789abcdef",
        "salt": "fedcba9876543210fedcba9876543210",
        "keyPrefix": "dbcd8b91",
        "data": {"purpose": "exposure"},
    },
    "signature": "a" * 64,
}

EXPOSURE_REPORT = {
    "report": {
        "domain": "example.com",
        "headline": "to_fix",
        "partial": False,
        "counts": {"toFix": 2, "unverified": 1, "subdomains": 3},
        "fixFirst": [{"key": "tls.certificate_expiry", "evidence": "expires in 9 days"}],
    },
    "emailed": True,
    "subdomains": ["www.example.com"],
}


class ExposureTests(unittest.TestCase):
    def client(self, directory, transport, output, path=None):
        return AgentClient(
            path=path or (Path(directory) / "agent.json"),
            transport=transport,
            clock=lambda: 1_000.0,
            output=output.append,
        )

    def test_solves_the_challenge_and_checks_anonymously(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(
            "os.environ", {"MEROVEA_API_URL": "https://example.test/api"}
        ):
            transport = FakeTransport([(200, EXPOSURE_CHALLENGE), (200, EXPOSURE_REPORT)])
            output = []
            code = run(
                ["exposure", "check", "https://Example.com/", "--email", "Analyst@Example.test"],
                self.client(directory, transport, output),
                output.append,
            )
            self.assertEqual(code, 0)
            self.assertEqual(
                [request["url"] for request in transport.requests],
                [
                    "https://example.test/api/captcha/challenge?purpose=exposure",
                    "https://example.test/api/exposure",
                ],
            )
            self.assertNotIn("authorization", transport.requests[1]["headers"])
            body = transport.requests[1]["body"]
            self.assertEqual(body["domain"], "example.com")
            self.assertEqual(body["email"], "analyst@example.test")
            payload = json.loads(base64.b64decode(body["captcha"]).decode("utf-8"))
            self.assertEqual(payload["solution"]["counter"], 7)
            self.assertEqual(payload["challenge"], EXPOSURE_CHALLENGE)
            self.assertTrue(any("Exposure of example.com" in line for line in output))
            self.assertTrue(any("To fix: 2" in line for line in output))
            self.assertTrue(any("Report emailed to analyst@example.test" in line for line in output))

    def test_cli_prints_the_report_as_json(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(
            "os.environ", {"MEROVEA_API_URL": "https://example.test/api"}
        ):
            transport = FakeTransport([(200, EXPOSURE_CHALLENGE), (200, EXPOSURE_REPORT)])
            output = []
            code = run(
                ["exposure", "check", "example.com", "--json"],
                self.client(directory, transport, output),
                output.append,
            )
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(output[0]), EXPOSURE_REPORT)
            self.assertNotIn("email", transport.requests[1]["body"])

    def test_reports_a_rate_limit_as_an_agent_error(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(
            "os.environ", {"MEROVEA_API_URL": "https://example.test/api"}
        ):
            transport = FakeTransport(
                [(200, EXPOSURE_CHALLENGE), (429, {"error": "too many checks from this address"})]
            )
            with self.assertRaisesRegex(AgentError, "too many checks from this address"):
                run(
                    ["exposure", "check", "example.com"],
                    self.client(directory, transport, []),
                    lambda line: None,
                )

    def test_refuses_a_malformed_challenge_and_a_bad_email(self):
        with self.assertRaisesRegex(AgentError, "challenge is malformed"):
            solve_challenge({"parameters": None})
        with self.assertRaisesRegex(AgentError, "unsupported spam check algorithm"):
            solve_challenge({"parameters": {**EXPOSURE_CHALLENGE["parameters"], "algorithm": "x"}})
        with self.assertRaisesRegex(AgentError, "email must be an address"):
            normalize_email("not-an-address")
        self.assertIsNone(normalize_email("   "))
        self.assertEqual(tidy_domain("  HTTPS://Example.COM/ "), "example.com")
