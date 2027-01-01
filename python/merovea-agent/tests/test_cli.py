import base64
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from merovea_agent.cli import main, run
from merovea_agent.client import (
    DEFAULT_BASE,
    AgentClient,
    AgentError,
    Response,
    UrllibTransport,
    credentials_path,
    normalize_email,
    read_credentials,
    save_credentials,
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


class CredentialStorageTests(unittest.TestCase):
    def test_platform_fallbacks_and_defaults(self):
        self.assertEqual(
            credentials_path({}, "Windows", "/home/x"),
            Path("/home/x/AppData/Roaming/merovea/agent.json"),
        )
        self.assertEqual(
            credentials_path({}, "Linux", "/home/x"),
            Path("/home/x/.config/merovea/agent.json"),
        )
        with mock.patch.dict(os.environ, {"MEROVEA_AGENT_CONFIG": "/tmp/env.json"}):
            self.assertEqual(credentials_path(), Path("/tmp/env.json"))
        with (
            mock.patch.dict(
                os.environ,
                {"HOME": "/home/x", "USERPROFILE": "/home/x", "APPDATA": "/home/x/AppData"},
            ),
            mock.patch("merovea_agent.client.platform_module.system", return_value="Linux"),
        ):
            self.assertTrue(credentials_path().as_posix().endswith("merovea/agent.json"))

    def test_read_save_and_chmod_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "nested" / "agent.json"
            self.assertIsNone(read_credentials(path))
            with mock.patch.object(Path, "chmod", side_effect=OSError("read-only")):
                save_credentials(path, {"baseUrl": "https://example.test"})
            self.assertEqual(
                read_credentials(path), {"baseUrl": "https://example.test"}
            )
            path.write_text("not json", encoding="utf-8")
            self.assertIsNone(read_credentials(path))


class TransportAndClientTests(unittest.TestCase):
    def test_urllib_transport_success_and_http_error(self):
        response = mock.MagicMock()
        response.status = 200
        response.read.return_value = b"ok"
        context = mock.MagicMock()
        context.__enter__.return_value = response
        with mock.patch("urllib.request.urlopen", return_value=context):
            result = UrllibTransport().send("GET", "https://example.test", {})
        self.assertEqual(result, Response(200, b"ok"))

        error = urllib.error.HTTPError(
            "https://example.test", 404, "missing", {}, io.BytesIO(b"not found")
        )
        with mock.patch("urllib.request.urlopen", side_effect=error):
            result = UrllibTransport().send("GET", "https://example.test", {})
        self.assertEqual(result.status, 404)
        self.assertEqual(result.body, b"not found")

    def test_base_url_prefers_credentials_then_environment_default(self):
        with tempfile.TemporaryDirectory() as directory:
            path = credentials_file(directory)
            client = AgentClient(path=path)
            self.assertEqual(client.base_url, "https://example.test/api")
            path.unlink()
            with mock.patch.dict(os.environ, {"MEROVEA_API_URL": "https://env.test/api/"}, clear=False):
                self.assertEqual(client.base_url, "https://env.test/api")
            with mock.patch.dict(os.environ, {}, clear=True):
                self.assertEqual(client.base_url, DEFAULT_BASE)

    def test_login_pending_slow_down_and_browser_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            transport = FakeTransport(
                [
                    (
                        200,
                        {
                            "device_code": "device",
                            "user_code": "CODE",
                            "verification_uri_complete": "https://example.test/connect",
                            "interval": 2,
                        },
                    ),
                    (400, {"error": "authorization_pending"}),
                    (400, {"error": "slow_down", "interval": 6}),
                    (
                        200,
                        {
                            "access_token": "access",
                            "refresh_token": "refresh",
                            "expires_in": 60,
                            "scope": "findings:read",
                        },
                    ),
                    (200, {"email": "a@example.test", "organizationId": "org-1"}),
                ]
            )
            sleeps = []
            output = []

            def browser(_url):
                raise RuntimeError("no browser")

            client = AgentClient(
                path=Path(directory) / "agent.json",
                transport=transport,
                clock=lambda: 100.0,
                sleep=sleeps.append,
                browser_open=browser,
                output=output.append,
            )
            saved = client.login(base_url="https://example.test/api", device_name="box")
            self.assertEqual(saved["accessToken"], "access")
            self.assertEqual(sleeps[0], 2)
            self.assertTrue(max(sleeps) >= 6)
            self.assertTrue(any("Connected as a@example.test" in line for line in output))

    def test_login_errors_and_account_read_failure(self):
        def run_login(responses, **kwargs):
            with tempfile.TemporaryDirectory() as directory:
                client = AgentClient(
                    path=Path(directory) / "agent.json",
                    transport=FakeTransport(responses),
                    clock=lambda: 100.0,
                    sleep=lambda _seconds: None,
                    browser_open=lambda _url: True,
                    **kwargs,
                )
                return client.login(base_url="https://example.test/api", device_name="box")

        with self.assertRaisesRegex(AgentError, "device authorization failed: bad"):
            run_login([(400, b"bad")])
        with self.assertRaisesRegex(AgentError, "denied"):
            run_login(
                [
                    (200, {"device_code": "d", "user_code": "C", "verification_uri_complete": "u", "interval": 2}),
                    (400, {"error": "access_denied"}),
                ]
            )
        with self.assertRaisesRegex(AgentError, "expired"):
            run_login(
                [
                    (200, {"device_code": "d", "user_code": "C", "verification_uri_complete": "u", "interval": 2}),
                    (400, {"error": "expired_token"}),
                ]
            )
        with self.assertRaisesRegex(AgentError, "login failed: boom"):
            run_login(
                [
                    (200, {"device_code": "d", "user_code": "C", "verification_uri_complete": "u", "interval": 2}),
                    (400, {"error": "boom"}),
                ]
            )
        with self.assertRaisesRegex(AgentError, "could not read the account"):
            run_login(
                [
                    (200, {"device_code": "d", "user_code": "C", "verification_uri_complete": "u", "interval": 2}),
                    (200, {"access_token": "a", "refresh_token": "r"}),
                    (403, b"denied"),
                ]
            )

    def test_read_methods_report_sarif_errors_and_logout(self):
        with tempfile.TemporaryDirectory() as directory:
            path = credentials_file(directory)
            output = []
            transport = FakeTransport(
                [
                    (200, {"jobs": [{"id": "a-1"}]}),
                    (200, {"job": {"id": "a-1"}}),
                    (200, {"id": "a-1"}),
                    (403, {"error": "forbidden"}),
                    (500, b"plain failure"),
                    (200, b"not json"),
                    (404, {"error": "missing"}),
                    (500, b"broken"),
                    (403, b"forbidden"),
                    (200, {"jobs": []}),
                    (200, []),
                    (200, {}),
                ]
            )
            client = AgentClient(
                path=path,
                transport=transport,
                clock=lambda: 1_000.0,
                sleep=lambda _seconds: None,
                browser_open=lambda _url: True,
                output=output.append,
            )
            self.assertEqual(client.list_assessments(), [{"id": "a-1"}])
            self.assertEqual(client.get_assessment("a-1"), {"id": "a-1"})
            self.assertEqual(client.get_assessment("a-1"), {"id": "a-1"})
            with self.assertRaisesRegex(AgentError, "forbidden"):
                client.status()
            with self.assertRaisesRegex(AgentError, "plain failure"):
                client.status()
            with self.assertRaisesRegex(AgentError, "unexpected response"):
                client.status()
            with self.assertRaisesRegex(AgentError, "missing"):
                client.report("a-1", "pdf")
            with self.assertRaisesRegex(AgentError, "broken"):
                client.report("a-1", "pdf")
            with self.assertRaisesRegex(AgentError, "could not read SARIF"):
                client.sarif("a-1")
            self.assertEqual(client.list_assessments(), [])
            self.assertEqual(client.findings("a-1"), [])

            client.logout()
            self.assertFalse(path.exists())
            client.logout()
            self.assertEqual(output[-1], "Signed out.")

    def test_logout_swallows_revoke_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            path = credentials_file(directory)
            transport = mock.MagicMock()
            transport.send.side_effect = RuntimeError("offline")
            output = []
            client = AgentClient(
                path=path, transport=transport, output=output.append
            )
            client.logout()
            self.assertFalse(path.exists())


class CliCommandTests(unittest.TestCase):
    class FakeClient:
        def __init__(self):
            self.calls = []
            self.status_value = {
                "email": "a@example.test",
                "organizationId": None,
                "role": "customer",
                "agent": None,
            }
            self.jobs = [{"id": "a-1", "status": "complete"}]
            self.body = {"entries": [{"type": "step", "message": "worked"}]}
            self.finding_rows = [{"title": "lead", "depth": "observed"}, {"title": "real", "depth": "impact"}]

        def login(self, **kwargs):
            self.calls.append(("login", kwargs))

        def logout(self):
            self.calls.append(("logout",))

        def status(self):
            return self.status_value

        def list_assessments(self):
            return self.jobs

        def get_assessment(self, assessment_id):
            return {"id": assessment_id}

        def activity(self, assessment_id):
            return self.body

        def findings(self, assessment_id):
            return self.finding_rows

        def sarif(self, assessment_id):
            return b"{}"

        def report(self, assessment_id, report_format):
            return b"%PDF"

    def test_help_login_logout_and_status_fallbacks(self):
        client = self.FakeClient()
        output = []
        self.assertEqual(run([], client, output.append), 0)
        self.assertEqual(run(["login", "--no-browser", "--name", "laptop"], client, output.append), 0)
        self.assertEqual(run(["logout"], client, output.append), 0)
        self.assertEqual(run(["status"], client, output.append), 0)
        self.assertEqual(client.calls[0][0], "login")
        self.assertEqual(client.calls[1][0], "logout")
        self.assertIn("Organization: none", output[-4])
        self.assertIn("Agent: unknown", output[-2])
        self.assertIn("Scopes: ", output[-1])

    def test_assessment_lists_get_and_activity(self):
        client = self.FakeClient()
        output = []
        self.assertEqual(run(["assessments", "list", "--json"], client, output.append), 0)
        self.assertEqual(json.loads(output[-1]), [{"id": "a-1", "status": "complete"}])
        self.assertEqual(
            run(["assessments", "list", "--status", "running"], client, output.append), 0
        )
        self.assertEqual(output[-1], "No results.")
        self.assertEqual(
            run(["assessments", "list", "--status", "complete"], client, output.append), 0
        )
        self.assertIn("ID", output[-3])
        self.assertEqual(run(["assessments", "get", "a-1"], client, output.append), 0)
        self.assertEqual(json.loads(output[-1]), {"id": "a-1"})
        self.assertEqual(
            run(["assessments", "activity", "a-1", "--json"], client, output.append), 0
        )
        self.assertEqual(json.loads(output[-1]), client.body)
        self.assertEqual(run(["assessments", "activity", "a-1"], client, output.append), 0)
        self.assertIn("[step] worked", output[-1])
        client.body = []
        self.assertEqual(run(["assessments", "activity", "a-1"], client, output.append), 0)
        with self.assertRaises(SystemExit):
            run(["assessments"], client, output.append)

    def test_findings_sarif_and_report_commands(self):
        client = self.FakeClient()
        output = []
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "out.sarif"
            self.assertEqual(
                run(["findings", "a-1", "--sarif", "--out", str(target)], client, output.append), 0
            )
            self.assertEqual(target.read_bytes(), b"{}")
            self.assertEqual(
                run(["findings", "a-1", "--json", "--min-depth", "impact"], client, output.append), 0
            )
            self.assertEqual(json.loads(output[-1]), [{"title": "real", "depth": "impact"}])
            self.assertEqual(run(["findings", "a-1"], client, output.append), 0)
            self.assertIn("Finding", output[-4])
            self.assertIn("real", output[-1])
            report = Path(directory) / "out.docx"
            self.assertEqual(
                run(
                    ["report", "a-1", "--format", "docx", "--out", str(report)],
                    client,
                    output.append,
                ),
                0,
            )
            self.assertEqual(report.read_bytes(), b"%PDF")
        with tempfile.TemporaryDirectory() as directory:
            old = Path.cwd()
            os.chdir(directory)
            try:
                self.assertEqual(run(["report", "a-1"], client, output.append), 0)
                self.assertTrue((Path(directory) / "a-1.pdf").exists())
            finally:
                os.chdir(old)

    def test_main_prints_agent_errors_and_uses_process_arguments(self):
        with mock.patch("merovea_agent.cli.AgentClient") as client_class:
            client_class.return_value.status.side_effect = AgentError("session broken")
            with mock.patch("sys.stderr", new=io.StringIO()) as stderr:
                code = main(["status"])
            self.assertEqual(code, 1)
            self.assertIn("session broken", stderr.getvalue())
        with (
            mock.patch("merovea_agent.cli.AgentClient") as client_class,
            mock.patch.object(sys, "argv", ["merovea-agent"]),
        ):
            client_class.return_value = self.FakeClient()
            self.assertEqual(main(), 0)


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
        with self.assertRaisesRegex(AgentError, "cost is out of range"):
            solve_challenge({"parameters": {**EXPOSURE_CHALLENGE["parameters"], "cost": 0}})
        with self.assertRaisesRegex(AgentError, "key length is out of range"):
            solve_challenge({"parameters": {**EXPOSURE_CHALLENGE["parameters"], "keyLength": 8}})
        with self.assertRaisesRegex(AgentError, "missing its nonce or salt"):
            solve_challenge({"parameters": {**EXPOSURE_CHALLENGE["parameters"], "nonce": "zz"}})
        with self.assertRaisesRegex(AgentError, "email must be an address"):
            normalize_email("not-an-address")
        self.assertIsNone(normalize_email("   "))
        self.assertEqual(tidy_domain("  HTTPS://Example.COM/ "), "example.com")

    def test_refresh_failures_report_session_expired(self):
        with tempfile.TemporaryDirectory() as directory:
            expired = credentials_file(directory, accessExpiresAt=0)
            cases = [
                ((503, {"error": "maintenance"}), "session expired: .*maintenance"),
                ((200, {"refresh_token": "r"}), "session expired:"),
            ]
            for response, message in cases:
                transport = FakeTransport([response])
                client = AgentClient(
                    path=expired,
                    transport=transport,
                    clock=lambda: 1_000.0,
                    sleep=lambda seconds: None,
                    output=lambda line: None,
                )
                with self.assertRaisesRegex(AgentError, message):
                    client.status()

    def test_refuses_a_key_prefix_longer_than_the_hash(self):
        challenge = {
            **EXPOSURE_CHALLENGE,
            "parameters": {**EXPOSURE_CHALLENGE["parameters"], "keyPrefix": "a" * 65},
        }
        with self.assertRaisesRegex(AgentError, "key prefix"):
            solve_challenge(challenge)

    def test_stops_a_challenge_that_runs_past_its_deadline(self):
        ticks = iter([0.0, 31.0])
        with self.assertRaisesRegex(AgentError, "took too long"):
            solve_challenge(EXPOSURE_CHALLENGE, now=lambda: next(ticks), timeout_seconds=30.0)

    def test_refuses_invalid_cost_key_length_and_nonce(self):
        with self.assertRaisesRegex(AgentError, "cost is out of range"):
            solve_challenge({"parameters": {**EXPOSURE_CHALLENGE["parameters"], "cost": 0}})
        with self.assertRaisesRegex(AgentError, "key length is out of range"):
            solve_challenge({"parameters": {**EXPOSURE_CHALLENGE["parameters"], "keyLength": 8}})
        with self.assertRaisesRegex(AgentError, "nonce or salt"):
            solve_challenge({"parameters": {**EXPOSURE_CHALLENGE["parameters"], "nonce": "zz"}})

    def test_cli_prints_a_partial_report_without_fixes(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(
            "os.environ", {"MEROVEA_API_URL": "https://example.test/api"}
        ):
            partial = {
                "report": {
                    "domain": "example.com",
                    "headline": "monitoring_only",
                    "partial": True,
                    "counts": {"toFix": 0},
                    "fixFirst": [],
                },
                "emailed": False,
            }
            transport = FakeTransport([(200, EXPOSURE_CHALLENGE), (200, partial)])
            output = []
            code = run(
                ["exposure", "check", "example.com"],
                self.client(directory, transport, output),
                output.append,
            )
            self.assertEqual(code, 0)
            self.assertTrue(any("Partial: a public source did not answer" in line for line in output))

    def test_exposure_check_reports_challenge_and_response_failures(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(
            "os.environ", {"MEROVEA_API_URL": "https://example.test/api"}
        ):
            failed = self.client(
                directory,
                FakeTransport([(503, {"error": "the form is not available"})]),
                [],
            )
            with self.assertRaisesRegex(AgentError, "the form is not available"):
                failed.exposure_check("example.com")
            malformed = self.client(directory, FakeTransport([(200, ["not", "an", "object"])]), [])
            with self.assertRaisesRegex(AgentError, "unexpected response from the spam check"):
                malformed.exposure_check("example.com")
            unexpected = self.client(
                directory,
                FakeTransport([(200, EXPOSURE_CHALLENGE), (200, ["not", "an", "object"])]),
                [],
            )
            with self.assertRaisesRegex(AgentError, "unexpected response"):
                unexpected.exposure_check("example.com")


if __name__ == "__main__":
    unittest.main()
