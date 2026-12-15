"""Tests for dotenv_guard.rules."""

import unittest

from dotenv_guard.parser import parse_env_text
from dotenv_guard.rules import (
    Severity,
    check_env_files,
    diff_env_files,
    generate_example_content,
    scan_env_file,
)


class TestRules(unittest.TestCase):
    def test_valid_env_passes(self) -> None:
        example = parse_env_text(
            "# @type: port\n"
            "PORT=8000\n"
            "# @type: bool\n"
            "DEBUG=false\n"
            "# @type: url\n"
            "BASE_URL=https://example.com\n"
            "# @type: email\n"
            "ADMIN_EMAIL=ops@example.com\n"
            "# @type: enum(dev,prod)\n"
            "ENV=dev\n"
            "# @optional\n"
            "SENTRY_DSN=\n"
            "API_SECRET=<your_api_secret>\n",
            path=".env.example",
        )
        env = parse_env_text(
            "PORT=3000\n"
            "DEBUG=true\n"
            "BASE_URL=https://api.myapp.io\n"
            "ADMIN_EMAIL=admin@myapp.io\n"
            "ENV=prod\n"
            "API_SECRET=9f86d081884c7d659a2feaa0c55ad015\n",
            path=".env",
        )
        report = check_env_files(env, example, strict=True)
        self.assertTrue(report.ok, msg=f"Unexpected findings: {report.findings}")
        self.assertEqual(report.findings, [])

    def test_missing_empty_extra_and_type_errors(self) -> None:
        example = parse_env_text(
            "# @type: port\n"
            "PORT=8000\n"
            "DATABASE_URL=postgres://user:changeme@localhost:5432/db\n"
            "API_KEY=<your_api_key>\n",
            path=".env.example",
        )
        env = parse_env_text(
            "PORT=99999\n"
            "DATABASE_URL=\n"
            "EXTRA_VAR=hello\n",
            path=".env",
        )
        report = check_env_files(env, example)
        codes = {f.code for f in report.findings}
        self.assertFalse(report.ok)
        self.assertIn("TYPE_MISMATCH", codes)
        self.assertIn("EMPTY_VALUE", codes)
        self.assertIn("MISSING_KEY", codes)
        self.assertIn("EXTRA_KEY", codes)

        extra_finding = next(f for f in report.findings if f.code == "EXTRA_KEY")
        self.assertEqual(extra_finding.severity, Severity.WARNING)

        strict_report = check_env_files(env, example, strict=True)
        strict_extra = next(f for f in strict_report.findings if f.code == "EXTRA_KEY")
        self.assertEqual(strict_extra.severity, Severity.ERROR)

    def test_secret_in_example_file_fails_check(self) -> None:
        fake_key = "AKIA" + "0123456789ABCDEF"
        example = parse_env_text(f"AWS_ACCESS_KEY_ID={fake_key}\n", path=".env.example")
        env = parse_env_text(f"AWS_ACCESS_KEY_ID={fake_key}\n", path=".env")
        report = check_env_files(env, example)
        self.assertFalse(report.ok)
        self.assertTrue(any(f.code == "SECRET_AWS_ACCESS_KEY" for f in report.findings))

    def test_placeholder_left_in_env_warns(self) -> None:
        example = parse_env_text("JWT_SECRET=changeme\n", path=".env.example")
        env = parse_env_text("JWT_SECRET=changeme\n", path=".env")
        report = check_env_files(env, example)
        self.assertTrue(report.ok)
        self.assertEqual([f.code for f in report.findings], ["PLACEHOLDER_VALUE"])

    def test_scan_env_file(self) -> None:
        token = "ghp_" + "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2"
        env_file = parse_env_text(f"GITHUB_TOKEN={token}\n", path=".env.example")
        report = scan_env_file(env_file)
        self.assertFalse(report.ok)
        self.assertEqual(report.findings[0].code, "SECRET_GITHUB_TOKEN")
        # Ensure raw token is NOT present in finding message
        self.assertNotIn(token, report.findings[0].message)

    def test_generate_example_redacts_secrets(self) -> None:
        token = "sk-" + "proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
        env_file = parse_env_text(
            f"APP_PORT=8080\nOPENAI_API_KEY={token}\nDB_PASSWORD=RealSecret99\n",
            path=".env",
        )
        generated = generate_example_content(env_file)
        self.assertIn("APP_PORT=8080", generated)
        self.assertIn("OPENAI_API_KEY=<your_openai_api_key>", generated)
        self.assertIn("DB_PASSWORD=<your_db_password>", generated)
        self.assertNotIn(token, generated)
        self.assertNotIn("RealSecret99", generated)

    def test_diff_env_files(self) -> None:
        a = parse_env_text("A=1\nB=2\nC=3\n", path="a.env")
        b = parse_env_text("B=2\nC=99\nD=4\n", path="b.env")
        diff = diff_env_files(a, b)
        self.assertEqual(diff["only_in_a"], ["A"])
        self.assertEqual(diff["only_in_b"], ["D"])
        self.assertEqual(diff["different_values"], ["C"])
        self.assertEqual(diff["identical"], ["B"])


if __name__ == "__main__":
    unittest.main()
