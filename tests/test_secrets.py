"""Tests for dotenv_guard.secrets."""

import unittest

from dotenv_guard.parser import EnvEntry
from dotenv_guard.secrets import is_placeholder, is_sensitive_key, mask_value, scan_entry_for_secrets


def _entry(key: str, value: str) -> EnvEntry:
    return EnvEntry(key=key, value=value, line_no=1, raw_line=f"{key}={value}")


class TestSecrets(unittest.TestCase):
    def test_mask_value(self) -> None:
        self.assertEqual(mask_value(""), "<empty>")
        self.assertEqual(mask_value("abc"), "***")
        self.assertEqual(mask_value("1234567890"), "12******90")
        self.assertEqual(mask_value("super_secret_token_value"), "supe****alue")

    def test_placeholder_detection(self) -> None:
        for val in ("", "changeme", "<your_api_key>", "${API_KEY}", "your_secret_here", "xxxxx"):
            self.assertTrue(is_placeholder(val), msg=f"Expected placeholder: {val!r}")
        for val in ("9f86d081884c7d659a2feaa0c55ad015", "P@ssw0rd!98765"):
            self.assertFalse(is_placeholder(val), msg=f"Did not expect placeholder: {val!r}")

    def test_sensitive_key_filtering(self) -> None:
        self.assertTrue(is_sensitive_key("API_KEY"))
        self.assertTrue(is_sensitive_key("JWT_SECRET"))
        self.assertTrue(is_sensitive_key("DB_PASSWORD"))
        self.assertFalse(is_sensitive_key("TOKEN_TIMEOUT"))
        self.assertFalse(is_sensitive_key("SECRET_HEADER"))
        self.assertFalse(is_sensitive_key("APP_PORT"))

    def test_provider_signatures(self) -> None:
        # Construct synthetic test fixtures dynamically so static scanners do not false-positive.
        cases = [
            ("AWS_KEY", "AKIA" + "0123456789ABCDEF", "SECRET_AWS_ACCESS_KEY"),
            ("GH_TOKEN", "ghp_" + "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2", "SECRET_GITHUB_TOKEN"),
            ("OPENAI_KEY", "sk-" + "proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz012345", "SECRET_OPENAI_KEY"),
            ("CLAUDE_KEY", "sk-" + "ant-" + "api03-AbCdEfGhIjKlMnOpQrStUvWxYz", "SECRET_ANTHROPIC_KEY"),
            ("STRIPE_KEY", "sk_" + "live_" + "0123456789abcdefghijklmno", "SECRET_STRIPE_KEY"),
            ("SLACK_KEY", "xoxb-" + "1234567890-abcdef123456", "SECRET_SLACK_TOKEN"),
            ("DB_URL", "postgres://appuser:Sup3rRealPass!99@db.internal:5432/prod", "SECRET_DATABASE_URL_PASSWORD"),
        ]
        for key, value, expected_rule in cases:
            matches = scan_entry_for_secrets(_entry(key, value))
            rule_ids = [m.rule_id for m in matches]
            self.assertIn(expected_rule, rule_ids, msg=f"Expected {expected_rule} for {key}")

    def test_anthropic_does_not_double_match_openai(self) -> None:
        val = "sk-" + "ant-" + "api03-AbCdEfGhIjKlMnOpQrStUvWxYz"
        matches = scan_entry_for_secrets(_entry("ANTHROPIC_API_KEY", val))
        self.assertEqual([m.rule_id for m in matches], ["SECRET_ANTHROPIC_KEY"])

    def test_db_url_with_placeholder_password_is_allowed(self) -> None:
        matches = scan_entry_for_secrets(
            _entry("DATABASE_URL", "postgres://postgres:changeme@localhost:5432/app")
        )
        self.assertEqual(matches, [])

    def test_heuristic_flags_high_entropy_sensitive_value(self) -> None:
        matches = scan_entry_for_secrets(
            _entry("APP_SECRET", "9f86d081884c7d659a2feaa0c55ad015")
        )
        self.assertEqual([m.rule_id for m in matches], ["SECRET_SENSITIVE_VALUE"])

    def test_heuristic_ignores_non_sensitive_key(self) -> None:
        matches = scan_entry_for_secrets(
            _entry("BUILD_COMMIT_SHA", "9f86d081884c7d659a2feaa0c55ad015")
        )
        self.assertEqual(matches, [])


if __name__ == "__main__":
    unittest.main()
