"""Tests for dotenv_guard.parser."""

import unittest

from dotenv_guard.parser import parse_env_text


class TestParser(unittest.TestCase):
    def test_basic_assignments_and_quotes(self) -> None:
        text = (
            "# Header comment\n"
            "APP_NAME=dotenv-guard\n"
            'DOUBLE_QUOTED="hello\\nworld"\n'
            "SINGLE_QUOTED='literal\\nvalue'\n"
            "export EXPORTED_KEY=value123 # inline comment\n"
            "EMPTY_KEY=\n"
        )
        parsed = parse_env_text(text)
        self.assertEqual(parsed.issues, [])
        self.assertEqual(parsed.duplicates, [])

        by_key = parsed.by_key
        self.assertEqual(by_key["APP_NAME"].value, "dotenv-guard")
        self.assertEqual(by_key["DOUBLE_QUOTED"].value, "hello\nworld")
        self.assertTrue(by_key["DOUBLE_QUOTED"].quoted)
        self.assertEqual(by_key["SINGLE_QUOTED"].value, "literal\\nvalue")
        self.assertEqual(by_key["EXPORTED_KEY"].value, "value123")
        self.assertEqual(by_key["EMPTY_KEY"].value, "")

    def test_hash_inside_value_without_leading_space_is_preserved(self) -> None:
        parsed = parse_env_text("COLOR=#ff00aa\nURL=https://example.com#section\n")
        self.assertEqual(parsed.by_key["COLOR"].value, "#ff00aa")
        self.assertEqual(parsed.by_key["URL"].value, "https://example.com#section")

    def test_duplicate_detection(self) -> None:
        parsed = parse_env_text("PORT=3000\nPORT=8080\n")
        self.assertEqual(len(parsed.duplicates), 1)
        first, second = parsed.duplicates[0]
        self.assertEqual(first.line_no, 1)
        self.assertEqual(second.line_no, 2)
        self.assertEqual(parsed.by_key["PORT"].value, "8080")

    def test_syntax_errors(self) -> None:
        text = (
            "NOT_AN_ASSIGNMENT\n"
            "123BAD=value\n"
            'UNTERMINATED="missing end quote\n'
            'TRAILING="ok" junk\n'
        )
        parsed = parse_env_text(text)
        codes = [issue.code for issue in parsed.issues]
        self.assertEqual(
            codes,
            [
                "SYNTAX_NO_EQUALS",
                "SYNTAX_INVALID_KEY",
                "SYNTAX_INVALID_VALUE",
                "SYNTAX_INVALID_VALUE",
            ],
        )

    def test_schema_annotations(self) -> None:
        text = (
            "# @type: port\n"
            "PORT=8080\n"
            "\n"
            "# @optional\n"
            "# @type: enum(dev,staging,prod)\n"
            "APP_ENV=dev\n"
            "\n"
            "API_PREFIX=v1 # @type: regex(^v[0-9]+$)\n"
        )
        parsed = parse_env_text(text)
        self.assertEqual(parsed.issues, [])

        by_key = parsed.by_key
        self.assertTrue(by_key["PORT"].schema.required)
        self.assertEqual(by_key["PORT"].schema.value_type, "port")

        self.assertFalse(by_key["APP_ENV"].schema.required)
        self.assertEqual(by_key["APP_ENV"].schema.value_type, "enum")
        self.assertEqual(by_key["APP_ENV"].schema.enum_values, ("dev", "staging", "prod"))

        self.assertEqual(by_key["API_PREFIX"].schema.value_type, "regex")
        self.assertEqual(by_key["API_PREFIX"].schema.regex_pattern, "^v[0-9]+$")


if __name__ == "__main__":
    unittest.main()
