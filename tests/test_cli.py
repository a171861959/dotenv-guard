"""End-to-end CLI tests for dotenv_guard.cli."""

import io
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from dotenv_guard.cli import main


class TestCLI(unittest.TestCase):
    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_check_json_and_github_formats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            example = root / ".env.example"
            env = root / ".env"
            example.write_text("# @type: int\nWORKERS=4\nSECRET_KEY=<your_secret>\n", encoding="utf-8")
            env.write_text("WORKERS=not_an_int\n", encoding="utf-8")

            code, out, _ = self._run_cli(
                ["check", "--env", str(env), "--example", str(example), "--format", "json"]
            )
            self.assertEqual(code, 1)
            payload = json.loads(out)
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["summary"]["errors"], 2)

            code_gh, out_gh, _ = self._run_cli(
                ["check", "--env", str(env), "--example", str(example), "--format", "github"]
            )
            self.assertEqual(code_gh, 1)
            self.assertIn("::error ", out_gh)
            self.assertIn("TYPE_MISMATCH", out_gh)

    def test_init_and_check_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = root / ".env"
            example = root / ".env.example"
            env.write_text(
                "APP_ENV=production\nAPI_SECRET=9f86d081884c7d659a2feaa0c55ad015\n",
                encoding="utf-8",
            )

            code, out, _ = self._run_cli(["init", "--env", str(env), "--output", str(example)])
            self.assertEqual(code, 0)
            self.assertIn("Generated sanitized template", out)

            # Generated example should pass secret scanning and validate the source .env
            scan_code, _, _ = self._run_cli(["scan", str(example), "--no-color"])
            self.assertEqual(scan_code, 0)

            check_code, _, _ = self._run_cli(
                ["check", "--env", str(env), "--example", str(example), "--strict", "--no-color"]
            )
            self.assertEqual(check_code, 0)

    def test_diff_command(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a = root / "a.env"
            b = root / "b.env"
            a.write_text("ONE=1\nTWO=2\n", encoding="utf-8")
            b.write_text("TWO=20\nTHREE=3\n", encoding="utf-8")

            code, out, _ = self._run_cli(["diff", str(a), str(b), "--format", "json", "--fail-on-diff"])
            self.assertEqual(code, 1)
            data = json.loads(out)
            self.assertEqual(data["only_in_a"], ["ONE"])
            self.assertEqual(data["only_in_b"], ["THREE"])
            self.assertEqual(data["different_values"], ["TWO"])

    def test_missing_file_returns_exit_code_2(self) -> None:
        code, _, err = self._run_cli(["check", "--env", "/nonexistent/.env", "--example", "/nonexistent/.env.example"])
        self.assertEqual(code, 2)
        self.assertIn("not found", err)

    def test_git_staged_blocks_env_file_and_check_git_detects_unignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            example = root / ".env.example"
            env = root / ".env"
            example.write_text("APP_PORT=8080\n", encoding="utf-8")
            env.write_text("APP_PORT=8080\n", encoding="utf-8")

            # Without .gitignore, --check-git should warn GIT_UNIGNORED_ENV
            code, out, _ = self._run_cli(
                ["check", "--env", str(env), "--example", str(example), "--check-git", "--format", "json"]
            )
            self.assertEqual(code, 0)
            payload = json.loads(out)
            self.assertEqual([f["code"] for f in payload["findings"]], ["GIT_UNIGNORED_ENV"])

            # Stage .env and verify `scan --staged` refuses to commit it
            subprocess.run(["git", "add", ".env"], cwd=root, check=True)
            prev_cwd = os.getcwd()
            try:
                os.chdir(root)
                scan_code, scan_out, _ = self._run_cli(["scan", "--staged", "--format", "json"])
            finally:
                os.chdir(prev_cwd)

            self.assertEqual(scan_code, 1)
            scan_payload = json.loads(scan_out)
            self.assertIn("STAGED_ENV_FILE", [f["code"] for f in scan_payload["findings"]])


if __name__ == "__main__":
    unittest.main()
