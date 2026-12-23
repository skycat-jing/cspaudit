import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from cspaudit.cli import main

STRICT_HEADER = (
    "Content-Security-Policy: default-src 'self'; script-src 'self' "
    "'nonce-YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4'; style-src 'self'; img-src 'self' data:; "
    "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'\n"
)


class CliTests(unittest.TestCase):
    def run_cli(self, args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def write(self, text, suffix=".txt"):
        handle = tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False, encoding="utf-8")
        handle.write(text)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def test_clean_header_exits_zero(self):
        code, out, _ = self.run_cli([self.write(STRICT_HEADER)])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_high_finding_exits_one(self):
        code, out, _ = self.run_cli([self.write("Content-Security-Policy: default-src *\n")])
        self.assertEqual(code, 1)
        self.assertIn("wildcard-source", out)

    def test_missing_policy_is_high(self):
        code, out, _ = self.run_cli([self.write("HTTP/1.1 200 OK\nServer: nginx\n")])
        self.assertEqual(code, 1)
        self.assertIn("missing-policy", out)

    def test_fail_on_never(self):
        code, _, _ = self.run_cli([self.write("Content-Security-Policy: default-src *\n"), "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_json_output(self):
        code, out, _ = self.run_cli([self.write("Content-Security-Policy: default-src *\n"), "--format", "json"])
        payload = json.loads(out)
        self.assertEqual(payload["policies"], 1)
        self.assertIn("summary", payload)
        self.assertTrue(any(f["rule"] == "wildcard-source" for f in payload["findings"]))

    def test_missing_file_exits_two(self):
        code, _, err = self.run_cli(["/nonexistent/nope.txt"])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_no_argument_is_an_error(self):
        with self.assertRaises(SystemExit):
            self.run_cli([])

    def test_list_rules(self):
        code, out, _ = self.run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("unsafe-inline-script", out)

    def test_meta_tag_html(self):
        html = (
            '<meta http-equiv="Content-Security-Policy" '
            'content="default-src *; object-src \'none\'">'
        )
        code, out, _ = self.run_cli([self.write(html, ".html"), "--fail-on", "never"])
        self.assertIn("wildcard-source", out)
        self.assertIn("meta http-equiv", out)


if __name__ == "__main__":
    unittest.main()
