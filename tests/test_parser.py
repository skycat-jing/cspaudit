import unittest

from cspaudit.parser import extract_policies, parse_policy


class ParsePolicyTests(unittest.TestCase):
    def test_basic(self):
        parsed = parse_policy("default-src 'self'; script-src 'self' https://cdn.example.com")
        self.assertEqual(parsed.names(), ["default-src", "script-src"])
        self.assertEqual(parsed.get("script-src").values, ("'self'", "https://cdn.example.com"))

    def test_case_is_normalised(self):
        parsed = parse_policy("DEFAULT-SRC 'SELF'")
        self.assertEqual(parsed.names(), ["default-src"])
        self.assertEqual(parsed.get("default-src").values, ("'SELF'",))

    def test_duplicates_are_recorded_once(self):
        parsed = parse_policy("script-src 'self'; script-src 'none'; default-src 'self'")
        self.assertEqual(parsed.duplicates, ["script-src"])
        self.assertEqual(parsed.get("script-src").values, ("'self'",))

    def test_unknown_directive(self):
        parsed = parse_policy("default-src 'self'; script-scr 'self'")
        self.assertEqual(parsed.unknown, ["script-scr"])

    def test_empty_parts_ignored(self):
        parsed = parse_policy("default-src 'self';;  ;")
        self.assertEqual(len(parsed.directives), 1)

    def test_valueless_directive(self):
        parsed = parse_policy("upgrade-insecure-requests")
        self.assertEqual(parsed.get("upgrade-insecure-requests").values, ())


class ExtractTests(unittest.TestCase):
    def test_header_dump(self):
        text = "HTTP/1.1 200 OK\nContent-Security-Policy: default-src 'self'\n"
        policies = extract_policies(text, "h.txt")
        self.assertEqual(len(policies), 1)
        self.assertEqual(policies[0].line, 2)
        self.assertTrue(policies[0].enforce)
        self.assertEqual(policies[0].text, "default-src 'self'")

    def test_report_only_header(self):
        text = "content-security-policy-report-only: default-src 'none'"
        policies = extract_policies(text, "h.txt")
        self.assertFalse(policies[0].enforce)
        self.assertEqual(policies[0].header, "content-security-policy-report-only")

    def test_meta_tag(self):
        html = '<html><head><meta http-equiv="Content-Security-Policy" content="default-src &amp; \'self\'"></head></html>'
        policies = extract_policies(html, "p.html")
        self.assertEqual(len(policies), 1)
        self.assertEqual(policies[0].header, "meta http-equiv")
        self.assertIn("&", policies[0].text)

    def test_nginx_add_header(self):
        text = 'add_header Content-Security-Policy "default-src \'self\';" always;'
        policies = extract_policies(text, "nginx.conf")
        self.assertEqual(len(policies), 1)
        self.assertEqual(policies[0].header, "add_header")
        self.assertTrue(policies[0].text.startswith("default-src"))

    def test_bare_policy_lines(self):
        text = "# policy\ndefault-src 'self'\nscript-src 'none'\n"
        policies = extract_policies(text, "policy.txt")
        self.assertEqual(len(policies), 2)
        self.assertEqual(policies[1].text, "script-src 'none'")

    def test_no_policy(self):
        self.assertEqual(extract_policies("nothing here", "x.txt"), [])

    def test_multiple_headers(self):
        text = (
            "Content-Security-Policy: default-src 'self'\n"
            "Content-Security-Policy: script-src 'self'\n"
        )
        self.assertEqual(len(extract_policies(text, "h.txt")), 2)


if __name__ == "__main__":
    unittest.main()
