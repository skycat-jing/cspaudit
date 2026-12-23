import unittest

from cspaudit.parser import Policy, parse_policy
from cspaudit.rules import RULE_IDS, RULE_SEVERITY, check_policy

STRICT = (
    "default-src 'self'; script-src 'self' 'nonce-YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4'; "
    "style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'"
)


def rules_for(text, enforce=True, header="Content-Security-Policy"):
    policy = Policy(source="t.txt", line=1, header=header, text=text, enforce=enforce)
    return [f.rule for f in check_policy(policy, parse_policy(text))]


class MissingDirectiveTests(unittest.TestCase):
    def test_strict_policy_is_clean(self):
        self.assertEqual(rules_for(STRICT), [])

    def test_missing_default_src(self):
        self.assertIn("missing-default-src", rules_for("script-src 'self'; object-src 'none'"))

    def test_missing_object_src(self):
        self.assertIn("missing-object-src", rules_for("default-src 'self'; base-uri 'none'"))

    def test_object_src_none_is_fine(self):
        self.assertNotIn("missing-object-src", rules_for("default-src 'none'; object-src 'none'"))

    def test_default_src_none_covers_object_src(self):
        found = rules_for("default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        self.assertNotIn("missing-object-src", found)

    def test_missing_base_uri(self):
        self.assertIn("missing-base-uri", rules_for("default-src 'none'"))

    def test_missing_form_action(self):
        self.assertIn("missing-form-action", rules_for("default-src 'none'"))

    def test_missing_frame_ancestors(self):
        self.assertIn("missing-frame-ancestors", rules_for("default-src 'none'"))

    def test_report_only(self):
        found = rules_for(STRICT, enforce=False, header="Content-Security-Policy-Report-Only")
        self.assertIn("report-only-only", found)


class SourceTests(unittest.TestCase):
    def test_unsafe_inline_script(self):
        found = rules_for("default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        self.assertIn("unsafe-inline-script", found)

    def test_unsafe_inline_in_default_src_counts(self):
        found = rules_for("default-src 'self' 'unsafe-inline'")
        self.assertIn("unsafe-inline-script", found)

    def test_unsafe_eval(self):
        found = rules_for("default-src 'self'; script-src 'self' 'unsafe-eval'")
        self.assertIn("unsafe-eval", found)

    def test_unsafe_inline_style(self):
        found = rules_for("default-src 'self'; style-src 'self' 'unsafe-inline'")
        self.assertIn("unsafe-inline-style", found)

    def test_style_unsafe_inline_does_not_trigger_script_rule(self):
        found = rules_for("default-src 'self'; style-src 'self' 'unsafe-inline'")
        self.assertNotIn("unsafe-inline-script", found)

    def test_wildcard(self):
        found = rules_for("default-src 'self'; img-src *")
        self.assertIn("wildcard-source", found)

    def test_https_scheme_only(self):
        found = rules_for("default-src 'self'; connect-src https:")
        self.assertIn("allowlist-scheme-only", found)

    def test_http_source(self):
        found = rules_for("default-src 'self'; img-src http://cdn.example.com")
        self.assertIn("http-source", found)

    def test_data_script(self):
        found = rules_for("default-src 'self'; script-src 'self' data:")
        self.assertIn("data-script", found)

    def test_data_image_is_fine(self):
        found = rules_for("default-src 'self'; img-src 'self' data:")
        self.assertNotIn("data-script", found)

    def test_nonce_or_hash_missing_with_unsafe_inline(self):
        found = rules_for("default-src 'self'; script-src 'self' 'unsafe-inline'")
        self.assertIn("nonce-or-hash-missing", found)

    def test_nonce_present_is_fine(self):
        found = rules_for("default-src 'self'; script-src 'self' 'nonce-YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4'")
        self.assertNotIn("nonce-or-hash-missing", found)

    def test_hash_present_is_fine(self):
        found = rules_for("default-src 'self'; script-src 'self' 'sha256-abc'")
        self.assertNotIn("nonce-or-hash-missing", found)

    def test_nonce_too_short(self):
        found = rules_for("default-src 'self'; script-src 'self' 'nonce-abc'")
        self.assertIn("nonce-too-short", found)

    def test_unsafe_hashes(self):
        found = rules_for("default-src 'self'; script-src 'self' 'unsafe-hashes'")
        self.assertIn("unsafe-hashes", found)

    def test_strict_dynamic_without_nonce(self):
        found = rules_for("default-src 'self'; script-src 'strict-dynamic'")
        self.assertIn("strict-dynamic-without-nonce", found)

    def test_strict_dynamic_with_nonce_is_fine(self):
        found = rules_for("default-src 'self'; script-src 'strict-dynamic' 'nonce-YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4'")
        self.assertNotIn("strict-dynamic-without-nonce", found)


class SyntaxTests(unittest.TestCase):
    def test_duplicate_directive(self):
        found = rules_for("default-src 'self'; script-src 'self'; script-src 'none'")
        self.assertIn("duplicate-directive", found)

    def test_unknown_directive(self):
        found = rules_for("default-src 'self'; scrpt-src 'self'")
        self.assertIn("unknown-directive", found)

    def test_report_uri_deprecated(self):
        found = rules_for("default-src 'self'; report-uri https://example.com/csp")
        self.assertIn("report-uri-deprecated", found)

    def test_report_to_is_fine(self):
        found = rules_for("default-src 'self'; report-to csp-endpoint")
        self.assertNotIn("report-uri-deprecated", found)

    def test_every_rule_has_a_severity(self):
        self.assertEqual(set(RULE_SEVERITY), set(RULE_IDS))

    def test_finding_carries_directive(self):
        policy = Policy(source="t.txt", line=3, header="Content-Security-Policy", text="default-src 'self'; img-src *")
        hits = [f for f in check_policy(policy, parse_policy(policy.text)) if f.rule == "wildcard-source"]
        self.assertEqual(hits[0].directive, "img-src")
        self.assertEqual(hits[0].line, 3)


if __name__ == "__main__":
    unittest.main()
