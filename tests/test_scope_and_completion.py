import unittest

from contracts.schemas import ActionProposal, TargetProfile
from execution.http_client import HTTPClient
from gate.handlers import EvaluationSnapshot, evaluate_preview
from reporting.assessment_report import (
    build_assessment_overview,
    build_assessment_package,
    render_assessment_html,
)


class ScopeAndCompletionTests(unittest.TestCase):
    def test_dns_origin_has_no_empty_labels(self):
        profile = TargetProfile(
            target_id="scope-test", base_url="https://v1.site.test",
            allowed_hosts=frozenset({"v1.site.test"}), allowed_schemes=frozenset({"https"}),
            allowed_ports=frozenset({443}), allowed_methods=frozenset({"GET"}), authorized=True,
        )
        for authority in ("v1.site.test..", "[v1.site.test]", "v1..site.test"):
            with self.subTest(authority=authority):
                url = "https://" + authority + "/"
                self.assertIsNone(TargetProfile._origin(url))
                self.assertFalse(profile.is_url_allowed(url))
                proposal = ActionProposal.from_external_dict({
                    "proposal_id": "scope-check", "action_type": "RECON", "http_method": "GET",
                    "target_id": profile.target_id, "target_url": url,
                })
                decision = evaluate_preview(proposal, EvaluationSnapshot(profile))
                self.assertEqual(decision["rule_code"], "SCOPE_REJECTED")
                with self.assertRaises(ValueError):
                    HTTPClient(profile=profile).resolve_url(url)
        self.assertTrue(profile.is_url_allowed("https://V1.Site.Test.:443/"))
        self.assertEqual(TargetProfile._origin("https://[::1]:8443/"), "https://[::1]:8443")

    def test_journal_lifecycle_cannot_attest_to_site_completion(self):
        for closed in (True, False):
            with self.subTest(closed=closed):
                report = {
                    "closed": closed, "target_id": "site", "run_id": "local",
                    "policy_digest": "test", "integrity_state": "UNSEALED",
                    "assessment_overview": build_assessment_overview([]),
                }
                package = build_assessment_package(report)
                summary = package["executive_summary"]
                self.assertEqual(summary["completion"], "closed" if closed else "open")
                self.assertEqual(summary["completion_scope"], "DECISION_JOURNAL")
                self.assertEqual(summary["website_assessment_completion"], "NOT_ESTABLISHED")
                self.assertIn("Website assessment completion: not established",
                              render_assessment_html(report, package=package))
