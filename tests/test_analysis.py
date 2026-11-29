"""Regression tests for PhishGuard analysis logic and storage.

Run from the PhishGuard folder with:
    python -m unittest discover -s tests -v
Standard library only. The database tests use a temporary file, never your real history.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from analyzer.attachment_analyzer import analyze_attachments  # noqa: E402
from analyzer.email_analyzer import analyze_email  # noqa: E402
from analyzer.risk_scorer import (CLASS_HIGH_RISK, CLASS_PHISHING, CLASS_SAFE, CLASS_SUSPICIOUS,  # noqa: E402
                                  WEIGHTS, risk_level, score_indicators, classify)
from analyzer.url_analyzer import analyze_url  # noqa: E402
from database import db  # noqa: E402
from samples.sample_emails import SAMPLE_EMAILS, get_sample_bytes  # noqa: E402
from utils.email_parser import EmlParseError, paste_to_email, parse_eml  # noqa: E402
from utils.helpers import domain_brand_match, make_indicator, registered_domain, report_json  # noqa: E402

EXPECTED_VERDICTS = {
    "legit_bank": CLASS_SAFE,
    "legit_newsletter": CLASS_SAFE,
    "fake_bank_suspension": CLASS_HIGH_RISK,
    "password_reset": CLASS_HIGH_RISK,
    "fake_microsoft": CLASS_HIGH_RISK,
    "delivery_scam": CLASS_HIGH_RISK,
    "fake_job_offer": CLASS_PHISHING,
    "invoice_scam": CLASS_SUSPICIOUS,
    "ceo_impersonation": CLASS_SUSPICIOUS,
    "suspicious_attachment": CLASS_HIGH_RISK,
}


def _analyze_sample(sample_id):
    return analyze_email(parse_eml(get_sample_bytes(sample_id)))


class SampleVerdictTests(unittest.TestCase):
    def test_every_sample_has_expected_verdict(self):
        for sample in SAMPLE_EMAILS:
            with self.subTest(sample=sample["id"]):
                result = _analyze_sample(sample["id"])
                self.assertEqual(result["classification"], EXPECTED_VERDICTS[sample["id"]])

    def test_scores_are_within_bounds(self):
        for sample in SAMPLE_EMAILS:
            result = _analyze_sample(sample["id"])
            self.assertGreaterEqual(result["risk_score"], 0)
            self.assertLessEqual(result["risk_score"], 100)

    def test_legitimate_email_is_never_called_phishing(self):
        result = _analyze_sample("legit_bank")
        self.assertEqual(result["indicators"], [])
        self.assertIn("does not guarantee", result["summary"])

    def test_fake_microsoft_detects_lookalike_and_ip_link(self):
        keys = {i["key"] for i in _analyze_sample("fake_microsoft")["indicators"]}
        self.assertIn("suspicious_sender_domain", keys)
        self.assertIn("ip_url", keys)
        self.assertIn("spf_fail", keys)


class ScoringTests(unittest.TestCase):
    def test_repeated_signal_is_counted_once(self):
        indicators = [make_indicator("urgency_language", "Urgent", "Urgency", "Medium", ["a"], "x", "Body"),
                      make_indicator("urgency_language", "Urgent again", "Urgency", "Medium", ["b"], "x", "Subject")]
        score, _, breakdown = score_indicators(indicators)
        self.assertEqual(score, WEIGHTS["urgency_language"])
        self.assertEqual(indicators[1]["contribution"], 0)
        self.assertEqual(len(breakdown), 1)

    def test_score_is_capped_at_100(self):
        indicators = [make_indicator(key, key, "X", "High", ["e"], "x", "Body") for key in WEIGHTS]
        score, raw, _ = score_indicators(indicators)
        self.assertGreater(raw, 100)
        self.assertEqual(score, 100)

    def test_risk_level_boundaries(self):
        cases = {0: "Low", 20: "Low", 21: "Moderate", 40: "Moderate", 41: "High",
                 70: "High", 71: "Critical", 100: "Critical"}
        for score, level in cases.items():
            with self.subTest(score=score):
                self.assertEqual(risk_level(score), level)

    def test_critical_indicator_never_classified_as_safe(self):
        indicators = [make_indicator("suspicious_attachment", "x", "Attachment Analysis", "Critical",
                                     ["e"], "x", "Attachments")]
        score, _, _ = score_indicators(indicators)
        self.assertNotEqual(classify(score, indicators), CLASS_SAFE)

    def test_no_indicators_is_safe_label(self):
        self.assertEqual(classify(0, []), CLASS_SAFE)


class AuthenticationTests(unittest.TestCase):
    def test_pasted_text_reports_auth_not_available_not_fail(self):
        data = paste_to_email("Security <security@example.com>", "", "", "Hello",
                              "Please review the attached notes at your convenience.")
        result = analyze_email(data)
        self.assertEqual(result["auth"], {"spf": "Not available", "dkim": "Not available",
                                          "dmarc": "Not available"})
        keys = {i["key"] for i in result["indicators"]}
        self.assertFalse(keys & {"spf_fail", "dkim_fail", "dmarc_fail"})

    def test_failed_dmarc_is_reported_as_fail(self):
        result = _analyze_sample("fake_bank_suspension")
        self.assertEqual(result["auth"]["dmarc"], "Fail")
        self.assertIn("dmarc_fail", {i["key"] for i in result["indicators"]})


class SenderAndDomainTests(unittest.TestCase):
    def test_character_substitution_is_brand_impersonation(self):
        self.assertEqual(domain_brand_match("micros0ft-verification.com"), ("Microsoft", "contains"))

    def test_official_domain_is_not_flagged(self):
        self.assertIsNone(domain_brand_match("microsoft.com"))
        self.assertIsNone(domain_brand_match("google.com"))

    def test_unrelated_word_containing_brand_is_not_flagged(self):
        self.assertIsNone(domain_brand_match("pineapple.com"))

    def test_registered_domain_handles_multi_part_suffix(self):
        self.assertEqual(registered_domain("mail.example.co.in"), "example.co.in")

    def test_genuine_brand_mention_does_not_hide_later_impersonation(self):
        # The first brand is genuine for the sender's domain; the second is not.
        data = paste_to_email("Microsoft Team, PayPal Support <help@microsoft.com>", "", "", "Hi", "Hello there.")
        result = analyze_email(data)
        self.assertNotIn("display_name_impersonation", {i["key"] for i in result["indicators"]})

    def test_free_mailbox_with_brand_name_is_flagged(self):
        data = paste_to_email("Microsoft Support <support.team@gmail.com>", "", "", "Hi", "Hello there.")
        keys = {i["key"] for i in analyze_email(data)["indicators"]}
        self.assertIn("display_name_impersonation", keys)


class UrlAnalysisTests(unittest.TestCase):
    def test_ip_address_link_is_flagged(self):
        result = analyze_url("http://203.0.113.45/login")
        self.assertEqual(result["status"], "High-Risk")
        self.assertTrue(any("raw IP address" in f["detail"] for f in result["flags"]))

    def test_link_text_mismatch_is_flagged(self):
        result = analyze_url("http://evil.example.net/", "https://www.paypal.com/login")
        self.assertTrue(any("Link text shows" in f["detail"] for f in result["flags"]))

    def test_urls_are_never_fetched(self):
        # If any analyser tried to open a URL, this patch would raise and the test would fail.
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("URL was opened")):
            _analyze_sample("delivery_scam")
            analyze_url("https://bit.ly/abc123")

    def test_shortener_is_detected(self):
        result = analyze_url("https://bit.ly/3xR9pwd")
        self.assertTrue(any("Shortened link" in f["detail"] for f in result["flags"]))


class AttachmentTests(unittest.TestCase):
    def _status(self, name, mime="application/octet-stream"):
        result = analyze_attachments({"attachments": [{"filename": name, "mime_type": mime, "size": 10}],
                                      "source": "eml"})
        return result["attachments"][0]["status"]

    def test_double_extension_executable_is_high_risk(self):
        self.assertEqual(self._status("invoice.pdf.exe", "application/pdf"), "High-Risk")

    def test_script_is_high_risk(self):
        self.assertEqual(self._status("update.js"), "High-Risk")

    def test_macro_document_is_high_risk(self):
        self.assertEqual(self._status("document.docm"), "High-Risk")

    def test_archive_is_suspicious(self):
        self.assertEqual(self._status("payment.zip"), "Suspicious")

    def test_plain_pdf_is_low(self):
        self.assertEqual(self._status("report.pdf", "application/pdf"), "Low")

    def test_attachment_indicator_is_never_described_as_scanned(self):
        result = _analyze_sample("suspicious_attachment")
        notes = " ".join(result["notes"])
        self.assertIn("not opened, executed or malware-scanned", notes)


class ParsingTests(unittest.TestCase):
    def test_empty_file_raises_friendly_error(self):
        with self.assertRaises(EmlParseError):
            parse_eml(b"")

    def test_plain_text_is_not_an_email(self):
        with self.assertRaises(EmlParseError):
            parse_eml(b"hello world, not an email at all")

    def test_binary_file_is_rejected(self):
        with self.assertRaises(EmlParseError):
            parse_eml(b"\x00\x01\x02PK\x03\x04")

    def test_email_without_body_still_analyses(self):
        raw = b"From: Someone <someone@example.com>\nSubject: Empty\n\n"
        result = analyze_email(parse_eml(raw))
        self.assertEqual(result["urls"], [])
        self.assertEqual(result["attachments"], [])

    def test_html_is_converted_to_text_and_links_collected(self):
        result = parse_eml(get_sample_bytes("legit_newsletter"))
        hrefs = [link["href"] for link in result["links"]]
        self.assertIn("https://www.exampledigest.com/issue-42", hrefs)
        self.assertNotIn("<html", result["body_text"].lower())


class StorageTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._original = db.DB_PATH
        db.DB_PATH = Path(self._tmp.name) / "test.db"
        db.init_db()

    def tearDown(self):
        db.DB_PATH = self._original
        self._tmp.cleanup()

    def _save(self, sample_id, store_body=False):
        result = _analyze_sample(sample_id)
        db.save_analysis(result, store_body=store_body)
        return result

    def test_save_list_and_get(self):
        result = self._save("fake_microsoft")
        rows = db.list_analyses()
        self.assertEqual([r["id"] for r in rows], [result["id"]])
        self.assertEqual(db.get_analysis(result["id"])["classification"], result["classification"])

    def test_body_is_not_stored_by_default(self):
        result = self._save("fake_microsoft", store_body=False)
        self.assertIsNone(db.get_analysis(result["id"])["body_text"])
        with open(db.DB_PATH, "rb") as fh:
            self.assertNotIn(b"Verify your password here", fh.read())

    def test_body_is_stored_only_when_opted_in(self):
        result = self._save("fake_microsoft", store_body=True)
        self.assertIn("Verify your password", db.get_analysis(result["id"])["body_text"])

    def test_classification_and_date_filters(self):
        self._save("fake_microsoft")
        self._save("legit_bank")
        self.assertEqual(len(db.list_analyses(classification=CLASS_SAFE)), 1)
        self.assertEqual(len(db.list_analyses(since="2999-01-01 00:00:00")), 0)
        stats = db.dashboard_stats()
        self.assertEqual(stats["total"], 2)
        self.assertEqual(stats["safe"], 1)

    def test_sorting_by_risk(self):
        self._save("legit_bank")
        self._save("fake_microsoft")
        high_first = db.list_analyses(order="Highest risk first")
        self.assertGreaterEqual(high_first[0]["risk_score"], high_first[-1]["risk_score"])
        low_first = db.list_analyses(order="Lowest risk first")
        self.assertLessEqual(low_first[0]["risk_score"], low_first[-1]["risk_score"])

    def test_search_by_sender(self):
        self._save("fake_microsoft")
        self._save("legit_bank")
        self.assertEqual(len(db.list_analyses(search="micros0ft")), 1)

    def test_delete_and_clear(self):
        first = self._save("fake_microsoft")
        self._save("legit_bank")
        db.delete_analysis(first["id"])
        self.assertIsNone(db.get_analysis(first["id"]))
        db.clear_history()
        self.assertEqual(db.dashboard_stats()["total"], 0)

    def test_empty_history_statistics_are_none_not_fake(self):
        stats = db.dashboard_stats()
        self.assertEqual(stats["total"], 0)
        self.assertIsNone(stats["avg_score"])

    def test_threat_insights_count_analyses(self):
        self._save("fake_microsoft")
        insights = dict(db.threat_insights())
        self.assertEqual(insights["Failed sender authentication"], 1)


class ReportTests(unittest.TestCase):
    def test_json_report_excludes_email_body(self):
        result = analyze_email(paste_to_email("a@example.com", "", "", "Test",
                                              "SECRET-PHRASE verify your password now"))
        report = json.loads(report_json(result))
        self.assertNotIn("SECRET-PHRASE", json.dumps(report))
        self.assertIn("recommendations", report)


if __name__ == "__main__":
    unittest.main()
