"""Tests for check.py: the verdict, and the sample emails of the README.

They need neither the model nor the data: decide() only needs a score, and
here the tests give it instead of the model.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))  # the project's files

import check
import technical_checks as checks
from technical_checks import DANGER, NOTE, OK, WARNING

SAFE, SUSPICIOUS, PHISHING = 0, 1, 2


class DecideTest(unittest.TestCase):

    def verdict(self, score, *found):
        return check.decide(score, [(level, "a finding") for level in found])[0]

    def test_the_words_alone(self):
        # Safe below 30%, suspicious below 70%, phishing from 70%.
        cases = [(0.0, SAFE), (0.299, SAFE), (0.3, SUSPICIOUS), (0.699, SUSPICIOUS),
                 (0.7, PHISHING), (1.0, PHISHING)]
        for score, expected in cases:
            with self.subTest(score=score):
                self.assertEqual(self.verdict(score), expected)

    def test_danger_means_phishing(self):
        for score in (0.0, 0.5, 0.9):
            with self.subTest(score=score):
                self.assertEqual(self.verdict(score, DANGER), PHISHING)
                self.assertEqual(self.verdict(score, OK, DANGER), PHISHING)

    def test_warning_means_at_least_suspicious(self):
        for score, expected in [(0.1, SUSPICIOUS), (0.5, SUSPICIOUS), (0.9, PHISHING)]:
            with self.subTest(score=score):
                self.assertEqual(self.verdict(score, WARNING), expected)
                # An authenticated sender doesn't make up for it.
                self.assertEqual(self.verdict(score, OK, WARNING), expected)

    def test_authenticated_sender_takes_it_one_level_down(self):
        for score, expected in [(0.1, SAFE), (0.5, SAFE), (0.9, SUSPICIOUS)]:
            with self.subTest(score=score):
                self.assertEqual(self.verdict(score, OK), expected)
                self.assertEqual(self.verdict(score, OK, NOTE), expected)

    def test_notes_change_nothing(self):
        for score, expected in [(0.1, SAFE), (0.5, SUSPICIOUS), (0.9, PHISHING)]:
            with self.subTest(score=score):
                self.assertEqual(self.verdict(score, NOTE), expected)


class SampleEmailsTest(unittest.TestCase):
    """The README's table for the technical checks, with the word scores it
    gives, since the model isn't there."""

    def run_checks(self, name, score):
        message, text = check.read_eml(ROOT / "samples" / name)
        findings = checks.run_all(message, text)
        return findings, check.decide(score, findings)[0]

    def test_real_invoice(self):
        findings, verdict = self.run_checks("real_invoice_fr.eml", 0.50)
        self.assertEqual([level for level, _ in findings], [OK])
        self.assertEqual(verdict, SAFE)

    def test_spoofed_invoice(self):
        findings, verdict = self.run_checks("spoofed_invoice_fr.eml", 0.50)
        self.assertEqual(findings, [  # as in the README's example
            (DANGER, "nuvio.example did not authenticate this email: "
                     "the sender is probably fake."),
            (DANGER, 'A link shows "www.nuvio.example" but leads to nuvio-clients.example.'),
            (WARNING, "Replies would go to another address: factures@nuvio-clients.example."),
        ])
        self.assertEqual(verdict, PHISHING)

    def test_lookalike_unige(self):
        findings, verdict = self.run_checks("lookalike_unige_fr.eml", 0.71)
        self.assertEqual([level for level, _ in findings], [DANGER, DANGER, WARNING, OK])
        self.assertIn((DANGER, "The sender's domain un1ge.example imitates the name unige."),
                      findings)
        self.assertEqual(verdict, PHISHING)

    def test_fake_university(self):
        findings, verdict = self.run_checks("fake_university.eml", 0.64)
        self.assertEqual([level for level, _ in findings], [NOTE])
        self.assertEqual(verdict, SUSPICIOUS)

    def test_read_eml(self):
        message, text = check.read_eml(ROOT / "samples" / "real_invoice_fr.eml")
        self.assertEqual(message["From"], "Nuvio <factures@nuvio.example>")
        self.assertTrue(text.startswith("Votre facture de décembre est disponible\n"))
        self.assertIn("Voir ma facture", text)
        self.assertNotIn("<p>", text)


if __name__ == "__main__":
    unittest.main()
