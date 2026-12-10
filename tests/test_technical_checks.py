"""Tests for technical_checks.py, on made-up emails: no model or data needed.

Run them from the project folder:
    .venv\\Scripts\\python -m unittest

Made-up domains end in .example, and IP addresses come from the ranges kept
for documentation. The only real names are services the checks know by name:
gmail.com, bit.ly, t.co, list-manage.com, Outlook's Safe Links and Google's
redirect links.
"""

import sys
import unittest
from email import policy
from email.message import EmailMessage
from email.parser import Parser
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # the project's files

import technical_checks as checks
from technical_checks import DANGER, NOTE, OK, WARNING

NUVIO = "From: Nuvio <factures@nuvio.example>"


def make_email(*headers, html=None, text="Bonjour."):
    """An email with these header lines and a plain text or HTML body, read
    the way check.py reads .eml files."""
    kind, body = ("html", html) if html is not None else ("plain", text)
    raw = "\n".join([*headers, "MIME-Version: 1.0",
                     f'Content-Type: text/{kind}; charset="utf-8"', "", body, ""])
    return Parser(policy=policy.default).parsestr(raw)


def gmail_results(domain, result="pass"):
    """The Authentication-Results header Gmail adds: its own name first, then
    each result, with comments in brackets."""
    verb = "designates" if result == "pass" else "does not designate"
    return ("Authentication-Results: mx.google.com;\n"
            f"       dkim={result} header.i=@{domain} header.s=s1 header.b=Kq3fWz8m;\n"
            f"       spf={result} (google.com: domain of news@mail.{domain} {verb} "
            f"192.0.2.25 as permitted sender) smtp.mailfrom=news@mail.{domain};\n"
            f"       dmarc={result} (p=REJECT sp=REJECT dis=NONE) header.from={domain}")


def outlook_results(domain, result="pass"):
    """The Authentication-Results header Outlook adds: it doesn't name
    itself, and gives domains without an address."""
    dkim = "signature was verified" if result == "pass" else "body hash did not verify"
    return (f"Authentication-Results: spf={result} (sender IP is 192.0.2.25)\n"
            f" smtp.mailfrom=mail.{domain}; dkim={result} ({dkim})\n"
            f" header.d={domain};dmarc={result} action=none\n"
            f" header.from={domain};compauth={result} reason=100")


def with_attachments(*names):
    """An email with attachments of these names."""
    message = EmailMessage()
    message["From"] = "Nuvio <factures@nuvio.example>"
    message.set_content("Votre facture est jointe.")
    for name in names:
        message.add_attachment(b"%PDF-1.7", maintype="application",
                               subtype="octet-stream", filename=name)
    return message


def levels(findings):
    return [level for level, _ in findings]


class FindingsTestCase(unittest.TestCase):
    """Assertions on findings: the (level, text) pairs the checks return."""

    def assertFinding(self, findings, level, words):
        """Some finding has this level and contains these words."""
        if not any(found == level and words in text for found, text in findings):
            self.fail(f"no {level} finding with {words!r} in {findings}")

    def assertNoFinding(self, findings, level, words=""):
        """No finding has this level and contains these words."""
        unexpected = [(found, text) for found, text in findings
                      if found == level and words in text]
        if unexpected:
            self.fail(f"unexpected {unexpected}")


class RegisteredDomainTest(unittest.TestCase):

    def test_keeps_the_part_someone_bought(self):
        self.assertEqual(checks.registered_domain("mail.billing.nuvio.example"), "nuvio.example")
        self.assertEqual(checks.registered_domain("nuvio.example"), "nuvio.example")

    def test_ignores_case_and_a_final_dot(self):
        self.assertEqual(checks.registered_domain("Mail.NUVIO.example."), "nuvio.example")

    def test_shared_endings_keep_the_owner_name(self):
        # Like "co.uk", which many owners share: a made-up ending stands in for it.
        with mock.patch.object(checks, "SHARED_ENDINGS", {"co.example"}):
            self.assertEqual(checks.registered_domain("shop.nuvio.co.example"),
                             "nuvio.co.example")


class BorrowedBrandTest(unittest.TestCase):

    def test_lookalike_domains(self):
        cases = {
            "paypa1.example": "paypal",          # 1 for l
            "rnicrosoft.example": "microsoft",  # rn for m
            "pay-pal.example": "paypal",
            "login.un1ge.example": "unige",
        }
        for host, brand in cases.items():
            with self.subTest(host=host):
                self.assertEqual(checks.borrowed_brand(host), ("lookalike", brand))

    def test_brand_slipped_into_the_domain(self):
        cases = {
            "paypal-secure.example": "paypal",
            "paypal.com.evil.example": "paypal",
            "unige.zoom.example": "unige",
        }
        for host, brand in cases.items():
            with self.subTest(host=host):
                self.assertEqual(checks.borrowed_brand(host), ("inside", brand))

    def test_brand_own_domain_and_ordinary_domains(self):
        for host in ("paypal.example", "www.unige.example", "nuvio.example",
                     "univ-helpdesk.example"):
            with self.subTest(host=host):
                self.assertIsNone(checks.borrowed_brand(host))

    def test_no_false_alarm_on_office_or_outlook(self):
        # Everyday words, and the domain of Outlook's own link protection.
        for host in ("office.example", "backoffice.example", "outlook.example",
                     "mail.outlook.example", "eur01.safelinks.protection.outlook.com"):
            with self.subTest(host=host):
                self.assertIsNone(checks.borrowed_brand(host))


class AuthenticationResultsTest(unittest.TestCase):
    """Reading the SPF, DKIM and DMARC results written by the receiving server."""

    def test_gmail_format(self):
        message = make_email(gmail_results("nuvio.example"), NUVIO)
        self.assertEqual(checks._authentication(message), ("mx.google.com", [
            ("dkim", "pass", "nuvio.example"),
            ("spf", "pass", "nuvio.example"),   # from news@mail.nuvio.example
            ("dmarc", "pass", "nuvio.example"),
        ]))

    def test_outlook_format(self):
        message = make_email(outlook_results("nuvio.example"), NUVIO)
        self.assertEqual(checks._authentication(message), (None, [
            ("spf", "pass", "nuvio.example"),
            ("dkim", "pass", "nuvio.example"),
            ("dmarc", "pass", "nuvio.example"),  # compauth, Microsoft's own, is left out
        ]))

    def test_only_the_top_header_counts(self):
        # The receiving server adds its header on top: the ones below may
        # have been written by the sender.
        for top, below in [("fail", "pass"), ("pass", "fail")]:
            with self.subTest(top=top, below=below):
                message = make_email(gmail_results("nuvio.example", top),
                                     outlook_results("nuvio.example", below), NUVIO)
                results = checks._authentication(message)[1]
                self.assertEqual({result for _, result, _ in results}, {top})

    def test_no_results(self):
        self.assertEqual(checks._authentication(make_email(NUVIO)), (None, []))


class TrustedSenderTest(unittest.TestCase):

    def test_authenticated_sender(self):
        for results in (gmail_results("nuvio.example"), outlook_results("nuvio.example")):
            with self.subTest(results=results[:40]):
                self.assertEqual(checks.trusted_sender(make_email(results, NUVIO)), "nuvio")

    def test_not_trusted(self):
        cases = {
            "only the text": None,
            "no results": make_email(NUVIO),
            "failed": make_email(gmail_results("nuvio.example", "fail"), NUVIO),
            "another domain passed": make_email(gmail_results("mailer.example"), NUVIO),
            "free address": make_email(gmail_results("gmail.com"),
                                       "From: Sam Martin <sam.martin@gmail.com>"),
        }
        for case, message in cases.items():
            with self.subTest(case):
                self.assertIsNone(checks.trusted_sender(message))


class CheckSenderTest(FindingsTestCase):

    def check(self, *headers):
        return checks.check_sender(make_email(*headers))

    # Did the sender's own domain authenticate the email?

    def test_authenticated(self):
        findings = self.check(gmail_results("nuvio.example"), NUVIO)
        self.assertEqual(levels(findings), [OK])
        self.assertFinding(findings, OK, "Really sent from nuvio.example (checked by mx.google.com)")

    def test_authenticated_through_outlook(self):
        findings = self.check(outlook_results("nuvio.example"), NUVIO)
        self.assertEqual(findings, [(OK, "Really sent from nuvio.example. "
                                         "Make sure that's who you expect.")])

    def test_authentication_failed(self):
        findings = self.check(gmail_results("nuvio.example", "fail"), NUVIO)
        self.assertFinding(findings, DANGER, "nuvio.example did not authenticate this email")

    def test_spf_failing_alone(self):
        spf_fail = ("Authentication-Results: mx.google.com; "
                    "spf=fail smtp.mailfrom=factures@nuvio.example")
        self.assertFinding(self.check(spf_fail, NUVIO), DANGER, "did not authenticate")
        # A forwarded email fails SPF, but its DKIM signature still vouches for it.
        forwarded = spf_fail + "; dkim=pass header.i=@nuvio.example"
        self.assertEqual(levels(self.check(forwarded, NUVIO)), [OK])

    def test_forged_results_below_the_top_header(self):
        findings = self.check(gmail_results("nuvio.example", "fail"),
                              gmail_results("nuvio.example", "pass"), NUVIO)
        self.assertFinding(findings, DANGER, "did not authenticate")
        self.assertNoFinding(findings, OK)

    def test_not_confirmed(self):
        softfail = ("Authentication-Results: mx.google.com; "
                    "spf=softfail smtp.mailfrom=factures@nuvio.example")
        another_domain = gmail_results("mailer.example")
        for results in (softfail, another_domain):
            with self.subTest(results=results[:60]):
                self.assertEqual(self.check(results, NUVIO),
                                 [(WARNING, "nuvio.example didn't confirm it sent this email.")])

    def test_no_results(self):
        self.assertEqual(levels(self.check(NUVIO)), [NOTE])

    def test_unreadable_address(self):
        self.assertEqual(levels(self.check("From: undisclosed")), [WARNING])

    # The name shown next to the address

    def test_name_showing_another_address(self):
        findings = self.check('From: "factures@nuvio.example" <billing@nuvio-clients.example>')
        self.assertFinding(findings, DANGER, "The name shows factures@nuvio.example")

    def test_name_showing_its_own_address(self):
        findings = self.check('From: "factures@nuvio.example" <factures@billing.nuvio.example>')
        self.assertNoFinding(findings, DANGER)

    def test_name_of_a_brand(self):
        findings = self.check('From: "PayPal" <service@nuvio-clients.example>')
        self.assertFinding(findings, WARNING, "The name says paypal")
        # From the brand's own domain, that's normal.
        self.assertNoFinding(self.check('From: "UNIGE" <info@unige.example>'), WARNING)

    def test_first_name_containing_a_brand(self):
        # "Amélie" contains "ameli", the French health insurance.
        self.assertNoFinding(
            self.check("From: =?utf-8?q?Am=C3=A9lie_Dupont?= <amelie@nuvio.example>"), WARNING)
        self.assertFinding(self.check('From: "Ameli" <amelie@nuvio.example>'),
                           WARNING, "The name says ameli")

    # Free email providers

    def test_organisation_writing_from_a_free_address(self):
        findings = self.check('From: "Service client Nuvio" <nuvio.service@gmail.com>')
        self.assertFinding(findings, WARNING, "writes from a free gmail.com address")

    def test_person_writing_from_a_free_address(self):
        self.assertNoFinding(self.check("From: Sam Martin <sam.martin@gmail.com>"), WARNING)

    def test_authenticated_free_address_is_not_reassuring(self):
        # Anyone can get an authenticated gmail.com address.
        self.assertEqual(self.check(gmail_results("gmail.com"),
                                    "From: Sam Martin <sam.martin@gmail.com>"), [])

    # Where replies would go

    def test_replies_going_elsewhere(self):
        findings = self.check(NUVIO, "Reply-To: factures@nuvio-clients.example")
        self.assertFinding(findings, WARNING,
                           "Replies would go to another address: factures@nuvio-clients.example")

    def test_replies_to_the_same_organisation(self):
        findings = self.check(NUVIO, "Reply-To: Support <support@help.nuvio.example>")
        self.assertNoFinding(findings, WARNING)

    # The sender's domain itself

    def test_domain_imitating_a_brand(self):
        findings = self.check("From: Support <help@un1ge.example>")
        self.assertFinding(findings, DANGER, "un1ge.example imitates the name unige")

    def test_domain_borrowing_a_brand(self):
        findings = self.check("From: Support <help@paypal-secure.example>")
        self.assertFinding(findings, WARNING, "borrows the name paypal")


class FindLinksTest(unittest.TestCase):

    def test_links_of_an_html_email(self):
        message = make_email(NUVIO, html=(
            '<p><a href="https://www.nuvio.example/factures">Voir\n   ma <b>facture</b></a></p>\n'
            '<p><a href="mailto:aide@nuvio.example">Aide</a></p>'))
        self.assertEqual(checks.find_links(message, "Voir ma facture"), [
            ("https://www.nuvio.example/factures", "Voir ma facture"),
            ("mailto:aide@nuvio.example", "Aide"),
        ])

    def test_addresses_written_in_the_text(self):
        text = "Bonjour,\nhttps://www.nuvio.example/factures et http://198.51.100.7/login ici"
        expected = [("https://www.nuvio.example/factures", ""),
                    ("http://198.51.100.7/login", "")]
        for message in (None, make_email(NUVIO, text=text)):
            with self.subTest(message=message and "plain text email"):
                self.assertEqual(checks.find_links(message, text), expected)

    def test_links_left_open(self):
        # Browsers still show these links: they end one when the next starts,
        # and the last one at the end of the email.
        message = make_email(NUVIO, html=(
            '<p><a href="http://198.51.100.7/login">Se connecter '
            '<a href="https://www.nuvio.example/aide">Aide</p>'))
        self.assertEqual(checks.find_links(message, ""), [
            ("http://198.51.100.7/login", "Se connecter"),
            ("https://www.nuvio.example/aide", "Aide"),
        ])


# Links wrapped by Outlook (Safe Links) and Google, leading to the same place.
REAL_TARGET = "https://login.nuvio-clients.example/connexion"
SAFE_LINK = ("https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2F"
             "login.nuvio-clients.example%2Fconnexion&data=05%7C02%7C&reserved=0")
GOOGLE_LINK = ("https://www.google.com/url?q=https://login.nuvio-clients.example/connexion"
               "&sa=D&source=editors")


class WrappedLinksTest(FindingsTestCase):

    def test_unwrapped(self):
        for wrapped in (SAFE_LINK, GOOGLE_LINK):
            with self.subTest(wrapped=wrapped):
                self.assertEqual(checks._real_target(wrapped), REAL_TARGET)

    def test_other_links_left_alone(self):
        for url in (REAL_TARGET, "https://www.google.com/search?q=nuvio",
                    "https://www.nuvio.example/url?q=https://other.example/"):
            with self.subTest(url=url):
                self.assertEqual(checks._real_target(url), url)

    def test_the_real_target_is_checked(self):
        findings = checks.check_links([(SAFE_LINK, "www.nuvio.example")])
        self.assertFinding(findings, DANGER, "but leads to login.nuvio-clients.example")
        # Wrapped or not, a link to the site its text shows is fine.
        wrapped = ("https://eur01.safelinks.protection.outlook.com/"
                   "?url=https%3A%2F%2Fwww.nuvio.example%2F&reserved=0")
        self.assertEqual(checks.check_links([(wrapped, "www.nuvio.example")]), [])


class CheckLinksTest(FindingsTestCase):

    def check(self, url, shown="", trusted=None):
        return checks.check_links([(url, shown)], trusted)

    # A link that shows one address and leads to another

    def test_text_showing_another_site(self):
        findings = self.check("http://nuvio-clients.example/connexion", "www.nuvio.example")
        self.assertFinding(findings, DANGER,
                           'shows "www.nuvio.example" but leads to nuvio-clients.example')

    def test_text_showing_the_same_site(self):
        cases = [("https://www.nuvio.example/factures", "https://nuvio.example"),
                 ("https://billing.nuvio.example/", "www.nuvio.example/factures"),
                 ("https://www.nuvio.example/", "www.nuvio.example (espace client)"),
                 ("https://www.nuvio.example/", "Voir ma facture")]  # shows no address
        for url, shown in cases:
            with self.subTest(shown=shown):
                self.assertEqual(self.check(url, shown), [])

    def test_mailing_service_counting_clicks(self):
        # Newsletters send their links through such services: that's normal.
        self.assertEqual(self.check("https://nuvio.list-manage.com/track/click?u=1",
                                    "www.nuvio.example"), [])

    # Links that hide where they lead

    def test_at_sign_trick(self):
        findings = self.check("http://www.nuvio.example@198.51.100.7/login")
        self.assertFinding(findings, DANGER,
                           'starts with "www.nuvio.example" but leads to 198.51.100.7')

    def test_ip_addresses(self):
        for url, host in [("http://198.51.100.7/login", "198.51.100.7"),
                          ("http://[2001:db8::7]/login", "2001:db8::7")]:
            with self.subTest(url=url):
                self.assertFinding(self.check(url), DANGER, f"a bare IP address ({host})")

    def test_shorteners(self):
        for url in ("https://bit.ly/3xYzAb", "https://t.co/Ab12Cd"):
            with self.subTest(url=url):
                self.assertFinding(self.check(url), WARNING, "A shortened link")

    def test_punycode(self):
        # xn--pypal-4ve is "paypal" written with a Cyrillic "a".
        self.assertEqual(self.check("https://xn--pypal-4ve.example/connexion"), [
            (WARNING, "A link leads to xn--pypal-4ve.example, a domain with special "
                      "letters that can imitate others.")])

    def test_text_only_looking_like_an_address(self):
        # A broken address in the text must not hide where the link leads.
        findings = self.check("http://198.51.100.7/login", "https://[nuvio.example]")
        self.assertFinding(findings, DANGER, "a bare IP address")

    # Well-known names

    def test_lookalike_domain(self):
        self.assertFinding(self.check("https://login.un1ge.example/"), DANGER,
                           "imitates the name unige")

    def test_brand_in_another_domain(self):
        self.assertFinding(self.check("https://paypal-secure.example/"), WARNING,
                           "borrows the name paypal")

    def test_authenticated_sender_putting_its_name_on_other_sites(self):
        # Like unige.zoom.us in an email that unige.ch authenticated.
        url = "https://unige.zoom.example/j/123"
        self.assertEqual(self.check(url, trusted="unige"), [])
        self.assertFinding(self.check(url), WARNING, "borrows the name unige")
        # Only for the sender's own name, and never for a lookalike.
        self.assertFinding(self.check("https://paypal.zoom.example/", trusted="unige"),
                           WARNING, "borrows the name paypal")
        self.assertFinding(self.check("https://login.un1ge.example/", trusted="unige"),
                           DANGER, "imitates the name unige")

    # What isn't a web link

    def test_other_links_skipped(self):
        for url in ("mailto:factures@nuvio.example", "tel:+41000000000", "#top", "",
                    "http://[198.51.100.7/login"):  # malformed
            with self.subTest(url=url):
                self.assertEqual(self.check(url), [])


class CheckAttachmentsTest(unittest.TestCase):

    def test_files_that_can_run_a_program(self):
        for name in ("facture.pdf.exe", "Facture.HTML", "budget.xlsm", "scan.iso"):
            with self.subTest(name=name):
                findings = checks.check_attachments(with_attachments(name))
                self.assertEqual(levels(findings), [DANGER])
                self.assertIn(f'"{name}"', findings[0][1])

    def test_archives(self):
        findings = checks.check_attachments(with_attachments("photos.zip"))
        self.assertEqual(levels(findings), [WARNING])

    def test_harmless_files(self):
        message = with_attachments("facture.pdf", "photo.jpg", "LISEZMOI")
        self.assertEqual(checks.check_attachments(message), [])


class RunAllTest(FindingsTestCase):

    def test_text_only(self):
        findings = checks.run_all(None, "Connectez-vous : http://198.51.100.7/login")
        self.assertEqual(levels(findings), [DANGER, NOTE])
        self.assertFinding(findings, NOTE, "Only the links were checked")

    def test_each_finding_once(self):
        text = "http://198.51.100.7/login\nhttp://198.51.100.7/login"
        self.assertEqual(levels(checks.run_all(None, text)), [DANGER, NOTE])

    def test_most_serious_first(self):
        message = make_email(gmail_results("nuvio.example"), NUVIO,
                             "Reply-To: factures@nuvio-clients.example",
                             html='<a href="http://198.51.100.7/login">Voir ma facture</a>')
        self.assertEqual(levels(checks.run_all(message, "")), [DANGER, WARNING, OK])

    def test_authenticated_sender_passed_to_the_link_checks(self):
        message = make_email(gmail_results("unige.example"), "From: UNIGE <info@unige.example>",
                             html='<a href="https://unige.zoom.example/j/123">Rejoindre</a>')
        self.assertEqual(levels(checks.run_all(message, "")), [OK])


if __name__ == "__main__":
    unittest.main()
