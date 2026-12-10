"""Technical checks: who really sent an email, and where its links lead.

The model only reads words, and a real invoice and a fake one can use the
same words. These checks look at facts instead:

- the sender: did its domain authenticate the email (SPF, DKIM, DMARC)? Do
  the name, the address and the reply address agree?
- the links: does each link lead where it says? Does it hide where it
  leads, or borrow a well-known name?
- the attachments: could opening one run a program?

Each finding has a level: DANGER (a clear sign of phishing), WARNING
(unusual, worth a look), OK (a reassuring fact) or NOTE (something that
couldn't be checked).
"""

import ipaddress
import re
import unicodedata
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import parse_qs, urlsplit

DANGER, WARNING, OK, NOTE = "DANGER", "warning", "ok", "note"

# Names that phishing often imitates. Only names of 5 letters or more, so
# that short everyday words can't match by accident. Add the ones you use.
BRANDS = {
    "paypal", "microsoft", "office365", "apple", "icloud", "google", "amazon",
    "netflix", "facebook", "instagram", "whatsapp", "linkedin", "fedex",
    "laposte", "postfinance", "swisscom", "raiffeisen", "twint", "ameli",
    "impots", "unige",
}

# Characters that look alike on screen: "paypa1" or "rnicrosoft" read like
# the real names at a glance.
LOOKALIKE_CHARACTERS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("i", "l"),
                        ("3", "e"), ("4", "a"), ("5", "s"), ("-", "")]

# Free email providers: anyone can create an address there.
FREE_MAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "outlook.fr", "hotmail.com",
    "hotmail.fr", "live.com", "live.fr", "msn.com", "yahoo.com", "yahoo.fr",
    "icloud.com", "me.com", "aol.com", "gmx.ch", "gmx.net", "gmx.de", "gmx.fr",
    "bluewin.ch", "proton.me", "protonmail.com", "orange.fr", "free.fr",
    "laposte.net", "sfr.fr", "wanadoo.fr", "web.de", "mail.com", "yandex.com", "mail.ru",
}

# Link shorteners: the real destination stays hidden until you click.
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "rebrand.ly", "shorturl.at", "tiny.cc", "rb.gy", "t.ly",
}

# Mailing services that count clicks. Real newsletters send their links
# through them, so a link shown as "www.shop.com" that leads there is normal.
# (Far from a complete list.)
TRACKING = {
    "list-manage.com", "sendgrid.net", "hubspotlinks.com", "mandrillapp.com",
    "sparkpostmail.com", "mailgun.org", "exacttarget.com", "rs6.net", "mlsend.com",
    "awstrack.me", "mjt.lu", "klclick.com", "pstmrk.it",
}

# Attachments that can run a program, or show a fake login page, when opened.
DANGEROUS_FILES = {
    "exe", "scr", "com", "bat", "cmd", "pif", "msi", "js", "jse", "vbs", "vbe", "wsf",
    "hta", "ps1", "jar", "lnk", "iso", "img", "vhd", "html", "htm", "svg",
    "docm", "xlsm", "pptm",
}
ARCHIVES = {"zip", "rar", "7z"}

# Domain endings shared by many owners, like "co.uk": the owner's name comes
# before them. The complete list is the Public Suffix List; these are enough here.
SHARED_ENDINGS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "co.jp", "co.nz", "com.br",
    "co.za", "com.cn", "co.in", "com.mx", "com.tr", "gouv.fr",
}


def registered_domain(host):
    """The part of a domain someone bought: "mail.billing.nuvio.example" -> "nuvio.example"."""
    parts = host.lower().strip(".").split(".")
    keep = 3 if ".".join(parts[-2:]) in SHARED_ENDINGS else 2
    return ".".join(parts[-keep:])


def _look(word):
    for original, lookalike in LOOKALIKE_CHARACTERS:
        word = word.replace(original, lookalike)
    return word


_BRAND_BY_LOOK = {_look(brand): brand for brand in BRANDS}


def borrowed_brand(host):
    """How a domain uses a well-known name that isn't its own, if it does.

    ("lookalike", "paypal") for "paypa1.com": it imitates the name.
    ("inside", "paypal") for "paypal-secure.com" or "paypal.com.evil.example":
    the name is there, but the domain may belong to anyone.
    None for "paypal.com" itself, or for a domain without a well-known name.
    """
    name = registered_domain(host).split(".")[0]
    if name in BRANDS:
        return None
    brand = _BRAND_BY_LOOK.get(_look(name))
    if brand:
        return "lookalike", brand
    for word in re.split(r"[.-]", host.lower()):
        if word in BRANDS:
            return "inside", word
    return None


def part_text(part):
    """The text of one part of an email, even if its character set is broken."""
    try:
        return part.get_content()
    except (LookupError, UnicodeError):
        return part.get_payload(decode=True).decode("utf-8", errors="replace")


def _plain(text):
    """Lowercase, without accents: "Sécurité" -> "securite"."""
    text = unicodedata.normalize("NFKD", text.lower())
    return "".join(c for c in text if not unicodedata.combining(c))


# ---------------------------------------------------------------- the sender

def _sender(message):
    """The display name, the address and the domain of the sender:
    ("Nuvio", "factures@nuvio.example", "nuvio.example")."""
    name, address = parseaddr(str(message.get("From", "")))
    domain = address.rsplit("@", 1)[1].lower() if "@" in address else ""
    return name, address, domain


_RESULT = re.compile(r"\s*(spf|dkim|dmarc)\s*=\s*(\w+)", re.IGNORECASE)
_DOMAIN_IN_RESULT = re.compile(
    r"(?:smtp\.mailfrom|header\.[idf]\w*)\s*=\s*@?(?:[^@\s;]*@)?([\w.-]+)", re.IGNORECASE)


def _authentication(message):
    """The SPF, DKIM and DMARC results of the email, as (who checked them,
    [(method, result, domain), ...]).

    Only the topmost Authentication-Results header counts: the mail server
    that received the email (Gmail, Outlook...) adds it on top. Lower ones
    may have been written by the sender to fool you.
    """
    headers = message.get_all("Authentication-Results")
    if not headers:
        return None, []
    checked_by, results = None, []
    for clause in str(headers[0]).split(";"):
        found = _RESULT.match(clause)
        if found:
            domain = _DOMAIN_IN_RESULT.search(clause)
            results.append((found.group(1).lower(), found.group(2).lower(),
                            registered_domain(domain.group(1)) if domain else None))
        elif checked_by is None and not results:
            checked_by = clause.strip()  # the server names itself first (Outlook doesn't)
    return checked_by, results


def _passed(results, own):
    """True if SPF, DKIM or DMARC confirmed that the domain `own` sent the email."""
    return any(result == "pass" and domain == own for _, result, domain in results)


def trusted_sender(message):
    """The name of the sender's domain ("unige" for unige.ch) if the email is
    authenticated and doesn't come from a free address. Otherwise None."""
    if message is None:
        return None
    _, _, domain = _sender(message)
    own = registered_domain(domain) if domain else None
    if own and own not in FREE_MAIL and _passed(_authentication(message)[1], own):
        return own.split(".")[0]
    return None


_ADDRESS_IN_NAME = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")
_ORGANISATION_WORDS = re.compile(
    r"\b(support|service|securite|security|team|equipe|admin\w*|help ?desk|bank|banque|"
    r"billing|facturation|account|compte|notification|client|customer|payment|paiement|"
    r"delivery|livraison)\b")


def check_sender(message):
    name, address, domain = _sender(message)
    if not domain:
        return [(WARNING, "The sender's address can't be read.")]
    own = registered_domain(domain)
    findings = []

    # Authentication: did the sender's own domain vouch for this email?
    checked_by, results = _authentication(message)
    failed = {method for method, result, _ in results if result == "fail"}
    authenticated = _passed(results, own)
    if not results:
        findings.append((NOTE, "No authentication results in this file, so the sender "
                               "can't be checked. Gmail's \"Download original\" keeps them."))
    elif "dmarc" in failed or ("spf" in failed and not authenticated):
        findings.append((DANGER, f"{own} did not authenticate this email: "
                                 "the sender is probably fake."))
    elif not authenticated:
        findings.append((WARNING, f"{own} didn't confirm it sent this email."))
    elif own not in FREE_MAIL:  # anyone can get an authenticated free address
        by = f" (checked by {checked_by})" if checked_by else ""
        findings.append((OK, f"Really sent from {own}{by}. "
                             "Make sure that's who you expect."))

    # Does the name show another address, or another company, than the real one?
    shown = _ADDRESS_IN_NAME.search(name)
    if shown and registered_domain(shown.group(1)) != own:
        findings.append((DANGER, f"The name shows {shown.group(0)}, "
                                 f"but the real address is {address}."))
    plain_name = _plain(name)
    named = [brand for brand in sorted(BRANDS)
             if re.search(rf"\b{brand}\b", plain_name) and brand not in own]
    if named:
        findings.append((WARNING, f"The name says {named[0]}, "
                                  f"but the email comes from {own}."))

    # A company or a service writing from a free address?
    if own in FREE_MAIL and _ORGANISATION_WORDS.search(plain_name):
        findings.append((WARNING, f"\"{name}\" writes from a free {own} address, "
                                  "not from an organisation's own domain."))

    # Would your reply go somewhere else?
    _, reply_to = parseaddr(str(message.get("Reply-To", "")))
    if "@" in reply_to and registered_domain(reply_to.rsplit("@", 1)[1]) != own:
        findings.append((WARNING, f"Replies would go to another address: {reply_to}."))

    trick = borrowed_brand(domain)
    if trick and trick[0] == "lookalike":
        findings.append((DANGER, f"The sender's domain {own} imitates the name {trick[1]}."))
    elif trick:
        findings.append((WARNING, f"The sender's domain {domain} borrows the name "
                                  f"{trick[1]}: it may not belong to {trick[1]}."))
    return findings


# ----------------------------------------------------------------- the links

class _Links(HTMLParser):
    """Collect the links of an HTML email: (where it leads, the text it shows)."""

    def __init__(self):
        super().__init__()
        self.links = []
        self._href = None
        self._shown = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._end_link()  # a link left open: browsers end it when the next one starts
            self._href = dict(attrs).get("href") or ""
            self._shown = []

    def handle_data(self, data):
        if self._href is not None:
            self._shown.append(data)

    def handle_endtag(self, tag):
        if tag == "a":
            self._end_link()

    def close(self):
        super().close()
        self._end_link()  # a link never closed still works in a browser

    def _end_link(self):
        if self._href is not None:
            self.links.append((self._href, " ".join("".join(self._shown).split())))
            self._href = None


_URL_IN_TEXT = re.compile(r"https?://[^\s<>\"')\]]+")
_SHOWN_ADDRESS = re.compile(r"(?:https?://|www\.)\S+", re.IGNORECASE)


def find_links(message, text):
    """The links of the email's HTML part if it has one, otherwise the web
    addresses written in its text."""
    html = message.get_body(preferencelist=("html",)) if message is not None else None
    if html is not None:
        parser = _Links()
        parser.feed(part_text(html))
        parser.close()
        return parser.links
    return [(url, "") for url in _URL_IN_TEXT.findall(text)]


def _real_target(url):
    """Outlook and Google sometimes wrap links in their own: unwrap them."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if host.endswith("safelinks.protection.outlook.com"):
        return parse_qs(parts.query).get("url", [url])[0]
    if host in ("google.com", "www.google.com") and parts.path == "/url":
        return parse_qs(parts.query).get("q", [url])[0]
    return url


def _shown_host(shown):
    """The host of the web address a link's text starts with, if it starts
    with one: "www.nuvio.example (espace client)" -> "www.nuvio.example"."""
    address = _SHOWN_ADDRESS.match(shown)
    if not address:
        return None
    address = address.group(0)  # the address alone, without the words after it
    try:
        return urlsplit(address if "://" in address else "http://" + address).hostname
    except ValueError:  # text that only looks like an address
        return None


def _is_ip_address(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def check_links(links, trusted=None):
    """`trusted`: the name of the sender's domain when the email is
    authenticated (see trusted_sender). Its links may put that name on other
    sites: unige.zoom.us in an email from unige.ch is fine."""
    findings = []
    for url, shown in links:
        try:
            parts = urlsplit(_real_target(url.strip()))
            host = parts.hostname
        except ValueError:  # a malformed address
            continue
        shown_host = _shown_host(shown)
        if parts.scheme not in ("http", "https") or not host:
            continue  # not a web link (mailto:, tel:...)
        site = registered_domain(host)
        if parts.username is not None:
            findings.append((DANGER, f"A link is disguised: it starts with "
                                     f"\"{parts.username}\" but leads to {host}."))
        if _is_ip_address(host):
            findings.append((DANGER, f"A link leads to a bare IP address ({host}) "
                                     "instead of a website name."))
        if site in SHORTENERS:
            findings.append((WARNING, f"A shortened link ({host}) hides where it really leads."))
        if "xn--" in host:
            findings.append((WARNING, f"A link leads to {host}, a domain with special "
                                      "letters that can imitate others."))
        trick = borrowed_brand(host)
        if trick and trick[0] == "lookalike":
            findings.append((DANGER, f"A link leads to {host}, which imitates "
                                     f"the name {trick[1]}."))
        elif trick and trick[1] != trusted:
            findings.append((WARNING, f"A link leads to {host}, which borrows the name "
                                      f"{trick[1]}: it may not belong to {trick[1]}."))
        if shown_host and registered_domain(shown_host) != site and site not in TRACKING:
            findings.append((DANGER, f"A link shows \"{shown[:60]}\" but leads to {host}."))
    return findings


# ----------------------------------------------------------- the attachments

def check_attachments(message):
    findings = []
    for part in message.walk():
        name = part.get_filename() or ""
        ending = name.lower().rsplit(".", 1)[-1] if "." in name else ""
        if ending in DANGEROUS_FILES:
            findings.append((DANGER, f"The attachment \"{name}\" can run a program "
                                     "or show a fake page when opened."))
        elif ending in ARCHIVES:
            findings.append((WARNING, f"The attachment \"{name}\" is a compressed file, "
                                      "which can hide a program."))
    return findings


_ORDER = [DANGER, WARNING, OK, NOTE]


def run_all(message, text):
    """Every check that applies, the most serious findings first. `message`
    is the full email (from a .eml file), or None when only its text is known."""
    findings = []
    if message is None:
        findings.append((NOTE, "Only the links were checked: the sender and the "
                               "attachments need the full email (a .eml file)."))
    else:
        findings += check_sender(message) + check_attachments(message)
    findings += check_links(find_links(message, text), trusted_sender(message))
    findings = list(dict.fromkeys(findings))  # each finding once
    return sorted(findings, key=lambda finding: _ORDER.index(finding[0]))
