"""Clean an email's text before the model reads it.

Some details let the model "cheat": they tell where an email comes from in
the training data (a company, a mailing list, a year) instead of whether it
is dangerous. Hiding them forces the model to learn real warning signs.
"""

import re

from sklearn.feature_extraction.text import strip_accents_unicode

# Links, email addresses and numbers each become one placeholder word. The
# model can still notice "there is a link", but not a precise address, or a
# year like 2001 (common in the normal training emails) or 2005 (phishing).
# Older English emails write them with spaces ("http : / / site . com",
# "bob @ site . com"): both forms must become the same placeholder, or the
# form itself turns into a clue. [URL], [EMAIL], [PHONE]... are how one
# French dataset hides these details.
_LINK = re.compile(
    r"https?://\S+|www\.\S+|\[url\]"
    r"|(?:https?\s*:?\s*/\s*/\s*|www\s*\.\s*)[\w-]+(?:\s*[./]\s*[\w-]+)*"
)
_EMAIL = re.compile(r"[\w.+-]+\s*@\s*[\w-]+(?:\s*\.\s*[\w-]+)+|\[email\]")
_NUMBER = re.compile(r"\d+(?:[.,:/-]\d+)*|\[(?:phone|iban|ip)\]")
_OTHER_MASK = re.compile(r"\[[a-z]+\]")

# Words that only reveal which source an email comes from in the training
# data. The vectorizer in train.py ignores them.
SOURCE_WORDS = {
    "enron", "ect", "hou", "vince", "kaminski", "louise",  # the Enron company
    "linguistics", "linguist", "linguistic",     # a linguistics mailing list
    "url",                                       # placeholder in old emails
    "subject", "objet",                          # header lines some sources keep
}


def clean_text(text):
    text = strip_accents_unicode(text.lower())  # "Vérifiez" -> "verifiez"
    text = _LINK.sub(" LINK ", text)
    text = _EMAIL.sub(" EMAILADDRESS ", text)
    text = _NUMBER.sub(" NUMBER ", text)
    return _OTHER_MASK.sub(" ", text)
