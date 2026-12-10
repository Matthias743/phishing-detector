"""Check whether an email looks like phishing.

Two opinions, then a verdict:
- the trained model reads the words;
- the technical checks (technical_checks.py) look at who really sent the
  email, where its links lead and what its attachments are.

Usage (from this folder):
    .venv\\Scripts\\python check.py email.eml   raw email (in Gmail on a computer:
                                              three dots > Show original > Download original)
    .venv\\Scripts\\python check.py email.txt   just the text: only its links can be checked
    .venv\\Scripts\\python check.py             paste the text, then Ctrl+Z and Enter

It only reads the email: it never opens the links or the attachments.
"""

import sys
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))  # lets Python find clean.py (the model uses it) and technical_checks.py

import technical_checks as checks

MODEL_PATH = HERE / "model" / "detector.joblib"
PHISHING_COLUMN = 1  # predict_proba gives [chance of safe, chance of phishing]

VERDICTS = ["Looks safe", "SUSPICIOUS", "PHISHING"]
WORDS_SAY = ["The words look normal", "The words look a bit suspicious",
             "The words look like phishing"]


class _VisibleText(HTMLParser):
    """Collect the visible text of an HTML email, skipping scripts and styles."""

    def __init__(self):
        super().__init__()
        self.parts = []
        self._hidden = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._hidden += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._hidden:
            self._hidden -= 1

    def handle_data(self, data):
        if not self._hidden:
            self.parts.append(data)


def html_to_text(html):
    parser = _VisibleText()
    parser.feed(html)
    return " ".join(parser.parts)


def read_eml(path):
    """Return the email itself, and its subject and body as text."""
    with open(path, "rb") as f:
        message = BytesParser(policy=policy.default).parse(f)
    body = message.get_body(preferencelist=("plain", "html"))
    text = ""
    if body is not None:
        text = checks.part_text(body)
        if body.get_content_type() == "text/html":
            text = html_to_text(text)
    return message, f"{message['subject'] or ''}\n{text}"


def read_input(args):
    """Return the email (None when only its text is given) and its text."""
    if not args:
        print("Paste the email text, then press Ctrl+Z and Enter:")
        return None, sys.stdin.read()
    path = Path(args[0])
    if path.suffix.lower() == ".eml":
        return read_eml(path)
    return None, path.read_text(encoding="utf-8", errors="replace")


def words_that_raised_the_score(model, text, n=6):
    """Return the words of this email that pushed it most towards phishing."""
    vectorizer, classifier = model[0], model[-1]
    row = vectorizer.transform([text])
    present = row.indices                                # words found in this email
    pushes = row.data * classifier.coef_[0][present]     # how much each one pushed
    words = vectorizer.get_feature_names_out()
    strongest = sorted(zip(pushes, present), reverse=True)[:n]
    return [words[i] for push, i in strongest if push > 0]


def decide(score, findings):
    """The verdict (0 safe, 1 suspicious, 2 phishing) and why: what the words
    say, corrected by the facts the technical checks found."""
    words = 0 if score < 0.3 else 1 if score < 0.7 else 2
    found = {level for level, _ in findings}
    if checks.DANGER in found:
        return 2, "A technical check found a clear sign of phishing."
    if checks.WARNING in found:
        if words == 0:
            return 1, f"{WORDS_SAY[0]}, but a technical check found something unusual."
        return words, f"{WORDS_SAY[words]}, and a technical check found something unusual."
    if checks.OK in found and words > 0:
        return words - 1, (f"{WORDS_SAY[words]}, but the sender is authenticated, so the "
                           "verdict goes one level down. Only trust that if you know "
                           "the sender's domain.")
    return words, f"{WORDS_SAY[words]}."


def main():
    sys.stdout.reconfigure(errors="replace")
    if not MODEL_PATH.exists():
        sys.exit("No trained model yet: run train.py first.")
    import joblib  # imported here, so the tests can import this file without it

    # Only load a model file you made yourself: loading a .joblib file
    # can run code hidden inside it.
    model = joblib.load(MODEL_PATH)

    message, text = read_input(sys.argv[1:])
    if not text.strip():
        sys.exit("The email is empty.")

    score = model.predict_proba([text])[0][PHISHING_COLUMN]
    print(f"\nPhishing score from the words: {score:.0%}")
    reasons = words_that_raised_the_score(model, text)
    if reasons:
        print("  Words that raised it: " + ", ".join(reasons))

    findings = checks.run_all(message, text)
    print("\nSender, links and attachments:")
    for level, finding in findings:
        print(f"  {level:<8}{finding}")
    if not findings:
        print("  Nothing unusual found.")

    verdict, why = decide(score, findings)
    print(f"\nVerdict: {VERDICTS[verdict]}\n  {why}")
    print("\nThis is a learning project and it can be wrong. Never click a link or "
          "open an attachment in an email you are unsure about.")


if __name__ == "__main__":
    main()
