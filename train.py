"""Train a small phishing email detector, in English and in French.

The model never reads an email the way a person does. It only learns which
words show up more often in phishing emails than in normal ones:

1. clean_text() hides details that would let it cheat (see clean.py).
2. TF-IDF turns each email into numbers: one per word, saying how important
   that word is in this email.
3. Logistic regression learns one weight per word: a positive weight pushes
   towards "phishing", a negative weight towards "safe".

Usage (from this folder):
    .venv\\Scripts\\python train.py
"""

import csv
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))  # lets Python find clean.py, wherever you run this from

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline

from clean import SOURCE_WORDS, clean_text

DATA = HERE / "data"
MODEL_PATH = HERE / "model" / "detector.joblib"
SAFE, PHISHING = 0, 1


def load_english(path):
    """English emails labelled "Phishing Email" or "Safe Email".

    Duplicates are removed: if the same email ended up both in the training
    part and in the test part, the test would be cheating and look too good.
    """
    csv.field_size_limit(2**31 - 1)  # some emails are very long
    names = {"Safe Email": SAFE, "Phishing Email": PHISHING}
    label_of = {}
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            text = (row.get("Email Text") or "").strip()
            label = names.get((row.get("Email Type") or "").strip())
            if not text or text.lower() == "empty" or label is None:
                continue
            if text in label_of and label_of[text] != label:
                label_of[text] = None  # same text labelled both ways: unusable
            else:
                label_of.setdefault(text, label)
    return [(text, label) for text, label in label_of.items() if label is not None]


def load_french_mixed(path):
    """French phishing, spam and normal emails.

    Spam counts as phishing here, as in the English dataset: both are emails
    you don't want.
    """
    with open(path, newline="", encoding="utf-8") as f:
        return [(row["text"], SAFE if row["label"] == "legitimate" else PHISHING)
                for row in csv.DictReader(f)]


def load_french_normal(path):
    """Normal French emails, one JSON object per line."""
    with open(path, encoding="utf-8") as f:
        return [("\n".join(json.loads(line)["lines"]), SAFE) for line in f if line.strip()]


def set_aside(emails, share):
    """Split emails into (to learn from, to test on), keeping the same mix of
    phishing and normal emails in both. The model never sees the test part
    while learning, so it shows how it does on emails it has never met."""
    labels = [label for _, label in emails]
    return train_test_split(emails, test_size=share, stratify=labels, random_state=42)


def report(name, model, emails):
    """Print how many phishing emails were caught and how many normal emails
    were wrongly flagged."""
    predicted = model.predict([text for text, _ in emails])
    phishing = [p for p, (_, label) in zip(predicted, emails) if label == PHISHING]
    normal = [p for p, (_, label) in zip(predicted, emails) if label == SAFE]
    print(f"  {name}:")
    if phishing:
        print(f"    phishing caught:     {sum(phishing)} / {len(phishing)}"
              f"  ({sum(phishing) / len(phishing):.1%})")
    if normal:
        print(f"    normal emails flagged: {sum(normal)} / {len(normal)}"
              f"  ({sum(normal) / len(normal):.1%})")


def show_top_words(model, n=20):
    """Print the words the model relies on most, in each direction."""
    vectorizer, classifier = model[0], model[-1]
    words = vectorizer.get_feature_names_out()
    order = classifier.coef_[0].argsort()  # from most "safe" to most "phishing"
    print("\nWords that most suggest PHISHING:")
    print("  " + ", ".join(words[i] for i in order[::-1][:n]))
    print("Words that most suggest a SAFE email:")
    print("  " + ", ".join(words[i] for i in order[:n]))


def main():
    sys.stdout.reconfigure(errors="replace")

    english_learn, english_test = set_aside(load_english(DATA / "Phishing_Email.csv"), 0.2)
    french_learn, french_test = set_aside(
        load_french_mixed(DATA / "sicurre" / "sicurre_synthetic_fr.csv"), 0.5)
    # This dataset is already split in two parts that share no conversation.
    normal_fr_learn = load_french_normal(DATA / "emails-fr" / "val.jsonl")
    normal_fr_test = load_french_normal(DATA / "emails-fr" / "test.jsonl")

    learn = english_learn + french_learn + normal_fr_learn
    print(f"Learning from {len(learn)} emails: {len(english_learn)} in English, "
          f"{len(french_learn) + len(normal_fr_learn)} in French...")

    model = make_pipeline(
        TfidfVectorizer(
            preprocessor=clean_text,           # hide the giveaway details first
            lowercase=False,                   # clean_text already did it
            stop_words=sorted(SOURCE_WORDS),   # words that only reveal the source
            ngram_range=(1, 2),                # single words and pairs ("verify your")
            min_df=2,                          # ignore words found in only one email
            max_features=100_000,
            sublinear_tf=True,                 # 50 times a word is not 50x more important
        ),
        LogisticRegression(max_iter=2000, class_weight="balanced"),
    )
    # Only a few dozen French phishing emails exist next to hundreds of normal
    # ones: give both French sources the same total weight, so the phishing
    # examples are not drowned out.
    french_weight = len(normal_fr_learn) / len(french_learn)
    weights = ([1.0] * len(english_learn) + [french_weight] * len(french_learn)
               + [1.0] * len(normal_fr_learn))
    model.fit([text for text, _ in learn], [label for _, label in learn],
              logisticregression__sample_weight=weights)

    print("\nTests on emails the model never saw:")
    report(f"English emails ({len(english_test)})", model, english_test)
    report(f"French phishing, spam and normal emails ({len(french_test)})", model, french_test)
    report(f"Normal French emails ({len(normal_fr_test)})", model, normal_fr_test)

    show_top_words(model)

    MODEL_PATH.parent.mkdir(exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    print(f"\nModel saved to {MODEL_PATH.relative_to(HERE)}")


if __name__ == "__main__":
    main()
