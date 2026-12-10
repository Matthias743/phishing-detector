"""Download the training emails into data/ and check they weren't altered.

Each file has a SHA-256 fingerprint: if a single byte differs from the file
this project was tested with, the fingerprint changes and the file is
refused. Files already downloaded are only checked.

Usage (from this folder):
    .venv\\Scripts\\python get_data.py
"""

import hashlib
import sys
import urllib.request
from pathlib import Path

DATA = Path(__file__).resolve().parent / "data"
HF = "https://huggingface.co/datasets"

# (where to save it, where it comes from, its SHA-256 fingerprint)
FILES = [
    ("Phishing_Email.csv",
     f"{HF}/zefang-liu/phishing-email-dataset/resolve/main/Phishing_Email.csv",
     "18ef4fff1acb8986f0ab01e83ede6025420c829656af5a377560fce17e153b97"),
    ("sicurre/sicurre_synthetic_fr.csv",
     f"{HF}/Mikolinton/sicurre-french-emails/resolve/main/data/sicurre_synthetic_fr.csv",
     "137b51e4ab55cd878090ade62ec44ba7aff9a6afccc095563029fcfa07cd7876"),
    ("emails-fr/val.jsonl",
     f"{HF}/TobFreeman/emails-fr-synthetiques/resolve/main/val.jsonl",
     "3119e13a4810101d2376d2c9778a21f24b1c891b7e8294c7e6a6ce66a0d27a11"),
    ("emails-fr/test.jsonl",
     f"{HF}/TobFreeman/emails-fr-synthetiques/resolve/main/test.jsonl",
     "18a2fa4003ae9eb9686140b689992836b8693ece1d8284c58a43290dee81e36f"),
]


def fingerprint(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def main():
    for name, url, expected in FILES:
        path = DATA / name
        if not (path.exists() and fingerprint(path) == expected):
            print(f"Downloading {name}...")
            path.parent.mkdir(parents=True, exist_ok=True)
            partial = path.with_name(path.name + ".part")
            urllib.request.urlretrieve(url, partial)
            if fingerprint(partial) != expected:
                partial.unlink()
                sys.exit(f"{name}: wrong fingerprint, the file was refused and deleted.")
            partial.replace(path)
        print(f"OK  {name}")


if __name__ == "__main__":
    main()
