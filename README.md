# Phishing detector

[![Tests](https://github.com/Matthias743/phishing-detector/actions/workflows/tests.yml/badge.svg)](https://github.com/Matthias743/phishing-detector/actions/workflows/tests.yml)

Tells phishing emails from normal ones, in English and in French. A machine learning model trained from scratch reads the words, and technical checks look at who really sent the email and where its links lead. It's a learning project. It uses no external AI service and runs locally with Python and scikit-learn.

## How it works

### The model reads the words

1. **Cleaning** (`clean.py`) hides the details that let a model cheat. Links, email addresses and numbers become `LINK`, `EMAILADDRESS` and `NUMBER`, and words that only reveal where an email comes from (like "enron") are ignored.
2. **TF-IDF** turns each email into numbers: one per word or pair of words, saying how important it is in this email.
3. **Logistic regression** learns one weight per word. Words like "click here", "your account" or "votre compte" push towards phishing, others push towards safe.
4. To check an email, the model combines the weights of its words into a phishing score from 0 to 100%.

### Technical checks look at the facts

`technical_checks.py` looks at:

- **The sender.** The server that received the email (Gmail, for example) has already checked with SPF, DKIM and DMARC whether the sender's domain really sent it, and wrote the results in the email's headers. The tool reads them. It also checks whether the name shown agrees with the real address, whether a company writes from a free address, and whether replies would go somewhere else.
- **The links.** Does a link lead where its text says? Does it hide its destination (a shortened link, an IP address, `www.paypal.com@evil.example`)? Does its domain imitate a well-known name (`paypa1`, `un1ge`) or borrow it (`paypal-secure.example`)?
- **The attachments.** Could opening one run a program (`.exe`, `.js`, `.html`, Office files with macros...)?

### The verdict

The words give a first level: safe below 30%, suspicious up to 70%, phishing above. Then the facts correct it:

- a clear technical sign of phishing makes it **phishing**, whatever the words say;
- something unusual makes it **at least suspicious**;
- a sender authenticated by its own domain, with nothing unusual, takes it **one level down**. That shows who sent the email, not that they're honest: a scammer can authenticate a domain they bought. So the tool always names the domain, for you to recognize.

`check.py` also prints the words that raised the score and each fact it found, so you can see why it decided.

## Setup (Windows, PowerShell)

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python get_data.py
.venv\Scripts\python train.py
```

`get_data.py` downloads about 61 MB of public emails into `data\` and checks each file's SHA-256 fingerprint, so you know it's exactly the data this project was tested with. Training takes about a minute.

## Usage

```powershell
.venv\Scripts\python check.py samples\spoofed_invoice_fr.eml
.venv\Scripts\python check.py my-email.eml
```

To test a real email in Gmail on a computer, open it, then use the three dots > **Show original** > **Download original**, and pass the `.eml` file. Only a `.eml` file has the headers needed to check the sender: with plain text, only the links are checked. The tool only reads the email. It never opens links or attachments.

Here is what it says about a fake invoice:

```
Phishing score from the words: 50%
  Words that raised it: votre, sur votre, votre compte, service, de, sera

Sender, links and attachments:
  DANGER  nuvio.example did not authenticate this email: the sender is probably fake.
  DANGER  A link shows "www.nuvio.example" but leads to nuvio-clients.example.
  warning Replies would go to another address: factures@nuvio-clients.example.

Verdict: PHISHING
  A technical check found a clear sign of phishing.
```

## Tests

The tests check the technical checks and the verdict rules on made-up emails, including the ones in `samples/`. They need neither the model nor the data, only Python:

```powershell
.venv\Scripts\python -m unittest
```

GitHub Actions runs them on every push and pull request.

## Results

### The model

The model learns from 15,016 emails (14,016 in English, 1,000 in French) and is tested on emails it never saw. Here is the first version, trained on English only without cleaning, next to the current one:

| Test emails | First version | Now |
|---|---|---|
| English phishing caught (1,309) | 97.9% | 96.8% |
| Normal English emails wrongly flagged (2,196) | 1.7% | 1.5% |
| Normal French emails wrongly flagged (872) | 90.1% | 0.3% |
| French phishing and spam caught (57) | 100% | 87.7% |
| French service emails from companies wrongly flagged (15) | 100% | 53% |

The first version "caught" every French phishing email only because it flagged every French email. Phishing scores of the sample emails:

| Sample | First version | Now |
|---|---|---|
| `phishing_en.txt`: classic "account suspended" | 97% | 98% |
| `normal_en.txt`: email between students | 8% | 7% |
| `phishing_fr.txt`: the same scam in French | 73% | 94% |
| `normal_fr.txt`: normal French email | 66% | 14% |
| `fake_university.eml`: fake university IT desk | 58% | 64% |

### The technical checks

The datasets only contain the text of the emails, without their headers, so the sender checks can only be tested on made-up emails:

| Sample | Words | What the checks found | Verdict |
|---|---|---|---|
| `real_invoice_fr.eml`: a real invoice | 50% | sender authenticated by its domain | Looks safe |
| `spoofed_invoice_fr.eml`: the same invoice, sent by someone else | 50% | authentication failed, a link leads somewhere other than it says | PHISHING |
| `lookalike_unige_fr.eml`: fake UNIGE IT desk | 71% | authenticated, but by `un1ge.example`, which imitates "unige" | PHISHING |
| `fake_university.eml`: fake IT desk, without headers | 64% | nothing that can be checked | SUSPICIOUS |

The two invoices have exactly the same words, so the model gives them the same score: only the facts can tell them apart.

The link checks can be measured on the test emails. They never fired on a normal email (1,125 of them contain links), and fired on 20 phishing emails, mostly for links to a bare IP address. The words had already caught those 20, so the numbers above don't change.

## What changed, and why

**It was cheating.** The first version relied on words like "enron", "vince", "linguistics" and years. Many normal emails in the English dataset come from the Enron company and a linguistics mailing list around 2000–2002, while the phishing emails often mention 2004–2005. "enron" appears in 2,338 normal emails and in 1 phishing email. `clean.py` now hides those clues.

**Hiding clues can create new ones.** After a first cleaning, `LINK` became the strongest sign of a *normal* email. Older emails in the dataset write links with spaces ("http : / / site . com"): most phishing links are written that way, but only a third of the normal ones, and the first cleaning only replaced links without spaces. Both forms now become `LINK`. Cleaning has to be checked by looking at what the model learned, not only at its score.

**It didn't know French.** It had never seen a normal French email, so French itself looked suspicious. It now also learns from 928 normal French emails and 72 French phishing, spam and normal emails. Those 72 are rare, so they count as much in total as the 928.

**Words weren't enough.** A real "Votre facture est disponible" and a fake one use the same words, so the model flagged 8 of the 15 French service emails. The technical checks look at what words can't show. They also have to avoid false alarms. They only trust the authentication results written by the receiving server, not ones the sender could have added. A link to `unige.zoom.us` is fine in an email that `unige.ch` authenticated. A sender named Amélie doesn't count as imitating "ameli".

## Limits

- **A scammer can authenticate their own domain.** `lookalike_unige_fr.eml` passes SPF, DKIM and DMARC: it's caught only because its domain imitates "unige". A domain that imitates nothing, like `account-services.example`, gets through if the words don't look too bad.
- **A hacked real account passes every check.** Then only the words can help.
- **Short lists.** The well-known names, free email providers, link shorteners and mailing services are short lists written by hand. Add the names you care about in `technical_checks.py`.
- **Sender checks tested on made-up emails only**, as the datasets have no headers.
- **Small French test.** Only 72 French phishing, spam and service emails are kept aside for testing, so those numbers are rough.
- **Old habits remain.** Words like "university", "language" or "wrote" still lean towards safe because of the old English sources, and the fake university email only reaches 64% ("suspicious").
- **Synthetic French data.** The French emails were written for datasets, not taken from real inboxes.

Next ideas: check how old a link's domain is (scam domains are often only days old), learn how much each fact should count from real complete emails instead of fixed rules, and more real French emails.

## Data

- English: [Phishing Email Detection](https://www.kaggle.com/datasets/subhajournal/phishingemails) by [Cyber Cop](https://www.kaggle.com/subhajournal) on Kaggle, through its [Hugging Face copy](https://huggingface.co/datasets/zefang-liu/phishing-email-dataset), under the [LGPL-3.0](https://www.gnu.org/licenses/lgpl-3.0.html).
- French phishing, spam and normal emails: [Sicurre synthetic French e-mails](https://huggingface.co/datasets/Mikolinton/sicurre-french-emails) by Mikolinton, under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Half of them are used for learning, half for testing.
- Normal French emails: [emails-fr-synthetiques](https://huggingface.co/datasets/TobFreeman/emails-fr-synthetiques) by TobFreeman, under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The validation part is used for learning, the test part for testing.

The data isn't included in this repository: `get_data.py` downloads it. The sample emails are made up, and their domains end in `.example`, which is reserved for examples and can't belong to anyone.

## License

The code is under the [MIT](LICENSE) license. The datasets keep their own licenses, listed above.
