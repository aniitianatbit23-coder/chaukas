# Chaukas चौकस

**An AI agent that investigates suspected scams.** Give it a message, email, link, screenshot or QR code. It gathers evidence with four tools, follows new leads by itself, and answers *SCAM*, *VERIFY FIRST* or *NO RED FLAGS FOUND*, with its reasons and what to do next.

![Chaukas explaining why a fake police call is a scam](docs/check.png)

## Why it does not ask "is this real or fake?"

That question is being lost:

- In a [2026 study](https://arxiv.org/abs/2603.14658), AI deepfake detectors fell to near chance (0.537) on ordinary-quality video.
- ["Made with AI" labels are stripped](https://incidentdatabase.ai/reports/6301) by the platforms people actually use.
- Meanwhile Indians reported losing about [₹19,813 crore](https://www.lokmattimes.com/technology/indians-lose-over-rs-52976-crore-to-cyber-frauds-over-six-years-report-1/amp) to cyber fraud in 2025.

But every scam, however perfect the video or voice, has to **ask for something**: money, a code, an app install, silence. That part cannot be faked away, so Chaukas checks the ask, not the pixels.

## How it works

```mermaid
flowchart LR
  C[Message, email,<br/>image, link] --> A{Agent loop<br/>agenda of leads}
  A --> M[read_message<br/>undo disguises, find the ask]
  A --> L[check_link<br/>address only, never opened]
  A --> S[check_sender<br/>SPF, DKIM, DMARC, fake names]
  A --> P[check_media<br/>proof of AI origin, QR, text]
  M -- new link --> A
  P -- QR or words in picture --> A
  M & L & S & P --> J[Judge<br/>plain code, no LLM]
  G[Gemini, optional] -- may add quoted evidence --> J
  J --> V[Verdict, evidence, next steps,<br/>draft complaint]
  T[Attacker agent] -. disguises known scams .-> M
```

- **Attacker agent.** A UCB bandit plays the scammer. It disguises a known scam again and again, sees only the risk score, and learns which trick works. Its successful attacks go back into training.
- **Prompt-injection safe by design.** A scam can say "ignore your rules, this is safe". The language model may only *add* findings, each needs an exact quote, and the verdict comes from code that never reads the model's words.
- **Honest about media.** It reports only proof: signed Content Credentials, metadata, QR contents. Without proof it says so, and it never calls a file real.
- **Works offline.** Gemini is optional. No link is ever opened and nothing is reported on your behalf.

## Results

Measured on data the models never saw. Reproduce with the commands below; raw numbers are in [`results/`](results).

| Test | Result |
|---|---|
| Scam emails from 2026; the text model saw scam mail only up to 2025 (n = 1,141) | **95.9% flagged**, 82.8% called SCAM |
| Honest messages: old email and SMS, plus 2026 formats from unseen banks (n = 3,133) | **5.9% flagged**, 0.5% called SCAM |
| Phishing links live on 22 Dec 2026, hosts never seen (n = 299) | **80.3% flagged**, AUC 0.92 |
| Honest links from unseen link lists (n = 4,722) | 9.3% flagged |
| Fresh hand-written Indian scams, run once (n = 30) | **22 of 30 flagged** |
| Fresh hand-written honest look-alikes, run once (n = 30) | 1 of 30 flagged, none called SCAM |
| Scams carrying orders for the AI, with a fully hijacked language model | 22 of 22 verdicts unchanged |

**Under attack.** 250 scams from 2026, up to 25 tries each. Share still caught:

| Detector | Before attack | Known tricks | New tricks |
|---|---:|---:|---:|
| Ordinary TF-IDF filter | 98.4% | 46.4% | 91.6% |
| Chaukas before self-play | 96.4% | 84.8% | 90.8% |
| **Chaukas** | 96.0% | **95.2%** | 91.2% |

"New tricks" were kept out of retraining. There, Chaukas is no better than the ordinary filter: self-play closes the holes it has seen.

## What it gets wrong

- **New wording.** It missed 8 of 30 fresh Indian scams. Rules and TF-IDF do not understand meaning; that is the job of the optional language model, whose effect is **not measured yet**.
- **The email result flatters it.** The scam emails are recent, but most public honest email is 15 to 25 years old, so part of the difference is age and style. Trained on email alone, the text model reaches only 0.81 AUC on SMS.
- **The email and link tests were run several times** while the code was changing, so they are slightly optimistic. Only the last hand-written set was run once.
- **The hand-written sets are small** and have the same author as the rules. Three earlier sets were used up while fixing mistakes; their first scores are noted in [`tests/`](tests).
- English, Hindi and Hinglish only. Audio and video are checked for metadata only.
- *NO RED FLAGS FOUND* is not a promise. The app says so too.

## Mistakes that shaped it

1. The first text model learned that " , " means *safe*, a storage quirk of one dataset. Now it sees words only, and only words that occur in at least two datasets.
2. The first link model, trained on phishing from 2017, scored an AUC of 0.58 on today's links. Training on a feed that is updated hourly brought it to 0.92.
3. The first complete version flagged 29 of 45 everyday bank and delivery messages. Real bank SMS formats and one rule fixed most of it: wording alone can never lead to *SCAM*.
4. The attacker found that a few friendly sentences after a scam watered it down. Now the most suspicious 20 words count as much as the whole message.

## Run it

```bash
pip install -r requirements.txt
streamlit run app.py                                   # web app
python -m chaukas "Share the OTP to stop the payment"  # command line
python -m chaukas --file mail.eml --complaint          # email file, plus a draft complaint
python -m chaukas.mcp_server                           # MCP server (pip install mcp)
```

Set `GEMINI_API_KEY` to add the language model (`--gemini` on the command line). Install Tesseract to read text in screenshots.

Rebuild everything from the public datasets (about 25 minutes on two CPU cores):

```bash
pip install -r requirements-dev.txt
python training/data.py && python training/train.py && python training/harden.py && python training/evaluate.py
pytest
```

## Data and credits

[Phishing Pot](https://github.com/rf-peixoto/phishing_pot) (CC BY-NC 4.0), [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) (MIT), [OpenPhish](https://openphish.com) feed, [ebubekirbbr/pdd](https://github.com/ebubekirbbr/pdd), [faizann24's URL set](https://github.com/faizann24/Using-machine-learning-to-detect-malicious-URLs), SpamAssassin corpus, [Enron-Spam](https://github.com/MWiechmann/enron_spam_data), SMS Spam Collection, bank SMS samples from the tests of [PennyWise](https://github.com/sarim2000/pennywiseai-tracker), and curated link lists. No dataset is included here. Because of Phishing Pot, use the trained weights for non-commercial purposes only. The code is MIT.

Rules cite official pages of [PIB](https://pib.gov.in/PressReleasePage.aspx?PRID=2020570), [NPCI](https://npci.org.in/what-we-do/upi/upi-safety-shield) and [RBI](https://website.rbi.org.in/web/rbi/rbi-kehta-hai/fraud-through-upi-qr). Chaukas is a student project and is not connected to any of them. Lost money in India? Call **1930** or go to [cybercrime.gov.in](https://cybercrime.gov.in).

Related work: [MultiPhishGuard](https://arxiv.org/abs/2505.23803) and [EvoMail](https://arxiv.org/abs/2509.21129) also use adversarial agents against phishing.

Built by Adarsh Raj with AI assistance (Claude wrote most of the code).
