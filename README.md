# Security Operations Lab

A beginner-friendly defensive IT operations simulation prepared as AI-assisted starter code for hands-on learning. It shows how to validate structured inputs, prioritize fictional service/security tickets, generate an escalation queue and report results. It is **rule-based, not an AI model or threat detection product**.

## Run locally

Python 3.10+; no external dependencies, services, credentials or network access.

```sh
python triage.py tickets.json --output-dir output
python -m unittest -v test_triage
```

Open `output/dashboard.html` in a browser to see the generated report. `output/report.json` and `output/queue.csv` contain the same structured queue for review.

## Sample results

The included 10 fictional tickets generate six high-priority tickets, one manual-classification ticket and three routine tickets. The sample results measure fixture behavior only, not accuracy on real-world incidents. View [a generated example dashboard](dashboard.html) or [the JSON report](report.json).

## Design choices

- Known risks route toward human escalation.
- A small set of explicit security keywords can elevate miscategorized tickets.
- Invalid input and duplicate IDs are rejected; unknown categories are routed for manual review.
- No automatic password resets, device actions, contacting customers, network scanning or changes to real systems.
- HTML output escapes untrusted ticket fields.

## Limits and future work

Rule-based keyword matching can miss ambiguous, multilingual or novel reports and can produce false positives. This is a learning exercise, not production monitoring. Next steps are to improve the labeled fixture set, study network and identity fundamentals, and experiment with an optional AI summarizer using synthetic data and manual review.

## What I need to be able to explain

Explain input validation, routing priority, a false-positive example, why credentials must never be collected, and how the tests check expected behavior. Be transparent about using AI assistance to build this project.

## Portfolio status

AI-assisted starter materials were prepared and tested offline. Personal testing, explanation, and modifications are the next learning milestones. No operational deployment or business results are claimed.
