"""Synthetic help-desk/security triage. Never connects to real systems."""
from __future__ import annotations
import argparse
import csv
import html
import json
from collections import Counter
from pathlib import Path

RULES = {
    "suspected_phishing": ("HIGH", "Security", "Do not click or forward links; preserve the report and notify security."),
    "unexpected_mfa": ("HIGH", "Security", "Do not approve unexpected prompts; contact the security team using approved channels."),
    "suspected_account_compromise": ("HIGH", "Security", "Escalate for identity verification and incident response; do not request credentials."),
    "lost_device": ("HIGH", "Security", "Notify security and document the device details through approved channels."),
    "service_outage": ("HIGH", "IT Operations", "Confirm scope with the service owner and escalate through the incident process."),
    "password_reset": ("NORMAL", "Help Desk", "Use the approved password-reset process; never request a password."),
    "software_issue": ("NORMAL", "Help Desk", "Record symptoms and relevant error messages; use documented troubleshooting."),
    "access_request": ("NORMAL", "Help Desk", "Route to the authorized access approval process; never grant access automatically."),
}
ESCALATE_TERMS = ("password was stolen", "unexpected mfa", "account compromised", "phishing", "lost laptop", "ransomware")

def triage(ticket: dict) -> dict:
    if not isinstance(ticket, dict):
        raise ValueError("Ticket must be an object")
    ticket_id = ticket.get("id")
    message = ticket.get("message")
    kind = ticket.get("kind")
    if not isinstance(ticket_id, str) or not ticket_id.strip() or not isinstance(message, str) or not message.strip():
        raise ValueError("Ticket requires a non-empty id and message")
    # Never downgrade a suspected incident simply because the submitted category is routine.
    suspected = any(word in message.casefold() for word in ESCALATE_TERMS)
    if suspected and (not isinstance(kind, str) or RULES.get(kind, ("NORMAL",))[0] != "HIGH"):
        priority, queue, action = "HIGH", "Security", "Review potential security incident and verify scope."
    elif isinstance(kind, str) and kind in RULES:
        priority, queue, action = RULES[kind]
    else:
        priority, queue, action = "REVIEW", "Help Desk", "Review and classify the ticket manually."
    return {"id": ticket_id, "kind": kind if isinstance(kind, str) else "unknown", "priority": priority,
            "queue": queue, "recommended_action": action, "state": "HUMAN_REVIEW_REQUIRED", "automated_action": False}

def process(tickets: list[dict]) -> list[dict]:
    if not isinstance(tickets, list):
        raise ValueError("Input must be a JSON list")
    seen, rows = set(), []
    for ticket in tickets:
        row = triage(ticket)
        if row["id"] in seen:
            raise ValueError(f"Duplicate ticket id: {row['id']}")
        seen.add(row["id"])
        rows.append(row)
    return sorted(rows, key=lambda r: ({"HIGH":0,"REVIEW":1,"NORMAL":2}[r["priority"]], r["id"]))

def report(rows):
    counts = Counter(r["priority"] for r in rows)
    queues = Counter(r["queue"] for r in rows)
    return {"total": len(rows), "by_priority": dict(counts), "by_queue": dict(queues), "automated_actions": 0, "tickets": rows}

def write_html(rows, path):
    counts = Counter(r["priority"] for r in rows)
    tr = "".join("<tr>" + "".join("<td>" + html.escape(str(r[k])) + "</td>" for k in ("id","kind","priority","queue","recommended_action")) + "</tr>" for r in rows)
    path.write_text(f"""<!DOCTYPE html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Security Operations Lab</title>
<style>body{{margin:0;background:#f4f6f8;color:#172737;font:15px system-ui}}main{{max-width:1060px;margin:0 auto;padding:32px 24px}}h1{{margin:0;font-size:32px}}p{{color:#526779}}.top{{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;margin:28px 0}}.metric{{background:white;border:1px solid #dce4eb;padding:16px;border-radius:9px}}.metric strong{{display:block;font-size:29px;margin-top:6px}}table{{border-collapse:collapse;background:white;width:100%;font-size:14px}}th,td{{text-align:left;padding:12px;border-bottom:1px solid #e4e9ed;vertical-align:top}}th{{background:#1e3448;color:white}}.scroll{{overflow:auto}}small{{display:block;margin-top:20px;color:#526779}}</style>
<main><h1>Security Operations Lab</h1><p>Fictional ticket queue · deterministic triage · human approval required</p><div class="top"><div class="metric">Total tickets<strong>{len(rows)}</strong></div><div class="metric">High priority<strong>{counts["HIGH"]}</strong></div><div class="metric">Manual triage<strong>{counts["REVIEW"]}</strong></div><div class="metric">Routine<strong>{counts["NORMAL"]}</strong></div></div>
<div class="scroll"><table><thead><tr><th>ID</th><th>Category</th><th>Priority</th><th>Queue</th><th>Recommended next step</th></tr></thead><tbody>{tr}</tbody></table></div><small>Demo only. No real systems are queried, changed or monitored. No automated actions taken.</small></main></html>""", encoding="utf-8")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--output-dir", type=Path, default=Path("output"))
    args = parser.parse_args()
    try:
        rows = process(json.loads(args.input.read_text(encoding="utf-8")))
        args.output_dir.mkdir(parents=True, exist_ok=True)
        (args.output_dir / "report.json").write_text(json.dumps(report(rows), indent=2), encoding="utf-8")
        fields = ["id","kind","priority","queue","recommended_action","state","automated_action"]
        with (args.output_dir / "queue.csv").open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            writer.writerows(rows)
        write_html(rows, args.output_dir / "dashboard.html")
        print(f"Processed {len(rows)} fictional tickets. Outputs: {args.output_dir}")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

if __name__ == "__main__":
    main()
