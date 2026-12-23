"""Write evidence as JSON and as a static, script-free HTML page."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from html import escape
from pathlib import Path

from . import RULESET_VERSION, __version__
from .models import sha256_text

STYLE = """body{font:16px/1.55 system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;
color:#1c2430;background:#fff}h1{font-size:1.6rem}h2{font-size:1.15rem;margin-top:2rem}
table{border-collapse:collapse;width:100%;font-size:.92rem}th,td{text-align:left;padding:.5rem;
border-bottom:1px solid #d5dae1;vertical-align:top}code,pre{font:13px/1.5 ui-monospace,monospace;
background:#f3f5f8;padding:.1rem .3rem;overflow-wrap:anywhere;white-space:pre-wrap}
.high{color:#a01818;font-weight:600}.medium{color:#7a4b00;font-weight:600}.low{color:#455063}
.note{background:#f3f5f8;padding:.8rem 1rem}"""


def seal(kind: str, body: dict) -> dict:
    record = {"kind": kind, "tool": "kelinix-poc", "tool_version": __version__,
              "ruleset_version": RULESET_VERSION,
              "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"), **body}
    record["record_sha256"] = record_hash(record)
    return record


def record_hash(record: dict) -> str:
    """Detects accidental edits. It is not a signature: anyone can recompute it."""
    content = {k: v for k, v in record.items() if k != "record_sha256"}
    return sha256_text(json.dumps(content, sort_keys=True, ensure_ascii=True))


def write_json(path: Path, record: dict) -> None:
    path.write_text(json.dumps(record, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")


def _page(title: str, body: str) -> str:
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta http-equiv='Content-Security-Policy' "
            "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            f"<title>{escape(title)}</title><style>{STYLE}</style></head>"
            f"<body><h1>{escape(title)}</h1>{body}</body></html>")


def _list(items: list[str], empty: str = "None") -> str:
    if not items:
        return f"<p>{escape(empty)}</p>"
    return "<ul>" + "".join(f"<li>{escape(str(i))}</li>" for i in items) + "</ul>"


def write_scan_html(path: Path, rec: dict) -> None:
    rows = "".join(
        f"<tr><td class='{escape(f['severity'])}'>{escape(f['severity'])}<br>"
        f"<small>{escape(f['confidence'])} confidence</small></td>"
        f"<td><b>{escape(f['title'])}</b><br><small>{escape(f['path'])}:{f['line']} &middot; "
        f"{escape(f['rule_id'])} &middot; ID {escape(f['fingerprint'])}</small><br>"
        f"<code>{escape(f['evidence'])}</code></td>"
        f"<td>{escape(f['why'])}<br><b>Fix:</b> {escape(f['remediation'])}</td></tr>"
        for f in rec["findings"])
    inv = rec["inventory"]
    body = (
        "<p class='note'>Pattern matches from a small rule set. No finding here is proven "
        "exploitable, and an empty list would not mean the project is safe.</p>"
        f"<h2>Findings ({len(rec['findings'])})</h2><table><tr><th>Severity</th><th>What and "
        f"where</th><th>Why and how to fix</th></tr>{rows}</table>"
        "<h2>Inventory</h2>"
        + _list([f"Files read: {inv['files_read']}",
                 "Languages: " + ", ".join(f"{k} ({v})" for k, v in inv["languages"].items()),
                 "Manifests: " + (", ".join(inv["manifests"]) or "none"),
                 "CI workflows: " + (", ".join(inv["ci_workflows"]) or "none")])
        + "<h2>Not looked at</h2>"
        + _list([f"{s['path']}: {s['reason']}" for s in rec["skipped"] + rec["parse_failures"]])
        + "<h2>Not tested by this tool</h2>" + _list(rec["not_covered"])
        + "<h2>Evidence</h2>"
        + _list([f"Project unchanged during scan: {rec['target_unchanged']}",
                 f"Project manifest SHA-256: {rec['project_manifest_sha256']}",
                 f"Record SHA-256: {rec['record_sha256']}"]))
    path.write_text(_page("Kelinix scan", body), encoding="utf-8")


def write_review_html(path: Path, rec: dict, diff_text: str) -> None:
    decision, facts, check = rec["decision"], rec["facts"], rec["verification"]
    label = {"blocked": "Blocked by policy",
             "eligible_for_human_review": "Ready for a person to review (not approved)"}
    shown = "".join(c if c.isprintable() or c in "\n\t" else "?" for c in diff_text[:20000])
    body = (
        f"<p class='note'><b>{label[decision['outcome']]}</b><br>Goal: {escape(rec['goal'])}</p>"
        "<h2>Blocking reasons</h2>" + _list(decision["blocking_reasons"])
        + "<h2>Notes for the reviewer</h2>" + _list(decision["reviewer_notes"])
        + "<h2>Findings no longer detected after the change</h2>"
        + _list([f"{f['rule_id']} at {f['path']}:{f['line']}" for f in facts["resolved"]])
        + "<h2>How it was checked</h2>" + _list([check["method"]])
        + "<h2>Not checked</h2>" + _list(check["not_checked"])
        + f"<h2>Change</h2><pre>{escape(shown)}</pre>"
        + "<h2>Evidence</h2>"
        + _list([f"Diff SHA-256: {rec['diff_sha256']}",
                 f"Project manifest SHA-256: {rec['project_manifest_sha256']}"]))
    path.write_text(_page("Kelinix change review", body), encoding="utf-8")
