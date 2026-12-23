"""Build one self-contained HTML file from real scan output of the demo projects."""
from __future__ import annotations

import base64
import hashlib
import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .server import STATIC
from .service import RequestError, Service


def _csp_hash(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"


def collect(config: Path, cases: Path) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        service = Service(config, Path(tmp).resolve(), cases)
        if not all(p["demo"] for p in service.projects.values()):
            raise RequestError("The saved demo may only contain projects marked as demo.")
        for project in service.projects.values():
            scan = service.scan({"project": project["id"]})
            # Agent results only. Verdicts, approvals and exports are for a person to make, so
            # the saved demo has none.
            service.run({"project": project["id"]})
            view = next(p for p in scan["projects"] if p["id"] == project["id"])
            for change in project["changes"]:
                service.review({"project": project["id"], "change": change})
            for finding in view["scan"]["record"]["findings"]:
                if finding["auto_proposal_available"] and finding["severity"] == "high":
                    service.propose({"project": project["id"],
                                     "finding": finding["fingerprint"]})
        service.evaluate({})
        for item in (i for reviews in service.reviews.values() for i in reviews):
            item["saved_as"] = None       # the temporary folder is about to disappear
        return {**service.state(), "mode": "snapshot", "created": datetime.now(timezone.utc).strftime("%Y-%m-%d (UTC)")}


def build(config: Path, cases: Path, target: Path) -> None:
    data = json.dumps(collect(config, cases)).replace("<", "\\u003c")
    scripts = [f"window.KELINIX_SNAPSHOT = {data};",
               (STATIC / "content.js").read_text(encoding="utf-8"),
               (STATIC / "app.js").read_text(encoding="utf-8")]
    css = (STATIC / "app.css").read_text(encoding="utf-8")
    if any("</script" in s.lower() for s in scripts):
        raise ValueError("Script text would end the page early.")
    policy = ("default-src 'none'; script-src " + " ".join(map(_csp_hash, scripts))
              + "; style-src " + _csp_hash(css) + "; base-uri 'none'; form-action 'none'")
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    page = page.replace('<meta charset="utf-8">', '<meta charset="utf-8">\n'
                        f'<meta http-equiv="Content-Security-Policy" content="{policy}">')
    page = page.replace('<link rel="stylesheet" href="/app.css">', f"<style>{css}</style>")
    page = page.replace('<script src="/content.js"></script>\n<script src="/app.js"></script>',
                        "\n".join(f"<script>{s}</script>" for s in scripts))
    if 'src="' in page.split("<script>")[0] or 'href="/' in page.split("<script>")[0]:
        raise ValueError("A page part was not embedded.")
    target.write_text(page, encoding="utf-8", newline="\n")
