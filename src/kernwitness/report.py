"""Write the scan result as one HTML page and as OpenVEX."""

import json
from datetime import UTC, datetime
from html import escape
from pathlib import Path

from .filters import BUILTIN, LOADED, NOT_LOADED

WHERE = {BUILTIN: "Built in", LOADED: "Loaded module", NOT_LOADED: "Module, not loaded"}
CSS = (Path(__file__).parent / "report.css").read_text()


def openvex(scan, now=None):
    """Only code that is provably absent is not_affected. Everything else stays under_investigation."""
    now = now or datetime.now(UTC).isoformat(timespec="seconds")
    product = [{"@id": f"pkg:generic/linux@{scan['host']['release']}"}]
    statements = [
        {"vulnerability": {"name": i}, "products": product, "status": "not_affected",
         "justification": "vulnerable_code_not_present"} for i in scan["not_built"]
    ] + [
        {"vulnerability": {"name": r["id"]}, "products": product, "status": "under_investigation",
         **({"status_notes": f"AI-assisted priority: {r['ai']['priority']}. {r['ai']['reasoning']}"} if r["ai"] else {})}
        for r in scan["rows"]
    ]
    return {"@context": "https://openvex.dev/ns/v0.2.0", "@id": f"urn:kernwitness:{scan['host']['release']}:{now}",
            "author": "kernwitness", "timestamp": now, "version": 1, "statements": statements}


def _list(items):
    return "<ul>" + "".join(f"<li>{i}</li>" for i in items) + "</ul>"


def _quote(quote):
    return f"<blockquote>{escape(quote['text'])}<cite>{escape(quote['source'])}</cite></blockquote>"


def _evidence(row):
    ai = row["ai"]
    facts = [f"File: <code>{escape(f)}</code>" for f in row["files"][:4]]
    if row["modules"]:
        facts.append(f"Module: <code>{escape(', '.join(row['modules']))}</code>")
    facts.append(f"Chance of exploitation in 30 days (EPSS): {row['epss']:.2%}")
    if row["cvss"]:
        facts.append(f"CVSS {row['score']}: <code>{escape(row['cvss'])}</code>")
    parts = [_list(facts)]
    if ai:
        parts.append(f"<h4>Who can reach it</h4><p>{escape(ai['reasoning'])}</p>")
        parts.append(_list([f"Entry point: {escape(ai['entry_point'])}",
                            f"Attack from: {ai['attack_vector']}, privileges needed: {ai['privileges_required']}"]
                           + ([f"Setting on this machine: <code>{escape(ai['sysctl'])}</code>"] if ai["sysctl"] else [])))
        parts += [_quote(q) for q in ai["quotes"]]
        if ai["probe"]:
            p = ai["probe"]
            parts.append(f"<h4>VM check: {escape(p['verdict'])}</h4><p>Tested whether {escape(p['meaning'])}.</p>"
                         f"<pre>{escape(chr(10).join(p['evidence']))}</pre>")
        if ai["objection"]:
            parts.append(f"<h4>Second opinion</h4><p>{escape(ai['objection'])}</p>" + "".join(_quote(q) for q in ai["counter_quotes"]))
        if ai["notes"]:
            parts.append(f"<p class=flag>Check by hand: {escape('; '.join(ai['notes']))}.</p>")
    parts.append(f'<p><a href="https://www.cve.org/CVERecord?id={row["id"]}">CVE record</a></p>')
    return "".join(parts)


def _where(row):
    probe = row["ai"] and row["ai"]["probe"]
    checked = f", {probe['verdict']} in VM" if probe and probe["verdict"] != "inconclusive" else ""
    return WHERE.get(row["state"], "Unknown") + checked


def _changes(changes):
    if not changes:
        return ""
    return (f"<h2>Since the last scan</h2><p>{len(changes['new']):,} new and {len(changes['gone']):,} gone "
            f"(last scan: {escape(changes['since'])}).</p>"
            + "".join(f"<details class=rest><summary>{name}</summary><p class=ids>{escape(' '.join(changes[key]))}</p></details>"
                      for key, name in (("new", "New CVEs"), ("gone", "Gone: fixed, updated or withdrawn")) if changes[key]))


def _row(row):
    priority = row["ai"]["priority"] if row["ai"] else "unreviewed"
    title = escape(row["title"] or "No title")
    return (f'<details class="cve {priority}"><summary><b>{row["id"]}</b><span class=title>{title}</span>'
            f'<span class=where>{_where(row)}</span>'
            f"<span class=priority>{'Exploited, ' if row['kev'] else ''}{priority}</span></summary>"
            f"<div class=body>{_evidence(row)}</div></details>")


def html(scan, top=40, now=None):
    now = now or datetime.now(UTC)
    rows, rest = scan["rows"][:top], scan["rows"][top:]
    in_range = sum(scan["funnel"].values())
    steps = [("Published kernel CVEs", scan["published"]), (f"In range for {scan['host']['release']}", in_range)]
    funnel = "".join(f"<tr><th scope=row>{escape(n)}<td>{v:,}" for n, v in [*steps, *scan["funnel"].items()])
    tail = "".join(f"<tr><td>{r['id']}<td>{escape(r['title'])}<td>{WHERE.get(r['state'], 'Unknown')}" for r in rest)
    return f"""<!doctype html>
<html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<meta http-equiv=Content-Security-Policy content="default-src 'none'; style-src 'unsafe-inline'">
<title>Kernel CVEs on {escape(scan['host']['release'])}</title><style>{CSS}</style>
<main>
<header><h1>{len(scan['rows']):,} kernel CVEs may affect this machine</h1>
<p>Linux {escape(scan['host']['release'])} ({escape(scan['host']['arch'])}), scanned {now:%d %B %Y}. Start with the {len(rows)} below.</p></header>
<table class=funnel><caption>How the list was narrowed</caption>{funnel}</table>
{_changes(scan.get('changes'))}
<h2>Look at these first</h2>
<p>{escape(scan['ai_note'])} Select a CVE to see its evidence.</p>
{''.join(map(_row, rows))}
<h2>Everything else</h2>
<details class=rest><summary>{len(rest):,} lower-ranked CVEs</summary>
<div class=scroll><table><thead><tr><th>CVE<th>Title<th>Code</thead>{tail}</table></div></details>
<details class=rest><summary>{len(scan['not_built']):,} CVEs ruled out because the code is not compiled in</summary>
<p class=ids>{' '.join(scan['not_built'])}</p></details>
<footer><h2>What this cannot tell you</h2>
<p>A listed CVE is not proof that you can be attacked. A module that is not loaded can still be loaded on demand.
VM checks test the kernel, not this machine's hardware or settings. Fixes your distro added on its own are not detected.</p></footer>
</main></html>"""


def write(scan, out, top):
    out.mkdir(mode=0o700, parents=True, exist_ok=True)  # the report lists this machine's weak spots
    (out / "report.html").write_text(html(scan, top))
    (out / "openvex.json").write_text(json.dumps(openvex(scan), indent=1))
    (out / "scan.json").write_text(json.dumps(scan))
