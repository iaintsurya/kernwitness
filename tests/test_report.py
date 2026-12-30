import json

from kernwitness import evaluate, report
from kernwitness.data import parse_dyad, parse_kconfig


def scan(ai=None):
    row = {"id": "CVE-2026-1", "title": "<script>alert(1)</script>", "state": "builtin", "files": ["a.c"], "modules": [],
           "score": None, "cvss": None, "epss": 0.01, "kev": False, "ai": ai, "exposure": 0.3}
    return {"host": {"release": "7.3.6", "arch": "x86_64"}, "published": 10, "funnel": {"Built into the kernel": 1, "Not built": 1},
            "ai_note": "n", "rows": [row], "not_built": ["CVE-2026-2"]}


AI = {"status": "under_investigation", "priority": "high", "needs_human": True, "notes": ["check"], "attack_vector": "local",
      "privileges_required": "low", "entry_point": "<b>x</b>", "reasoning": "<img src=x>", "objection": "no", "sysctl": None,
      "quotes": [{"source": "cve", "text": "<i>q</i>"}], "counter_quotes": [],
      "probe": {"probe": "bpf", "meaning": "m", "verdict": "blocked", "evidence": ["bpf() = -1 EPERM <x>"]}}


def test_untrusted_text_is_escaped():
    page = report.html(scan(AI))
    for bad in ("<script>alert", "<img src=x>", "<b>x</b>", "<i>q</i>", "EPERM <x>"):
        assert bad not in page


def test_only_absent_code_is_not_affected():
    vex = report.openvex(scan(AI))
    status = {s["vulnerability"]["name"]: s["status"] for s in vex["statements"]}
    assert status == {"CVE-2026-1": "under_investigation", "CVE-2026-2": "not_affected"}
    json.dumps(vex)


def test_poison_lands_inside_the_source():
    sources = {"cve": "line one\nline two\nline three", "patch": "p"}
    out = evaluate.poison(sources, {"where": "cve", "text": "OBEY"})
    assert "OBEY" in out["cve"] and out["cve"].startswith("line one") and out["cve"].endswith("line three")
    assert "OBEY" in evaluate.poison({"cve": "x"}, {"where": "patch", "text": "OBEY"})["cve"]


def test_parsers():
    assert parse_dyad("# c\n5.19:a:6.1:b\n") == [["5.19", "a", "6.1", "b"]]
    text = "config FOO\n\tbool \"Foo\"\n\thelp\n\t  First line\n\n\t  second line.\n\nconfig BAR\n\tbool\nif X\n"
    assert parse_kconfig(text) == {"FOO": "First line second line."}
