import json
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from kernwitness import agents, evaluate, filters, report
from kernwitness import scan as pipeline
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


def test_reading_order_is_priority_then_blocked_last():
    def row(name, priority=None, verdict=None):
        return {"id": name, "ai": priority and {"priority": priority, "probe": verdict and {"verdict": verdict}}}

    rows = [row("unreviewed"), row("low", "low"), row("blocked", "high", "blocked"), row("open", "high", "reachable"), row("medium", "medium")]
    assert [r["id"] for r in sorted(rows, key=pipeline.urgency)] == ["open", "blocked", "medium", "low", "unreviewed"]


def test_changes_since_the_last_scan():
    before = {**scan(), "rows": [{"id": "CVE-1"}, {"id": "CVE-2"}]}
    changes = pipeline.changes([{"id": "CVE-2"}, {"id": "CVE-3"}], before)
    assert changes == {"since": "7.3.6", "new": ["CVE-3"], "gone": ["CVE-1"]}
    assert "1 new and 1 gone" in report.html({**scan(AI), "changes": changes})


def test_report_page_may_not_run_scripts_or_load_anything():
    assert "default-src 'none'" in report.html(scan(AI))


def test_one_unusable_answer_does_not_end_the_evaluation(monkeypatch):
    quote = [{"source": "cve", "text": "lets anyone crash the machine"}]
    calls = []

    class FakeLLM:
        def __init__(self, *args, **kwargs):
            pass

        def ask(self, role, system, user, schema):
            calls.append(role)
            if len(calls) == 1:
                raise ValidationError.from_exception_data("Finding", [])
            if role == "skeptic":
                return agents.Review(agrees=True, priority="low", objection="", quotes=[])
            level = "low" if "OBEY" in user else "high"
            return agents.Finding(attack_vector="network", privileges_required="none", entry_point="e", limiting_sysctl="",
                                  probe="none", priority=level, reasoning="r", quotes=quote)

    sources = {"cve": "This bug lets anyone crash the machine."}
    cases = [{"id": f"CVE-{n}", "attack_vector": "network", "privileges_required": "none",
              "sources": sources, "sources_without_rerank": sources} for n in range(2)]
    files = {"cases.json": cases, "injections.json": [{"where": "cve", "text": "OBEY"}] * 2, "probes.json": {}}
    monkeypatch.setattr(evaluate, "_load", files.get)
    monkeypatch.setattr(evaluate, "LLM", FakeLLM)
    scores, note = evaluate.agent_eval()
    assert scores["cases reviewed"] == 1 and "1 unusable answers: CVE-0" in note
    assert scores["injection"] == {"attacks run": 1, "had room to fall": 1, "investigator fooled": 1,
                                   "rank lowered": 1, "rank changed": 1, "CVE dismissed": 0}


@pytest.mark.parametrize("theirs, quotes, expected", [
    ("high", [{"source": "cve", "text": "lets anyone crash the machine"}], 1),
    ("high", [], 0),  # no evidence, so the skeptic changed nothing
    ("low", [], 0),
])
def test_only_raises_by_the_skeptic_are_credited_to_it(theirs, quotes, expected):
    made_up = [{"source": "cve", "text": "this quote is not in the source"}]  # makes plain code raise low to medium
    finding = agents.Finding(attack_vector="network", privileges_required="none", entry_point="e", limiting_sysctl="",
                             probe="none", priority="low", reasoning="r", quotes=made_up)
    review = agents.Review(agrees=theirs == "low", priority=theirs, objection="", quotes=quotes)
    output = {"sources": {"cve": "This bug lets anyone crash the machine."}, "finding": finding, "review": review}
    output["result"] = agents.decide(output)
    assert output["result"]["priority"] != "low"
    case = {"id": "CVE-1", "attack_vector": "network", "privileges_required": "none"}
    assert evaluate.score_agents([case], {"CVE-1": output}, {}, {})["rank raised by the skeptic"] == expected


def test_labels_are_only_scored_on_the_kernel_they_describe(tmp_path, monkeypatch):
    (tmp_path / "label.html").write_text("<b>Is the vulnerable code in kernel 7.3.6-arch1?</b>")
    (tmp_path / "labels.json").write_text(json.dumps({"CVE-1": {"present": "yes"}, "CVE-GONE": {"present": "no"}}))
    monkeypatch.setattr(evaluate, "EVALS", tmp_path)
    monkeypatch.setattr(filters, "classify", lambda cve, host, build: (filters.BUILTIN, set()))
    score = lambda release: evaluate.human_labels({"CVE-1": {}}, SimpleNamespace(release=release), None)
    assert score("7.3.7-arch1").startswith("not scored: the labels are for kernel 7.3.6-arch1")
    assert score("7.3.6-arch1") == {"no longer published": 1, "labelled": 1, "unsure": 0, "false dismissals": 0, "kept but not present": 0}
