"""The scan pipeline: filters, ranking, then agents on the top of the list."""

from collections import Counter
from pathlib import Path

from . import agents, data, filters, witness
from .exposure import cvss_field, exposures
from .llm import LLM, NoModel, QuotaExhausted
from .retrieve import Index, chunk_docs

STATES = {
    filters.NOT_BUILT: "Code not compiled into this kernel",
    filters.NOT_LOADED: "In a module that is not loaded right now",
    filters.UNKNOWN: "Could not tell if the code is built in",
    filters.BUILTIN: "Built into the kernel",
    filters.LOADED: "In a loaded module",
}


def open_to_all(cvss):
    return bool(cvss) and cvss_field(cvss, "AV") == "N" and cvss_field(cvss, "PR") == "N"


def urgency(row):
    """Order for reading: AI priority first, then routes the VM showed are blocked go last. Stable otherwise."""
    if not row["ai"]:
        return (len(agents.LEVELS), False)
    probe = row["ai"]["probe"]
    return (-agents.LEVELS.index(row["ai"]["priority"]), bool(probe) and probe["verdict"] == "blocked")


def changes(rows, before):
    """CVEs that appeared and disappeared since the previous scan."""
    now, then = {r["id"] for r in rows}, {r["id"] for r in before["rows"]}
    return {"since": before["host"]["release"], "new": sorted(now - then), "gone": sorted(then - now)}


def prober(kernel):
    """Run each probe at most once per scan. A probe that cannot run is reported, not fatal."""
    done = {}

    def probe(probe_id):
        if probe_id not in done:
            try:
                done[probe_id] = witness.run_probe(probe_id, kernel)
            except Exception as error:
                done[probe_id] = {"probe": probe_id, "meaning": witness.PROBES[probe_id][0],
                                  "verdict": "inconclusive", "evidence": [f"probe did not run: {error}"[:300]]}
        return done[probe_id]

    return probe


def run(top=40, use_ai=True, kernel=None, say=print):
    host = filters.read_host()
    say(f"Kernel {host.release}. Loading public CVE data (first run downloads about 200 MB)...")
    cves, source, kev, epss = data.load(".".join(map(str, host.version)))
    build = filters.Build(source["makefiles"], host.config, host.arch)

    rows, funnel = [], Counter()
    for cve_id, cve in cves.items():
        state, modules = filters.classify(cve, host, build)
        funnel[state] += 1
        if state != filters.OUT_OF_RANGE:
            rows.append({"id": cve_id, "title": cve["title"], "state": state, "files": cve["files"],
                         "modules": sorted(modules), "score": cve["score"], "cvss": cve["cvss"],
                         "epss": epss.get(cve_id, 0), "kev": cve_id in kev, "ai": None})
    say(f"{len(cves)} CVEs published, {len(rows)} in this version's range, {funnel[filters.NOT_BUILT]} not compiled in.")

    open_rows = [r for r in rows if r["state"] != filters.NOT_BUILT]
    say("Ranking them by their text (can take 10 minutes or more the first time)...")
    exposure = exposures(cves, [r["id"] for r in open_rows])
    for row in open_rows:
        row["exposure"] = round(exposure.get(row["id"], 0.5), 2)
    open_rows.sort(key=lambda r: (*filters.rank_key(r["state"], r["kev"], r["epss"], r["exposure"]), r["id"]))

    ai_note = "AI review was turned off."
    if use_ai:
        ai_note = investigate(open_rows[:top], cves, source, build, kernel or default_kernel(host), say)
        open_rows[:top] = sorted(open_rows[:top], key=urgency)
    return {
        "host": {"release": host.release, "arch": host.arch},
        "published": len(cves),
        "funnel": {STATES[s]: funnel[s] for s in STATES},
        "ai_note": ai_note,
        "rows": open_rows,
        "not_built": sorted(r["id"] for r in rows if r["state"] == filters.NOT_BUILT),
    }


def default_kernel(host):
    return Path(f"/usr/lib/modules/{host.release}/vmlinuz")


def investigate(rows, cves, source, build, kernel, say):
    try:
        llm = LLM(data.CACHE / "llm", log=data.CACHE / "trace.jsonl")
    except NoModel as error:
        return f"No AI review: {error}."
    index = Index(chunk_docs(source["docs"]))
    graph = agents.build_graph(llm, prober(kernel))
    done = 0
    for number, row in enumerate(rows, 1):
        cve = cves[row["id"]]
        try:
            patch = data.patch(cve["dyads"])
        except (OSError, ValueError) as error:
            say(f"{row['id']}: patch unavailable ({error})")
            patch = ""
        options = {o: source["kconfig"].get(o, "") for f in cve["files"] for o in sorted(build.options(f))}
        sources = agents.make_sources(cve, patch, options, index)
        try:
            row["ai"] = graph.invoke({"sources": sources, "in_kev": row["kev"],
                                       "open_to_all": open_to_all(row["cvss"])})["result"]
        except NoModel as error:
            return f"AI review covered {done} CVEs, then stopped: {error}. Set GROQ_API_KEY (or LLM_API_KEY) to review the rest."
        except QuotaExhausted as error:
            return f"AI review covered {done} of {len(rows)} CVEs, then stopped: {error}. Run the scan again to continue."
        except Exception as error:
            say(f"{row['id']}: AI review failed ({type(error).__name__}: {error})"[:300])
            continue
        done += 1
        say(f"[{number}/{len(rows)}] {row['id']}: {row['ai']['priority']}")
    return f"AI review covered {done} of the top {len(rows)} CVEs."
