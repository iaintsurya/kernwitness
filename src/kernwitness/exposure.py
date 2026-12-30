"""Predict attack vector and required privileges for CVEs whose record has no CVSS vector yet.

Nearest-neighbour vote over embeddings of the CVEs that do have one.
"""

import re

import numpy as np

from .retrieve import embed

BOILERPLATE = "In the Linux kernel, the following vulnerability has been resolved:"
NEIGHBOURS = 15
WEIGHT = {"N": 1.0, "A": 0.6, "L": 0.3, "P": 0.0}


def cvss_field(vector, name):
    match = re.search(rf"/{name}:(\w)", vector or "")
    return match[1] if match else None


def text_of(cve):
    return cve["description"].removeprefix(BOILERPLATE).strip()[:500] or "no description"


def vote(train, labels, queries, k=NEIGHBOURS):
    """[{label: share}] for each query row."""
    labels = np.array(labels)
    results = []
    for row in queries @ train.T:
        nearest = np.argpartition(-row, min(k, len(row) - 1))[:k]
        weights = np.clip(row[nearest], 0, None)
        total = weights.sum() or 1.0
        results.append({str(l): float(weights[labels[nearest] == l].sum() / total) for l in set(labels[nearest])})
    return results


def score(shares):
    return sum(WEIGHT.get(label, 0) * share for label, share in shares.items())


def exposures(cves, wanted):
    """{id: 0..1}. Uses the published vector when there is one, otherwise the prediction."""
    known = sorted(i for i, c in cves.items() if c["cvss"])
    result = {i: WEIGHT.get(cvss_field(cves[i]["cvss"], "AV"), 0) for i in wanted if cves[i]["cvss"]}
    missing = sorted(i for i in wanted if not cves[i]["cvss"])
    if missing and known:
        train = embed([text_of(cves[i]) for i in known])
        shares = vote(train, [cvss_field(cves[i]["cvss"], "AV") for i in known], embed([text_of(cves[i]) for i in missing]))
        result.update({i: score(s) for i, s in zip(missing, shares)})
    return result
