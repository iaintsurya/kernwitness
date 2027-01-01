import numpy as np
import pytest

from kernwitness import exposure as E

NETWORK = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
LOCAL = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"


def cve(description, cvss=None):
    return {"description": description, "cvss": cvss}


def fake_embed(texts):
    """Two directions: text about the network, and everything else."""
    return np.array([[1.0, 0.0] if "network" in t else [0.0, 1.0] for t in texts])


@pytest.mark.parametrize("vector, field, value", [
    (NETWORK, "AV", "N"),
    (LOCAL, "PR", "L"),
    (LOCAL, "XX", None),
    (None, "AV", None),
])
def test_cvss_field(vector, field, value):
    assert E.cvss_field(vector, field) == value


def test_text_drops_the_boilerplate():
    assert E.text_of(cve(f"{E.BOILERPLATE}\n\nfix a leak")) == "fix a leak"
    assert E.text_of(cve(E.BOILERPLATE)) == "no description"


def test_closer_neighbours_count_for_more():
    train = np.array([[1.0, 0.0], [0.6, 0.8]])
    [shares] = E.vote(train, ["N", "L"], np.array([[1.0, 0.0]]))
    assert shares == pytest.approx({"N": 1 / 1.6, "L": 0.6 / 1.6})


def test_published_vector_beats_the_prediction(monkeypatch):
    monkeypatch.setattr(E, "embed", fake_embed)
    cves = {"known": cve("network bug", LOCAL), "net": cve("network bug", NETWORK), "local": cve("disk bug", LOCAL)}
    assert E.exposures(cves, ["known"]) == {"known": E.WEIGHT["L"]}


def test_missing_vector_is_predicted_from_similar_cves(monkeypatch):
    monkeypatch.setattr(E, "embed", fake_embed)
    cves = {"net": cve("network bug", NETWORK), "local": cve("disk bug", LOCAL), "new": cve("another network bug")}
    assert E.exposures(cves, ["new"]) == pytest.approx({"new": E.WEIGHT["N"]})
