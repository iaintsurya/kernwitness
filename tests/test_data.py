import io

import pytest

from kernwitness import data

COMMIT = "083775310ce4fa21fa80f82b852f85de05f30329"
DYADS = [["5.10", "aaa", "6.1", COMMIT]]
PATCH = f"From {COMMIT} Mon Sep 17 00:00:00 2001\nSubject: fix\n\ndiff --git a/x.c b/x.c\n"
BOT_CHECK = "<!doctype html><title>Making sure you're not a bot!</title>"


@pytest.fixture
def serve(tmp_path, monkeypatch):
    """Point the cache at an empty folder and answer downloads with the given bodies, in order."""
    monkeypatch.setattr(data, "CACHE", tmp_path)

    def answers(*bodies):
        left = [b if isinstance(b, bytes) else b.encode() for b in bodies]
        monkeypatch.setattr(data, "_open", lambda url: io.BytesIO(left.pop(0)))

    return answers


@pytest.mark.parametrize("page", [BOT_CHECK, "", PATCH.replace(COMMIT, "f" * 40)])
def test_only_the_requested_patch_is_cached(serve, page):
    serve(page, PATCH)
    with pytest.raises(ValueError):
        data.patch(DYADS)
    assert data.patch(DYADS) == PATCH
    assert data.patch(DYADS) == PATCH  # from the cache: there is no third answer


def test_bot_check_page_already_in_the_cache_is_replaced(serve):
    data._cached(f"patch-{COMMIT}", lambda: BOT_CHECK)
    serve(PATCH)
    assert data.patch(DYADS) == PATCH
    assert data.patch(DYADS) == PATCH
