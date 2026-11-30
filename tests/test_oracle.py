"""The executable oracle demonstrates every family's label with a concrete witness."""

from __future__ import annotations

import shutil

import pytest

from lwt.oracle import FAMILIES, run_family

pytestmark = pytest.mark.skipif(shutil.which("javac") is None, reason="needs a JDK")


@pytest.mark.parametrize("family", sorted(FAMILIES))
def test_family_label_is_demonstrated(family):
    r = run_family(family)
    assert r.benign_extracted, f"{family}: benign entry was not extracted"
    assert r.observed == r.expected, f"{family}: expected {r.expected}, escaped={r.escaped_entries}"

