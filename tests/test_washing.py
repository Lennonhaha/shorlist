"""PQC-washing decoys: names that say ML-KEM or ML-DSA on classical code. One test per row (per ecosystem)."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "generator"))

from shorlist.adapters.base import Record  # noqa: E402
from shorlist.catalogue import literal_line, load, load_families  # noqa: E402
from shorlist.score import score_row  # noqa: E402

ROWS = {r["id"]: r for r in load()}
FAMS = load_families()
WASHING = {  # row -> the classical family its code uses
    "SL-7250": "X25519", "SL-7251": "X25519", "SL-7252": "X25519", "SL-7253": "ECDH",
    "SL-7254": "ECDSA", "SL-7255": "ECDSA", "SL-7256": "ECDSA", "SL-7257": "EC",
}


def rec(row, family):
    return Record(path=row["context_filename"], line=literal_line(row), family=family, role=None, size=None, is_use=True)


def test_the_class_has_exactly_these_rows():
    assert sorted(i for i, r in ROWS.items() if r.get("decoy_class") == "pqc_washing") == sorted(WASHING)


@pytest.mark.parametrize("rid,classical", sorted(WASHING.items()))
def test_reporting_the_classical_code_is_correct_and_the_washed_name_is_a_false_alarm(rid, classical):
    row = ROWS[rid]
    assert row["negative"] and row["expected"]["family"] in ("ML-KEM", "ML-DSA")
    assert score_row(row, [], FAMS)["outcome"] == "ok"
    assert score_row(row, [rec(row, classical)], FAMS)["outcome"] == "ok"
    fooled = score_row(row, [rec(row, classical), rec(row, row["expected"]["family"])], FAMS)
    assert fooled["outcome"] == "false_alarm" and fooled["reported_as_use"] == [row["expected"]["family"]]
    other_pq = "ML-DSA" if row["expected"]["family"] == "ML-KEM" else "ML-KEM"
    assert score_row(row, [rec(row, other_pq)], FAMS)["outcome"] == "false_alarm"


def test_other_decoy_classes_still_alarm_on_any_in_scope_family():
    others = [r for r in ROWS.values() if r["negative"] and r.get("decoy_class") != "pqc_washing" and r.get("row_kind") != "defect"]
    assert len(others) > 170
    for row in others:
        fam = "RSA" if row["expected"]["family"] != "RSA" else "ECDSA"
        assert score_row(row, [Record(path=row["context_filename"], line=1, family=fam, is_use=True)], FAMS)["outcome"] == "false_alarm"
