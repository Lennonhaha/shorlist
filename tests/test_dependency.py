"""Dependency rows: the manifest line that adds a single-family library. One test per manifest form."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "generator"))

from shorlist.adapters.base import Record  # noqa: E402
from shorlist.catalogue import literal_line, load, load_families  # noqa: E402
from shorlist.score import score_row  # noqa: E402

DEPS = [r for r in load() if r["form_kind"] == "dependency"]
FAMS = load_families()


def test_every_manifest_form_has_rows():
    assert {r["context_filename"] for r in DEPS} == {"requirements.txt", "package.json", "Cargo.toml"}
    assert all(not r["negative"] and r["expected"]["family"] == r["family"] for r in DEPS)


@pytest.mark.parametrize("row", DEPS, ids=[r["id"] for r in DEPS])
def test_the_literal_is_the_declaration_and_a_report_on_it_is_a_hit(row):
    line = row["context_template"].split("\n")[literal_line(row) - 1].strip()
    if row["context_filename"] == "package.json":
        name, ver = json.loads("{" + line + "}").popitem()
        assert json.loads(row["context_template"])["dependencies"] == {name: ver}
    elif row["context_filename"] == "requirements.txt":
        assert line == row["literal"] and "==" in line
    else:
        assert line == row["literal"] and row["context_template"].index("[dependencies]") < row["context_template"].index(line)
    rec = Record(path=row["context_filename"], line=literal_line(row), family=row["family"], is_use=True)
    assert score_row(row, [rec], FAMS)["outcome"] == "hit"
    lineless = Record(path=row["context_filename"], line=None, family=row["family"], is_use=True)
    assert score_row(row, [lineless], FAMS)["outcome"] == "file_only"
