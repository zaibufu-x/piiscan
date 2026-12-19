import json

import pytest

from piiscan import baseline as baseline_mod


def test_load_baseline_rejects_unsupported_version(tmp_path):
    path = tmp_path / "base.json"
    path.write_text(
        json.dumps({"version": 99, "salt": "x", "fingerprints": []}), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="版本"):
        baseline_mod.load_baseline(path)


def test_load_baseline_rejects_non_string_fingerprints(tmp_path):
    path = tmp_path / "base.json"
    path.write_text(
        json.dumps({"version": 1, "salt": "x", "fingerprints": ["ok", 123]}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="格式"):
        baseline_mod.load_baseline(path)


def test_save_baseline_sorts_dedupes_and_leaves_no_temp_file(tmp_path):
    target = tmp_path / "base.json"
    count = baseline_mod.save_baseline(target, ["b", "a", "a"], "salt")
    assert count == 2
    data = json.loads(target.read_text(encoding="utf-8"))
    assert data == {"version": 1, "salt": "salt", "fingerprints": ["a", "b"]}
    assert [p.name for p in tmp_path.iterdir()] == ["base.json"]
