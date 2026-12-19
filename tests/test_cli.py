import json
import subprocess
import sys
from pathlib import Path

import pytest

from piiscan.cli import main


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_cli_json_output(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    write(tmp_path / "src" / "app.py", 'phone = "13958173642"\n')

    code = main(["--format", "json", "src"])
    out = capsys.readouterr().out
    data = json.loads(out)
    assert code == 1
    assert data["summary"]["reported"] == 1
    finding = data["findings"][0]
    assert finding["type"] == "phone"
    assert finding["value"] == "139****3642"
    assert "raw" not in finding


def test_cli_confidence_threshold(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    write(tmp_path / "tests" / "test_x.py", 'mobile = "13800138000"\n')

    assert main(["tests"]) == 0
    capsys.readouterr()

    code = main(["--min-confidence", "low", "--format", "json", "tests"])
    data = json.loads(capsys.readouterr().out)
    assert code == 1
    assert data["summary"]["reported"] == 1


def test_cli_write_baseline_and_reuse(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    write(tmp_path / "src" / "app.py", 'phone = "13958173642"\n')

    assert main(["--write-baseline", "base.json", "src"]) == 0
    capsys.readouterr()
    assert Path("base.json").exists()

    code = main(["--baseline", "base.json", "--format", "json", "src"])
    data = json.loads(capsys.readouterr().out)
    assert code == 0
    assert data["summary"]["baselined"] == 1
    assert data["summary"]["reported"] == 0


def test_cli_error_for_missing_path(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    code = main(["nope"])
    assert code == 2
    assert "路径不存在" in capsys.readouterr().err


def test_module_entrypoint_runs():
    root = Path(__file__).resolve().parents[1]
    completed = subprocess.run(
        [sys.executable, "-m", "piiscan", "--version"],
        cwd=root, capture_output=True, text=True,
    )
    assert completed.returncode == 0
    assert "piiscan" in completed.stdout


def test_run_script():
    root = Path(__file__).resolve().parents[1]
    via_run = subprocess.run(
        [sys.executable, "run.py", "--version"],
        cwd=root, capture_output=True, text=True,
    )
    assert via_run.returncode == 0 and "piiscan" in via_run.stdout


def test_cli_write_empty_baseline_reports_written(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    write(tmp_path / "empty.txt", "hello\n")
    code = main(["--write-baseline", "base.json", "empty.txt"])
    out = capsys.readouterr().out
    assert code == 0
    assert "已写入基线" in out
    assert (tmp_path / "base.json").exists()


def test_cli_rejects_non_positive_max_size(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as excinfo:
        main(["--max-size", "0", "."])
    assert excinfo.value.code == 2
    assert "正整数" in capsys.readouterr().err

