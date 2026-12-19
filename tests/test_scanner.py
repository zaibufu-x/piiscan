import json
import os
import subprocess

from piiscan import baseline as baseline_mod
from piiscan.scanner import _display_path, scan, filter_by_confidence, write_result_baseline
from piiscan.validators import id_card_check_char


def make_id(seq: int = 1) -> str:
    body = f"11010119900307{seq:03d}"
    return body + id_card_check_char(body)


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_scan_basic_and_gitignore(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    proj = tmp_path / "proj"
    write(proj / "src" / "app.py", 'phone = "13958173642"\nid_card = "110101199003071233"\n')
    write(proj / "tests" / "test_app.py", 'mobile = "13800138000"\n')
    write(proj / "README.md", r"示例路径：C:\Users\王小明\Desktop\demo" + "\n")
    write(proj / "build" / "out.py", 'phone = "13958173642"\n')
    write(proj / ".gitignore", "build/\n*.log\n")
    write(proj / "debug.log", 'phone = "13958173642"\n')

    result = scan([str(proj)])
    # build/ 属于内置忽略目录，*.log 由 .gitignore 忽略
    assert result.files_scanned == 4
    assert result.ignored == 1

    by_file = {}
    for f in result.findings:
        by_file.setdefault(f.file, []).append(f)

    src = {f.type: f for f in by_file["proj/src/app.py"]}
    assert src["phone"].confidence == "high"
    assert src["id_card"].confidence == "high"

    test_findings = by_file.get("proj/tests/test_app.py", [])
    assert any(f.type == "phone" and f.confidence == "low" for f in test_findings)

    readme = by_file.get("proj/README.md", [])
    assert any(f.type == "metadata" and f.confidence == "medium" for f in readme)

    filter_by_confidence(result, "medium")
    assert result.hidden_by_confidence >= 1
    assert all(f.confidence != "low" for f in result.findings)


def test_cluster_detection_in_tests(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    proj = tmp_path / "proj"
    lines = [f'id_{i} = "{make_id(i)}"' for i in range(1, 6)]
    write(proj / "tests" / "fixtures" / "users.py", "\n".join(lines) + "\n")

    result = scan([str(proj)])
    ids = [f for f in result.findings if f.type == "id_card"]
    assert len(ids) == 5
    assert all(f.confidence == "high" for f in ids)
    assert all("同文件聚集" in f.reason for f in ids)


def test_baseline_round_trip(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    proj = tmp_path / "proj"
    write(proj / "src" / "cfg.py", 'phone = "13958173642"\n')

    first = scan([str(proj)])
    assert len(first.findings) == 1

    baseline_file = tmp_path / "base.json"
    count = write_result_baseline(first, str(baseline_file))
    assert count == 1
    text = baseline_file.read_text(encoding="utf-8")
    data = json.loads(text)
    assert data["salt"]
    assert "13958173642" not in text

    fps, salt = baseline_mod.load_baseline(baseline_file)
    second = scan([str(proj)], baseline_fingerprints=fps, baseline_salt=salt)
    assert second.findings == []
    assert second.baselined == 1

    write(proj / "src" / "new.py", 'phone = "13958173642"\n')
    third = scan([str(proj)], baseline_fingerprints=fps, baseline_salt=salt)
    assert third.baselined == 1
    assert len(third.findings) == 1
    assert third.findings[0].file == "proj/src/new.py"


def test_scan_staged(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    subprocess.run(["git", "init", "-q"], check=True, cwd=tmp_path)
    subprocess.run(["git", "config", "user.email", "dev@example.com"], check=True, cwd=tmp_path)
    subprocess.run(["git", "config", "user.name", "dev"], check=True, cwd=tmp_path)
    write(tmp_path / "src" / "staged.py", 'phone = "13958173642"\n')
    write(tmp_path / "src" / "unstaged.py", 'phone = "13958173642"\n')
    subprocess.run(["git", "add", "src/staged.py"], check=True, cwd=tmp_path)

    result = scan(["."], staged=True)
    assert {f.file for f in result.findings} == {"src/staged.py"}

    skipped = scan(["."], staged=True, max_bytes=10)
    assert skipped.findings == []
    assert skipped.skipped.get("too_large") == 1


def test_exclude_and_missing_path(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    write(tmp_path / "src" / "app.py", 'phone = "13958173642"\n')
    result = scan(["src"], excludes=["*.py"])
    assert result.findings == []
    assert result.ignored == 1

    try:
        scan(["does-not-exist"])
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("不存在的路径应抛出 FileNotFoundError")


def test_duplicate_paths_are_scanned_once(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    write(tmp_path / "src" / "app.py", 'phone = "13958173642"\n')
    result = scan(["src", "src", "src/app.py"])
    assert result.files_scanned == 1
    assert len(result.findings) == 1


def test_line_numbers_ignore_form_feed(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    write(tmp_path / "a.py", 'x = 1\n\x0cphone = "13958173642"\n')
    result = scan(["a.py"])
    assert [f.line for f in result.findings] == [2]


def test_exclude_uses_display_path_for_dirs_and_files(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    write(tmp_path / "demo" / "src" / "a.py", 'phone = "13958173642"\n')
    dir_result = scan(["demo"], excludes=["demo/src/*"])
    file_result = scan(["demo/src/a.py"], excludes=["demo/src/*"])
    assert dir_result.findings == [] and dir_result.ignored == 1
    assert file_result.findings == [] and file_result.ignored == 1


def test_display_path_cross_drive_falls_back_to_absolute():
    if os.name != "nt":
        return
    assert _display_path(r"D:\game\project\src\a.py", r"C:\Users\tester") == (
        "D:/game/project/src/a.py"
    )


def test_write_baseline_merges_loaded_baseline(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    proj = tmp_path / "proj"
    write(proj / "a.py", 'phone = "13958173642"\n')
    baseline_file = tmp_path / "base.json"

    first = scan([str(proj)])
    write_result_baseline(first, str(baseline_file))
    fps, salt = baseline_mod.load_baseline(baseline_file)

    write(proj / "b.py", 'phone = "13958173643"\n')
    second = scan([str(proj)], baseline_fingerprints=fps, baseline_salt=salt)
    assert second.baselined == 1
    assert len(second.findings) == 1

    count = write_result_baseline(
        second,
        str(baseline_file),
        existing_fingerprints=fps,
        salt=salt,
        clear_findings=False,
    )
    assert count == 2
    assert len(second.findings) == 1  # clear_findings=False：保留当前列表

    fps2, salt2 = baseline_mod.load_baseline(baseline_file)
    assert salt2 == salt
    third = scan([str(proj)], baseline_fingerprints=fps2, baseline_salt=salt2)
    assert third.findings == []
    assert third.baselined == 2


def test_scan_staged_respects_base_dir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    subprocess.run(["git", "init", "-q"], check=True, cwd=tmp_path)
    subprocess.run(["git", "config", "user.email", "dev@example.com"], check=True, cwd=tmp_path)
    subprocess.run(["git", "config", "user.name", "dev"], check=True, cwd=tmp_path)
    write(tmp_path / "root.py", 'phone = "13958173642"\n')
    write(tmp_path / "sub" / "child.py", 'phone = "13958173643"\n')
    subprocess.run(["git", "add", "root.py", "sub/child.py"], check=True, cwd=tmp_path)

    result = scan(["."], staged=True, base_dir=str(tmp_path / "sub"))
    assert {f.file for f in result.findings} == {"child.py"}
