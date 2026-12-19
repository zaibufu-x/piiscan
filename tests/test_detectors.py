from piiscan.detectors import dedupe_matches, detect_line
from piiscan.models import Match


def of_type(matches, type_):
    return [m for m in matches if m.type == type_]


def test_id_card_detected():
    ms = of_type(detect_line('user_id = "110101199003071233"'), "id_card")
    assert len(ms) == 1
    assert ms[0].confidence == "high"
    assert "校验位通过" in ms[0].reason


def test_invalid_id_not_reported():
    assert not of_type(detect_line('"110101199003071234"'), "id_card")


def test_phone_context_boost():
    with_ctx = of_type(detect_line('phone = "13958173642"'), "phone")[0]
    no_ctx = of_type(detect_line('value = "13958173642"'), "phone")[0]
    assert with_ctx.confidence == "high"
    assert "字段名上下文" in with_ctx.reason
    assert no_ctx.confidence == "medium"


def test_fake_phone_low():
    ms = of_type(detect_line('mobile = "13800138000"'), "phone")
    assert ms and ms[0].fake
    assert ms[0].confidence == "low"


def test_phone_not_matched_inside_long_digits():
    assert not of_type(detect_line('order = "9139581736421234"'), "phone")


def test_phone_and_bank_card_not_matched_inside_alnum():
    assert not of_type(detect_line('hash = "abc13958173642def"'), "phone")
    assert not of_type(detect_line('token = "x6228481937462815y"'), "bank_card")


def test_phone_with_country_code():
    ms = of_type(detect_line('call +86 13958173642 now'), "phone")
    assert len(ms) == 1
    assert ms[0].value == "13958173642"


def test_bank_card_luhn():
    good = of_type(detect_line('card_no = "6228481937462815"'), "bank_card")
    assert good and good[0].confidence == "high"
    bad = of_type(detect_line('card_no = "6228481937462816"'), "bank_card")
    assert not bad


def test_email_hint_not_triggered_by_domain():
    ms = of_type(detect_line('"zhang.san@corp-mail.cn"'), "email")
    assert ms and ms[0].confidence == "high"
    assert "字段名上下文" not in ms[0].reason


def test_email_and_placeholders():
    real = of_type(detect_line('email = "zhang.san@company.cn"'), "email")
    assert real and real[0].confidence == "high"
    fake = of_type(detect_line('email = "test@example.com"'), "email")
    assert fake and fake[0].fake and fake[0].confidence == "low"
    role = of_type(detect_line('email = "noreply@company.cn"'), "email")
    assert not role


def test_metadata_paths():
    generic = of_type(detect_line(r'path = "C:\Users\zhangsan\Desktop\demo.py"'), "metadata")
    assert generic and generic[0].confidence == "low"
    cn_name = of_type(detect_line(r'path = "C:\Users\王小明\Desktop\demo.py"'), "metadata")
    assert cn_name and cn_name[0].confidence == "medium"
    ci = of_type(detect_line("/home/runner/work/repo/src/a.py"), "metadata")
    assert ci and ci[0].confidence == "low"
    dev = of_type(detect_line("/home/chenwei/projects/app.py"), "metadata")
    assert dev and dev[0].confidence == "medium"


def test_metadata_double_backslash():
    ms = of_type(detect_line(r'"C:\\Users\\王小明\\Desktop"'), "metadata")
    assert ms and ms[0].confidence == "medium"


def test_metadata_windows_username_with_space():
    ms = of_type(detect_line(r'path = "C:\Users\Zhang San\Desktop\demo.py"'), "metadata")
    assert ms and "Zhang San" in ms[0].value


def test_dedupe_prefers_id_card():
    a = Match("id_card", "pii", 0, 18, "x" * 18, "high", "")
    b = Match("bank_card", "pii", 0, 18, "x" * 18, "high", "")
    c = Match("phone", "pii", 5, 16, "y" * 11, "medium", "")
    kept = dedupe_matches([b, a, c])
    assert [m.type for m in kept] == ["id_card"]
