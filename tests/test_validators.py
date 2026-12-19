from piiscan.validators import (
    id_card_check_char,
    luhn_ok,
    mask_value,
    normalize_value,
    validate_id_card,
)


def make_id(body17: str) -> str:
    return body17 + id_card_check_char(body17)


def test_id_card_valid():
    assert validate_id_card("110101199003071233") == (True, "校验位通过")


def test_id_card_bad_checksum():
    body = "11010119900307123"
    correct = id_card_check_char(body)
    wrong = "0" if correct != "0" else "1"
    ok, reason = validate_id_card(body + wrong)
    assert not ok
    assert reason == "校验位不匹配"


def test_id_card_bad_region():
    body = "99010119900307123"
    ok, reason = validate_id_card(make_id(body))
    assert not ok
    assert reason == "行政区划码无效"


def test_id_card_bad_date():
    body = "11010119901307123"
    ok, reason = validate_id_card(make_id(body))
    assert not ok
    assert reason == "出生日期无效"


def test_id_card_lowercase_x():
    for seq in range(1000):
        body = f"11010119800101{seq:03d}"
        if id_card_check_char(body) == "X":
            ok, reason = validate_id_card(make_id(body).lower())
            assert ok and reason == "校验位通过"
            break
    else:
        raise AssertionError("未找到校验位为 X 的样本")


def test_luhn():
    assert luhn_ok("6228481937462815")
    assert not luhn_ok("6228481937462816")


def test_mask_value():
    assert mask_value("phone", "13958173642") == "139****3642"
    assert mask_value("id_card", "110101199003071233") == "1101" + "*" * 12 + "33"
    assert mask_value("bank_card", "6228481937462815") == "6228********2815"
    assert mask_value("email", "zhang.san@company.cn") == "z***@company.cn"
    assert mask_value("metadata", r"C:\Users\zhangsan\Desktop") == r"C:\Users\z***\Desktop"
    assert mask_value("metadata", r"C:\Users\Zhang San\Desktop") == r"C:\Users\Z***\Desktop"
    assert mask_value("metadata", "/home/alice/project") == "/home/a***/project"


def test_normalize_value():
    assert normalize_value("phone", "13958173642") == "13958173642"
    assert normalize_value("email", "Zhang.San@Company.CN") == "zhang.san@company.cn"
    assert normalize_value("metadata", r"C:\Users\Zhang\Desktop") == "c:/users/zhang/desktop"
