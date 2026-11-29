from id_bridge.userinfo import append_claims


def test_claim_from_metadata():
    payload = {"user_metadata": [{"key": "other", "value": "eA=="}, {"key": "telegram_id", "value": "MTExMTExMTEx"}]}
    assert append_claims(payload) == {"append_claims": [{"key": "telegram_id", "value": "111111111"}]}


def test_no_metadata_no_claim():
    assert append_claims({"user": {"id": "1"}}) == {"append_claims": []}
    assert append_claims({"user_metadata": None}) == {"append_claims": []}


def test_camel_case_key_accepted():
    payload = {"userMetadata": [{"key": "telegram_id", "value": "MjIy"}]}
    assert append_claims(payload) == {"append_claims": [{"key": "telegram_id", "value": "222"}]}


def test_bad_base64_no_claim():
    assert append_claims({"user_metadata": [{"key": "telegram_id", "value": "%%%"}]}) == {"append_claims": []}


def test_non_digit_value_no_claim():
    # "abc" in base64: a value that decodes but is not a Telegram id
    assert append_claims({"user_metadata": [{"key": "telegram_id", "value": "YWJj"}]}) == {"append_claims": []}


def b64(text: str) -> str:
    import base64

    return base64.b64encode(text.encode()).decode()


def test_discord_id_and_merged_subs():
    payload = {
        "user_metadata": [
            {"key": "telegram_id", "value": b64("111")},
            {"key": "discord_id", "value": b64("80351110224678912")},
            {"key": "merged_subs", "value": b64('["401736126273945605"]')},
        ]
    }
    assert append_claims(payload) == {
        "append_claims": [
            {"key": "telegram_id", "value": "111"},
            {"key": "discord_id", "value": "80351110224678912"},
            {"key": "merged_subs", "value": ["401736126273945605"]},
        ]
    }


def test_bad_merged_subs_ignored():
    for value in ("not json", '{"a": 1}', "[]"):
        assert append_claims({"user_metadata": [{"key": "merged_subs", "value": b64(value)}]}) == {"append_claims": []}
