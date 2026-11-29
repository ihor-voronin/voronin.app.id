import copy

from id_bridge.intent import patch_intent
from id_bridge.providers import DISCORD, GOOGLE, TELEGRAM

DOMAIN = "users.id.voronin.app"


def telegram_response(claims: dict | None = None, human_extra: dict | None = None) -> dict:
    """The shape the spike's bridge saw for a Telegram (mock) sign-up, trimmed."""
    raw = {
        "sub": "tg-sub-alice",
        "id": 111111111,
        "name": "Alisa Test",
        "given_name": "Alisa",
        "family_name": "Test",
        "preferred_username": "alice",
        "iss": "https://oauth.telegram.org",
    }
    if claims is not None:
        raw = claims
    human = {
        "username": "alice",
        "profile": {"givenName": "", "familyName": "", "preferredLanguage": "und"},
        "email": {"email": ""},
        "idpLinks": [{"idpId": "1", "userId": "tg-sub-alice", "userName": "alice"}],
    }
    human.update(human_extra or {})
    return {
        "details": {"sequence": "2", "resourceOwner": "9"},
        "idpInformation": {"idpId": "1", "userId": "tg-sub-alice", "rawInformation": raw},
        "addHumanUser": copy.deepcopy(human),
        "createUser": {"organizationId": "9", "human": copy.deepcopy(human)},
        "somethingNew": {"kept": True},
    }


def humans(response: dict) -> list[dict]:
    return [response["addHumanUser"], response["createUser"]["human"]]


def test_telegram_user_gets_service_email():
    patched = patch_intent(telegram_response(), email_domain=DOMAIN, provider=TELEGRAM)
    for human in humans(patched):
        assert human["email"] == {"email": "tg111111111@users.id.voronin.app", "isVerified": True}


def test_telegram_id_metadata_base64_once():
    old = {"metadata": [{"key": "telegram_id", "value": "b2xk"}, {"key": "other", "value": "eA=="}]}
    patched = patch_intent(telegram_response(human_extra=old), email_domain=DOMAIN, provider=TELEGRAM)
    for human in humans(patched):
        assert [m for m in human["metadata"] if m["key"] == "telegram_id"] == [
            {"key": "telegram_id", "value": "MTExMTExMTEx"}
        ]
        assert {"key": "other", "value": "eA=="} in human["metadata"]


def test_string_telegram_id_accepted():
    claims = {"sub": "x", "id": "222", "name": "Bob"}
    patched = patch_intent(telegram_response(claims), email_domain=DOMAIN, provider=TELEGRAM)
    assert patched["createUser"]["human"]["email"]["email"] == "tg222@users.id.voronin.app"


def test_existing_email_kept_and_no_telegram_metadata_for_google():
    google_claims = {"sub": "1098", "email": "a@gmail.com", "email_verified": True, "name": "A"}
    response = telegram_response(google_claims, human_extra={"email": {"email": "a@gmail.com", "isVerified": True}})
    assert patch_intent(response, email_domain=DOMAIN, provider=GOOGLE) == response


def test_provider_decides_not_the_claims():
    # Discord sends a numeric `id` too: from Google's IdP or an unknown one nothing is touched.
    response = telegram_response()
    assert patch_intent(response, email_domain=DOMAIN, provider=GOOGLE) == response
    assert patch_intent(response, email_domain=DOMAIN, provider=None) == response


def discord_response(raw: dict) -> dict:
    response = telegram_response(raw)
    response["idpInformation"]["userId"] = raw["id"]
    return response


def test_discord_verified_email_used():
    raw = {
        "id": "80351110224678912",
        "username": "nelly",
        "global_name": "Nelly",
        "email": "n@x.com",
        "verified": True,
    }
    patched = patch_intent(discord_response(raw), email_domain=DOMAIN, provider=DISCORD)
    for human in humans(patched):
        assert human["email"] == {"email": "n@x.com", "isVerified": True}
        assert human["profile"]["displayName"] == "Nelly"
        assert {"key": "discord_id", "value": "ODAzNTExMTAyMjQ2Nzg5MTI="} in human["metadata"]
        assert not any(m["key"] == "telegram_id" for m in human["metadata"])


def test_discord_unverified_email_gets_service_email():
    raw = {"id": "80351110224678912", "username": "nelly", "email": "n@x.com", "verified": False}
    patched = patch_intent(discord_response(raw), email_domain=DOMAIN, provider=DISCORD)
    assert patched["createUser"]["human"]["email"] == {
        "email": "discord80351110224678912@users.id.voronin.app",
        "isVerified": True,
    }
    assert patched["createUser"]["human"]["profile"]["givenName"] == "nelly"


def test_existing_email_kept_for_telegram_user_with_email():
    extra = {"email": {"email": "me@example.com", "isVerified": False}}
    patched = patch_intent(telegram_response(human_extra=extra), email_domain=DOMAIN, provider=TELEGRAM)
    for human in humans(patched):
        assert human["email"] == {"email": "me@example.com", "isVerified": False}


def test_names_from_claims():
    patched = patch_intent(telegram_response(), email_domain=DOMAIN, provider=TELEGRAM)
    for human in humans(patched):
        assert human["profile"]["givenName"] == "Alisa"
        assert human["profile"]["familyName"] == "Test"
        assert human["profile"]["displayName"] == "Alisa Test"


def test_only_name_claim():
    patched = patch_intent(
        telegram_response({"sub": "x", "id": 5, "name": "Alisa Test"}), email_domain=DOMAIN, provider=TELEGRAM
    )
    profile = patched["createUser"]["human"]["profile"]
    assert profile["givenName"] == "Alisa Test"
    assert profile["familyName"] == "-"


def test_no_names_at_all():
    patched = patch_intent(telegram_response({"sub": "x", "id": 5}), email_domain=DOMAIN, provider=TELEGRAM)
    profile = patched["createUser"]["human"]["profile"]
    assert profile["givenName"] == "Telegram"
    assert profile["familyName"] == "-"
    assert profile["displayName"] == "Telegram"


def test_existing_profile_values_kept():
    extra = {"profile": {"givenName": "Аліса", "familyName": "Тест", "displayName": "Аліса Тест"}}
    patched = patch_intent(telegram_response(human_extra=extra), email_domain=DOMAIN, provider=TELEGRAM)
    assert patched["addHumanUser"]["profile"] == extra["profile"]


def test_unknown_fields_preserved_and_input_not_mutated():
    response = telegram_response()
    before = copy.deepcopy(response)
    patched = patch_intent(response, email_domain=DOMAIN, provider=TELEGRAM)
    assert response == before
    assert patched["somethingNew"] == {"kept": True}
    assert patched["details"] == before["details"]


def test_only_create_user_present():
    response = telegram_response()
    del response["addHumanUser"]
    patched = patch_intent(response, email_domain=DOMAIN, provider=TELEGRAM)
    assert patched["createUser"]["human"]["email"]["email"] == "tg111111111@users.id.voronin.app"
    assert "addHumanUser" not in patched


def test_no_raw_information():
    response = {"details": {}, "idpInformation": {}}
    assert patch_intent(response, email_domain=DOMAIN, provider=TELEGRAM) == response
