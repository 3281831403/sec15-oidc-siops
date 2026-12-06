"""Public acceptance tests for the Shared Signals receiver."""

from __future__ import annotations

import pytest

from siops import (
    STAGES,
    check_receipt,
    check_transmitter,
    classify_events,
    compile_config,
    profile,
    resolve_subject,
    revoke_sessions,
    run_signals,
)

ISSUER = "https://tx.example"
AUD = "receiver.example"
SESSION_REVOKED = "https://schemas.openid.net/secevent/risc/event-type/session-revoked"
CREDENTIAL_CHANGE = "https://schemas.openid.net/secevent/risc/event-type/credential-change"
ASSURANCE = "https://schemas.openid.net/secevent/caep/event-type/assurance-level-change"
SUB = {"format": "iss_sub", "iss": "https://idp.example", "sub": "user-42"}


def config(**over):
    raw = {
        "issuer": ISSUER,
        "keys": ISSUER + "/keys",
        "audiences": [AUD],
        "events": [SESSION_REVOKED, CREDENTIAL_CHANGE, ASSURANCE],
        "delivery": "push",
        "max_events": 4,
        "skew": 2,
    }
    raw.update(over)
    return {"receiver": raw}


def token(**over):
    header = {"alg": "RS256", "typ": "secevent+jwt", "kid": "k-01"}
    claims = {
        "iss": ISSUER,
        "aud": AUD,
        "iat": 1000,
        "jti": "set-abcdefgh12",
        "events": {SESSION_REVOKED: {"session_ids": ["sess-1"]}},
        "sub_id": SUB,
        "sessions": ["sess-1", "sess-2"],
    }
    for key, value in over.items():
        if key in header:
            header[key] = value
        else:
            claims[key] = value
    return {"header": header, "claims": claims}


def configured(**over):
    return compile_config(config(**over))


def transmitted(**over):
    return check_transmitter(configured(), token(**over))


def received(**over):
    now = over.pop("now", 1000)
    history = over.pop("history", [])
    return check_receipt(transmitted(), token(**over), now, history)


def classified(**over):
    return classify_events(received(**over))


def resolved(**over):
    return resolve_subject(classified(**over))


def test_config_and_header_are_typed():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["max_events"] == 4
    assert front["deliveries"] == ["push", "poll"]
    assert configured()["state"] == "configured"
    assert transmitted()["state"] == "transmitted"

    with pytest.raises(ValueError):
        check_transmitter(configured(), token(typ="JWT"))
    with pytest.raises(ValueError):
        check_transmitter(configured(), token(alg="HS256"))
    with pytest.raises(ValueError):
        compile_config(config(keys=ISSUER + "/other"))


def test_receipt_requires_every_audience_to_be_known():
    state = check_receipt(transmitted(), token(aud=["receiver.example", "other.example"]), 1000, [])
    assert state["state"] == "skipped" and state["reason"] == "audience"
    assert state["stages"] == ["config", "transmitter", "receipt"]

    pair = token(aud=[AUD, "second.example"])
    wide = check_transmitter(compile_config(config(audiences=[AUD, "second.example"])), pair)
    assert check_receipt(wide, pair, 1000, [])["state"] == "received"


def test_unsupported_event_type_is_refused():
    unknown = "https://schemas.example/secevent/unknown"
    state = classify_events(received(events={unknown: {}}))
    assert state["state"] == "skipped" and state["reason"] == "unsupported"


def test_subject_email_must_be_lowercase():
    upper = {"format": "email", "value": "Ops@Example.com"}
    state = resolve_subject(classified(sub_id=upper))
    assert state["state"] == "skipped" and state["reason"] == "case"

    lower = {"format": "email", "value": "ops@example.com"}
    assert resolved(sub_id=lower)["subject"] == "ops@example.com"


def test_revocation_follows_the_assurance_level():
    drop = {ASSURANCE: {"current_level": 1, "previous_level": 3}}
    assert revoke_sessions(resolved(events=drop))["revoked"] == ["sess-1", "sess-2"]

    flat = {ASSURANCE: {"current_level": 3, "previous_level": 3}}
    assert revoke_sessions(resolved(events=flat))["revoked"] == []