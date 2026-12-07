"""Public smoke tests for the QUIC retry guard."""

from __future__ import annotations

import pytest

from quicretry import (
    MIN_INITIAL,
    STAGES,
    mint_token,
    parse_server,
    profile,
    read_initial,
    response_budget,
    run_initial,
    token_age,
)

CID = "aabbccdd"
SECRET = "s3cr3tkey"
CLIENT = "203.0.113.7"


def doc(cid=CID, secret=SECRET, max_udp=1350, require_retry=True, max_age=10, amplification=3):
    return {
        "server": {"cid": cid, "secret": secret, "max_udp": max_udp},
        "policy": {
            "require_retry": require_retry,
            "max_age": max_age,
            "amplification": amplification,
        },
    }


def packet(size=1350, address=CLIENT, timestamp=1000, token="", odcid="", dcid=CID,
           scid="11223344"):
    return {
        "dcid": dcid,
        "scid": scid,
        "size": size,
        "address": address,
        "timestamp": timestamp,
        "token": token,
        "odcid": odcid,
    }


def test_server_document_bounds():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["min_initial"] == MIN_INITIAL == 1200
    assert prof["token_version"] == 1 and prof["max_age"] == 60
    state = parse_server(doc())
    assert state["cid"] == CID and state["secret"] == SECRET
    assert state["max_udp"] == 1350 and state["require_retry"] is True
    assert state["amplification"] == 3 and state["max_age"] == 10
    for broken in (
        doc(cid="AABBCCDD"),
        doc(cid="aabbccd"),
        doc(secret="short"),
        doc(secret="abcdefg"),
        doc(secret="S3CR3TKEY"),
        doc(max_udp=1199),
        doc(max_udp=65528),
        doc(max_age=0),
        doc(max_age=61),
        doc(amplification=1),
        doc(amplification=5),
        dict(doc(), spare=1),
    ):
        with pytest.raises(ValueError):
            parse_server(broken)


def test_initial_datagram_bounds():
    fields = read_initial(packet())
    assert fields["size"] == 1350 and fields["address"] == CLIENT
    assert read_initial(packet(size=MIN_INITIAL))["size"] == 1200
    for broken in (
        packet(size=65528),
        packet(timestamp=1000001),
        packet(address="203.0.113"),
        packet(address="203.0.113.07"),
        packet(dcid="AABBCCDD"),
        packet(scid="1122334"),
        dict(packet(), spare=1),
    ):
        with pytest.raises(ValueError):
            read_initial(broken)
    small = run_initial(doc(), packet(size=1199))
    assert small["state"] == "dropped" and small["stage"] == "initial"
    assert small["reason"] == "undersized"
    edge = run_initial(doc(), packet(size=MIN_INITIAL))
    assert edge["state"] == "challenged"


def test_amplification_and_retry_decision():
    state = parse_server(doc(max_udp=1350, amplification=3, require_retry=False))
    assert response_budget(state, packet(size=400)) == 1200
    assert response_budget(state, packet(size=1200)) == 3600
    challenged = run_initial(doc(max_udp=4000, require_retry=False), packet(size=1200))
    assert challenged["state"] == "challenged"
    assert challenged["stage"] == "retry" and challenged["action"] == "retry"
    assert challenged["reason"] == "amplification"
    assert challenged["stages"] == list(STAGES[:3])
    assert challenged["budget"] == 3600
    assert len(challenged["token"].split(".")) == 4
    allowed = run_initial(doc(max_udp=3600, require_retry=False), packet(size=1200))
    assert allowed["state"] == "accepted" and allowed["token"] == ""
    assert allowed["age"] == 0 and allowed["budget"] == 3600
    forced = run_initial(doc(max_udp=1350, require_retry=True), packet(size=2000))
    assert forced["state"] == "challenged" and forced["reason"] == "retry_required"


def test_token_mint_and_verify():
    document = doc()
    token = mint_token(document, CID, CLIENT, 1000)
    assert token.startswith("1.1000.") and len(token.split(".")[3]) == 8
    good = run_initial(document, packet(token=token, odcid=CID, timestamp=1000))
    assert good["state"] == "accepted" and good["action"] == "accept"
    assert good["stages"] == list(STAGES) and good["age"] == 0
    assert good["token"] == token and good["dcid"] == CID
    later = run_initial(document, packet(token=token, odcid=CID, timestamp=1010))
    assert later["state"] == "accepted" and later["age"] == 10
    old = run_initial(document, packet(token=token, odcid=CID, timestamp=1011))
    assert old["state"] == "dropped" and old["stage"] == "token"
    assert old["reason"] == "token_expired"
    other = run_initial(document, packet(token=token, odcid="deadbeef", timestamp=1000))
    assert other["reason"] == "token_odcid"
    wrong_address = run_initial(document, packet(token=token, odcid=CID, timestamp=1000,
                                                 address="203.0.113.8"))
    assert wrong_address["reason"] == "token_mismatch"


def test_token_age_and_rollback():
    document = doc()
    token = mint_token(document, CID, CLIENT, 900)
    assert token_age(packet(token=token, odcid=CID, timestamp=1000), token) == 100
    assert token_age(packet(token=token, odcid=CID, timestamp=950), token) == 50
    expired = run_initial(document, packet(token=token, odcid=CID, timestamp=1000))
    assert expired["reason"] == "token_expired"
    future = mint_token(document, CID, CLIENT, 1200)
    ahead = run_initial(document, packet(token=future, odcid=CID, timestamp=1000))
    assert ahead["state"] == "dropped" and ahead["reason"] == "token_future"
    bad_odcid = run_initial(doc(), packet(token=token))
    assert bad_odcid["state"] == "dropped" and bad_odcid["reason"] == "bad_odcid"
    for key in ("dcid", "address", "token", "action"):
        assert expired[key] == ""
    assert expired["budget"] == 0 and expired["age"] == 0
    for stage, broken in (
        ("document", None),
        ("initial", packet(size=0)),
        ("token", packet(token="1.1000.aabbccdd.00000000", odcid=CID, timestamp=1000)),
    ):
        if stage == "document":
            out = run_initial(dict(doc(), server=None), packet())
        else:
            out = run_initial(doc(), broken)
        assert out["state"] == "dropped" and out["stage"] == stage
        assert out["stages"] == list(STAGES[: STAGES.index(stage) + 1])
