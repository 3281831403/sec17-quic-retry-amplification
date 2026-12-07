"""QUIC retry token and amplification guard for one listener."""

from __future__ import annotations

import hashlib

ERROR = "invalid quic guard request"
STAGES = ("document", "initial", "retry", "token", "emit")
MIN_INITIAL = 1200
MAX_DATAGRAM = 65527
MIN_SECRET = 8
MAX_SECRET = 32
MAX_AGE = 60
HEX = frozenset("0123456789abcdef")
SECRET_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789")


def _fail():
    raise ValueError(ERROR)


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _text(value, low, high):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= high:
        _fail()
    return value


def _hex8(value):
    text = _text(value, 8, 8)
    if any(char not in HEX for char in text):
        _fail()
    return text


def _ipv4(value):
    text = _text(value, 7, 15)
    parts = text.split(".")
    if len(parts) != 4:
        _fail()
    numbers = []
    for part in parts:
        if not 1 <= len(part) <= 3 or not part.isdigit():
            _fail()
        if len(part) > 1 and part[0] == "0":
            _fail()
        number = int(part)
        if number > 255:
            _fail()
        numbers.append(number)
    if not 1 <= numbers[0] <= 223:
        _fail()
    return text


def _secret(value):
    text = _text(value, MIN_SECRET - 1, MAX_SECRET)
    if any(char not in SECRET_CHARS for char in text):
        _fail()
    return text


def profile():
    """Report the stage order, the datagram floors and the token format."""
    return {
        "stages": list(STAGES),
        "min_initial": MIN_INITIAL,
        "max_datagram": MAX_DATAGRAM,
        "max_secret": MAX_SECRET,
        "max_age": MAX_AGE,
        "token_version": 1,
    }


def parse_server(document):
    """Validate one listener document and freeze its retry policy."""
    if not isinstance(document, dict):
        _fail()
    if set(document) != {"server", "policy"}:
        _fail()
    server = document["server"]
    if not isinstance(server, dict) or set(server) != {"cid", "secret", "max_udp"}:
        _fail()
    cid = _hex8(server["cid"])
    secret = _secret(server["secret"])
    max_udp = _count(server["max_udp"], MIN_INITIAL, MAX_DATAGRAM)
    policy = document["policy"]
    if not isinstance(policy, dict) or set(policy) != {
        "require_retry",
        "max_age",
        "amplification",
    }:
        _fail()
    if not isinstance(policy["require_retry"], bool):
        _fail()
    max_age = _count(policy["max_age"], 1, MAX_AGE)
    amplification = _count(policy["amplification"], 2, 4)
    return {
        "cid": cid,
        "secret": secret,
        "max_udp": max_udp,
        "require_retry": policy["require_retry"],
        "max_age": max_age,
        "amplification": amplification,
    }


def read_initial(packet):
    """Validate one first-flight datagram and freeze its fields."""
    if not isinstance(packet, dict):
        _fail()
    keys = {"dcid", "scid", "size", "address", "timestamp", "token", "odcid"}
    if set(packet) != keys:
        _fail()
    dcid = _hex8(packet["dcid"])
    scid = _hex8(packet["scid"])
    size = _count(packet["size"], 0, MAX_DATAGRAM)
    address = _ipv4(packet["address"])
    timestamp = _count(packet["timestamp"], 0, 1000000)
    token = packet["token"]
    if not isinstance(token, str):
        _fail()
    if token:
        _token_parts(token)
    odcid = packet["odcid"]
    if not isinstance(odcid, str):
        _fail()
    if odcid:
        _hex8(odcid)
    return {
        "dcid": dcid,
        "scid": scid,
        "size": size,
        "address": address,
        "timestamp": timestamp,
        "token": token,
        "odcid": odcid,
    }


def _token_parts(token):
    parts = _text(token, 12, 28).split(".")
    if len(parts) != 4:
        _fail()
    version = parts[0]
    if not version.isdigit() or len(version) > 2:
        _fail()
    stamp = parts[1]
    if not stamp.isdigit() or len(stamp) > 7:
        _fail()
    for tag in parts[2:]:
        if len(tag) != 8:
            _fail()
        if any(char not in HEX for char in tag):
            _fail()
    return int(version), int(stamp), parts[2], parts[3]


def _tag(state, stamp, dcid, address):
    material = ":".join([state["secret"], str(stamp), dcid])
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()
    return digest[:8]


def mint_token(document, dcid, address, timestamp):
    """Mint the retry token a listener sends back for one first-flight."""
    state = parse_server(document)
    odcid = _hex8(dcid)
    client = _ipv4(address)
    stamp = _count(timestamp, 0, 1000000)
    return "1.{0}.{1}.{2}".format(stamp, odcid, _tag(state, stamp, odcid, client))


def token_age(packet, token):
    """Report how many seconds ago one token was minted."""
    fields = read_initial(packet)
    if not isinstance(token, str):
        _fail()
    _, stamp, _, _ = _token_parts(token)
    return fields["timestamp"] - stamp


def response_budget(state, packet):
    """Report the bytes this listener may send before the token is proven."""
    fields = read_initial(packet)
    return fields["size"] * state["amplification"]


def _initial_reason(state, fields):
    if fields["size"] <= MIN_INITIAL:
        return "undersized"
    if fields["token"] and not fields["odcid"]:
        return "bad_odcid"
    if fields["odcid"] and not fields["token"]:
        return "bad_odcid"
    return ""


def _retry_reason(state, fields):
    if fields["token"]:
        return ""
    if state["max_udp"] > response_budget(state, fields):
        return "amplification"
    return ""


def _token_reason(state, fields):
    version, stamp, odcid, tag = _token_parts(fields["token"])
    if version not in (1, 2):
        return "token_version"
    age = fields["timestamp"] - stamp
    if age >= state["max_age"]:
        return "token_expired"
    if tag[:4] != _tag(state, stamp, odcid, fields["address"])[:4]:
        return "token_mismatch"
    return ""


def _dropped(stage, reason):
    return {
        "state": "dropped",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES),
        "action": "",
        "dcid": "",
        "address": "",
        "budget": 0,
        "age": 0,
        "token": "",
    }


def run_initial(document, packet):
    """Walk document, initial, retry, token and emit for one first flight."""
    try:
        state = parse_server(document)
    except (ValueError, TypeError):
        return _dropped("document", "bad_document")
    try:
        fields = read_initial(packet)
    except (ValueError, TypeError):
        return _dropped("initial", "bad_packet")
    reason = _initial_reason(state, fields)
    if reason:
        return _dropped("initial", reason)
    reason = _retry_reason(state, fields)
    if reason:
        token = mint_token(document, fields["dcid"], fields["address"], fields["timestamp"])
        return {
            "state": "challenged",
            "stage": "retry",
            "reason": reason,
            "stages": list(STAGES[:3]),
            "action": "retry",
            "dcid": fields["dcid"],
            "address": fields["address"],
            "budget": response_budget(state, fields),
            "age": 0,
            "token": token,
        }
    if not fields["token"]:
        return {
            "state": "accepted",
            "stage": "emit",
            "reason": "",
            "stages": list(STAGES),
            "action": "accept",
            "dcid": fields["dcid"],
            "address": fields["address"],
            "budget": response_budget(state, fields),
            "age": 0,
            "token": "",
        }
    reason = _token_reason(state, fields)
    if reason:
        return _dropped("token", reason)
    return {
        "state": "accepted",
        "stage": "emit",
        "reason": "",
        "stages": list(STAGES),
        "action": "accept",
        "dcid": fields["dcid"],
        "address": fields["address"],
        "budget": response_budget(state, fields),
        "age": fields["timestamp"] - _token_parts(fields["token"])[1],
        "token": fields["token"],
    }
