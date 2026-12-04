"""Public contract tests for the Diagnostic over IP filter."""

from __future__ import annotations

import pytest

from doipfilter import (
    advance_filter,
    check_message,
    open_filter,
    parse_entity,
    parse_message,
    parse_policy,
    run_filter,
)

ENTITIES = [
    {"id": "tester-01", "role": "tester", "addr": 3584, "tls": True},
    {"id": "ecu-0001", "role": "ecu", "addr": 3585, "tls": True},
    {"id": "ecu-0002", "role": "ecu", "addr": 3586, "tls": False},
]
POLICY = {"pairs": [["tester-01", "ecu-0001"]], "require_tls": True, "max_payload": 16}
MESSAGE = {
    "source": "tester-01",
    "target": "ecu-0001",
    "source_addr": 3584,
    "target_addr": 3585,
    "kind": "diagnostic",
    "payload": "22f190",
}


def test_entity_and_message_grammar() -> None:
    entity = parse_entity(ENTITIES[0])
    assert entity == ENTITIES[0]
    assert parse_entity(dict(ENTITIES[0], id="e" * 24))["id"] == "e" * 24
    assert parse_entity(dict(ENTITIES[0], addr=0))["addr"] == 0
    assert parse_entity(dict(ENTITIES[0], addr=65535))["addr"] == 65535
    for bad in (
        dict(ENTITIES[0], id="e" * 25),
        dict(ENTITIES[0], id="tester-01-"),
        dict(ENTITIES[0], role="relay"),
        dict(ENTITIES[0], role="Tester"),
        dict(ENTITIES[0], addr=65536),
        dict(ENTITIES[0], addr=-1),
        dict(ENTITIES[0], tls="yes"),
        dict(ENTITIES[0], extra=1),
    ):
        with pytest.raises(ValueError):
            parse_entity(bad)
    message = parse_message(MESSAGE)
    assert message == MESSAGE
    assert parse_message(dict(MESSAGE, kind="routing"))["kind"] == "routing"
    assert parse_message(dict(MESSAGE, payload="ab" * 64))["payload"] == "ab" * 64
    for bad_message in (
        dict(MESSAGE, payload="22f19"),
        dict(MESSAGE, payload="22f190zz"),
        dict(MESSAGE, payload=""),
        dict(MESSAGE, payload="ab" * 65),
        dict(MESSAGE, payload="22F190"),
        dict(MESSAGE, source="tester-01", target="tester-01"),
        dict(MESSAGE, kind="flash"),
        dict(MESSAGE, source_addr=65536),
        dict(MESSAGE, extra=1),
    ):
        with pytest.raises(ValueError):
            parse_message(bad_message)


def test_policy_bounds_and_pairs() -> None:
    policy = parse_policy(POLICY)
    assert policy == {"pairs": [["tester-01", "ecu-0001"]], "require_tls": True, "max_payload": 16}
    assert parse_policy(dict(POLICY, max_payload=1))["max_payload"] == 1
    assert parse_policy(dict(POLICY, max_payload=64))["max_payload"] == 64
    for bad in (
        dict(POLICY, max_payload=0),
        dict(POLICY, max_payload=65),
        dict(POLICY, require_tls="yes"),
        dict(POLICY, pairs=[]),
        dict(POLICY, pairs=[["tester-01", "ecu-0001"], ["tester-01", "ecu-0001"]]),
        dict(POLICY, pairs=[["tester-01", "tester-01"]]),
        dict(POLICY, pairs=[["tester-01"]]),
        dict(POLICY, pairs=[["tester-01", "ecu-0001"], ["a-1", "b-2"], ["c-3", "d-4"], ["e-5", "f-6"], ["g-7", "h-8"]]),
        dict(POLICY, extra=1),
    ):
        with pytest.raises(ValueError):
            parse_policy(bad)


def test_pair_and_tls_rules() -> None:
    policy = parse_policy(POLICY)
    entities = [parse_entity(item) for item in ENTITIES]
    accepted = check_message(policy, entities, parse_message(MESSAGE))
    assert accepted == {"delivered": True, "reasons": [], "bytes": 3}
    wide = parse_policy(
        {
            "pairs": [["tester-01", "ecu-0001"], ["tester-01", "ecu-0002"]],
            "require_tls": True,
            "max_payload": 16,
        }
    )
    plain = parse_message(dict(MESSAGE, target="ecu-0002", target_addr=3586))
    assert check_message(wide, entities, plain)["reasons"] == ["tls"]
    closed = parse_policy(dict(POLICY, require_tls=False))
    assert check_message(closed, entities, plain)["reasons"] == ["pair"]
    relaxed = parse_policy(
        {"pairs": [["tester-01", "ecu-0002"]], "require_tls": False, "max_payload": 16}
    )
    assert check_message(relaxed, entities, plain) == {"delivered": True, "reasons": [], "bytes": 3}


def test_address_and_size_rules() -> None:
    policy = parse_policy(POLICY)
    entities = [parse_entity(item) for item in ENTITIES]
    wrong_addr = parse_message(dict(MESSAGE, target_addr=3586))
    assert check_message(policy, entities, wrong_addr)["reasons"] == ["address"]
    unknown = parse_message(dict(MESSAGE, target="ecu-9999"))
    assert check_message(policy, entities, unknown)["reasons"] == ["address", "pair", "tls"]
    big = parse_message(dict(MESSAGE, payload="ab" * 17))
    assert check_message(policy, entities, big)["reasons"] == ["size"]
    exact = parse_message(dict(MESSAGE, payload="ab" * 16))
    assert check_message(policy, entities, exact)["reasons"] == []
    small = parse_policy(dict(POLICY, max_payload=1))
    assert check_message(small, entities, parse_message(MESSAGE))["reasons"] == ["size"]


def test_filter_stages_and_report() -> None:
    session = open_filter(ENTITIES, POLICY, MESSAGE)
    assert session["stage"] == "announced"
    with pytest.raises(ValueError):
        advance_filter(session, "filtered")
    activated = advance_filter(session, "activated")
    with pytest.raises(ValueError):
        advance_filter(activated, "activated")
    filtered = advance_filter(activated, "filtered")
    assert filtered["verdict"]["delivered"] is True
    delivered = advance_filter(filtered, "delivered")
    logged = advance_filter(delivered, "logged")
    assert logged["report"] == {
        "source": "tester-01",
        "target": "ecu-0001",
        "kind": "diagnostic",
        "bytes": 3,
        "delivered": True,
        "audit": [
            {"seq": 0, "event": "activated"},
            {"seq": 1, "event": "filtered"},
            {"seq": 2, "event": "delivered"},
            {"seq": 3, "event": "logged"},
        ],
    }
    assert run_filter(ENTITIES, POLICY, MESSAGE) == logged["report"]
    with pytest.raises(ValueError):
        run_filter(ENTITIES, dict(POLICY, pairs=[["tester-01", "ecu-0002"]]), MESSAGE)
    with pytest.raises(ValueError):
        advance_filter(logged, "logged")
    assert session["stage"] == "announced"