"""Diagnostic over IP filter: logical addresses, tester to ECU pairs, the TLS
requirement, payload size limits and the staged diagnostic exchange.

A filter walk goes ``announced -> activated -> filtered -> delivered -> logged``.
"""

from __future__ import annotations

import copy
import string

STAGES = ("announced", "activated", "filtered", "delivered", "logged")
ROLES = ("tester", "ecu", "gateway")
KINDS = ("announce", "routing", "diagnostic")
REASONS = ("address", "pair", "tls", "size")
MAX_ADDR = 65535
MAX_PAYLOAD = 128
MAX_BYTES = 64
MAX_PAIRS = 4
AUDIT_EVENTS = ("activated", "filtered", "delivered", "logged")

_LOWER = set(string.ascii_lowercase)
_SLUG = _LOWER | set(string.digits) | {"-"}
_HEX = set(string.digits) | set("abcdef")


def _slug(text, minimum, maximum, what):
    if not isinstance(text, str) or not minimum <= len(text) <= maximum:
        raise ValueError("%s must be %d to %d characters" % (what, minimum, maximum))
    if text[0] not in _LOWER:
        raise ValueError("%s must start with a letter" % what)
    if text[-1] == "-":
        raise ValueError("%s may not end with a dash" % what)
    if any(char not in _SLUG for char in text):
        raise ValueError("%s characters are not allowed" % what)
    return text


def _integer(value, minimum, maximum, what):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("%s must be an integer" % what)
    if not minimum <= value <= maximum:
        raise ValueError("%s must be %d to %d" % (what, minimum, maximum))
    return value


def parse_entity(raw):
    """Validate one diagnostic entity."""
    if not isinstance(raw, dict):
        raise ValueError("entities are mappings")
    if set(raw) - {"id", "role", "addr", "tls"}:
        raise ValueError("entity has unknown fields")
    entity_id = _slug(raw.get("id"), 4, 24, "entity id")
    role = raw.get("role")
    if role not in ROLES:
        raise ValueError("role is not supported")
    addr = _integer(raw.get("addr"), 0, MAX_ADDR, "logical address")
    tls = raw.get("tls")
    if not isinstance(tls, bool):
        raise ValueError("tls must be a boolean")
    return {"id": entity_id, "role": role, "addr": addr, "tls": tls}


def parse_message(raw):
    """Validate one diagnostic message."""
    if not isinstance(raw, dict):
        raise ValueError("messages are mappings")
    if set(raw) - {"source", "target", "source_addr", "target_addr", "kind", "payload"}:
        raise ValueError("message has unknown fields")
    source = _slug(raw.get("source"), 4, 24, "entity id")
    target = _slug(raw.get("target"), 4, 24, "entity id")
    if source == target:
        raise ValueError("messages join two different entities")
    source_addr = _integer(raw.get("source_addr"), 0, MAX_ADDR, "logical address")
    target_addr = _integer(raw.get("target_addr"), 0, MAX_ADDR, "logical address")
    kind = raw.get("kind")
    if kind not in KINDS:
        raise ValueError("kind is not supported")
    payload = raw.get("payload")
    if not isinstance(payload, str) or not 2 <= len(payload) <= MAX_PAYLOAD:
        raise ValueError("payloads carry two to one hundred twenty eight characters")
    if len(payload) % 2:
        raise ValueError("payloads carry an even number of characters")
    if any(char not in _HEX for char in payload):
        raise ValueError("payloads are lowercase hexadecimal")
    return {
        "source": source,
        "target": target,
        "source_addr": source_addr,
        "target_addr": target_addr,
        "kind": kind,
        "payload": payload,
    }


def parse_policy(raw):
    """Validate one routing policy."""
    if not isinstance(raw, dict):
        raise ValueError("policies are mappings")
    if set(raw) - {"pairs", "require_tls", "max_payload"}:
        raise ValueError("policy has unknown fields")
    raw_pairs = raw.get("pairs")
    if not isinstance(raw_pairs, (list, tuple)) or not 1 <= len(raw_pairs) <= MAX_PAIRS:
        raise ValueError("policies allow one to four pairs")
    pairs = []
    for item in raw_pairs:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise ValueError("pairs carry a source and a target")
        source = _slug(item[0], 4, 24, "entity id")
        target = _slug(item[1], 4, 24, "entity id")
        if source == target:
            raise ValueError("pairs join two different entities")
        if [source, target] in pairs:
            raise ValueError("pairs must be unique")
        pairs.append([source, target])
    require_tls = raw.get("require_tls")
    if not isinstance(require_tls, bool):
        raise ValueError("require tls must be a boolean")
    max_payload = _integer(raw.get("max_payload"), 1, MAX_BYTES, "payload ceiling")
    return {"pairs": pairs, "require_tls": require_tls, "max_payload": max_payload}


def check_message(policy, entities, message):
    """Collect address, pair, tls and size failures in a fixed order."""
    if not isinstance(policy, dict) or "pairs" not in policy:
        raise ValueError("policies must be compiled before filtering")
    if not isinstance(entities, (list, tuple)):
        raise ValueError("entities are a list")
    known = {}
    for entity in entities:
        known[entity["id"]] = entity
    source = known.get(message["source"])
    target = known.get(message["target"])
    unknown = source is None or target is None
    reasons = []
    if unknown:
        # An unknown entity fails the address, pair and tls checks at once.
        reasons.append("address")
    elif message["source_addr"] != source["addr"] or message["target_addr"] != target["addr"]:
        reasons.append("address")
    if unknown:
        reasons.append("pair")
    elif [message["source"], message["target"]] not in policy["pairs"]:
        reasons.append("pair")
    if unknown:
        reasons.append("tls")
    elif policy["require_tls"] and (not source["tls"] or not target["tls"]):
        reasons.append("tls")
    if len(message["payload"]) // 2 > policy["max_payload"]:
        reasons.append("size")
    ordered = [reason for reason in REASONS if reason in reasons]
    return {"delivered": not ordered, "reasons": ordered, "bytes": len(message["payload"]) // 2}


def open_filter(entities, policy, message):
    """Open a filter walk in the announced stage."""
    if not isinstance(entities, (list, tuple)) or not isinstance(policy, dict):
        raise ValueError("walks take entities and a policy")
    if not isinstance(message, dict):
        raise ValueError("walks take a message")
    return {
        "stage": "announced",
        "input_entities": copy.deepcopy(list(entities)),
        "input_policy": copy.deepcopy(policy),
        "input_message": copy.deepcopy(message),
        "entities": None,
        "policy": None,
        "message": None,
        "verdict": None,
        "audit": None,
        "report": None,
    }


def advance_filter(session, stage):
    """Move a filter walk exactly one stage forward and return the new session."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live diagnostic walk")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("diagnostic walks advance one stage at a time")
    state = copy.deepcopy(session)
    if stage == "activated":
        state["policy"] = parse_policy(state["input_policy"])
        state["entities"] = [parse_entity(item) for item in state["input_entities"]]
        state["message"] = parse_message(state["input_message"])
    elif stage == "filtered":
        if state["message"] is None:
            raise ValueError("messages must be activated before filtering")
        state["verdict"] = check_message(state["policy"], state["entities"], state["message"])
    elif stage == "delivered":
        if state["verdict"] is None:
            raise ValueError("messages must be filtered before delivery")
        if not state["verdict"]["delivered"]:
            raise ValueError("only accepted messages are delivered")
    else:
        if state["verdict"] is None or not state["verdict"]["delivered"]:
            raise ValueError("messages must be delivered before logging")
        state["audit"] = [{"seq": index, "event": event} for index, event in enumerate(AUDIT_EVENTS)]
        state["report"] = {
            "source": state["message"]["source"],
            "target": state["message"]["target"],
            "kind": state["message"]["kind"],
            "bytes": state["verdict"]["bytes"],
            "delivered": True,
            "audit": list(state["audit"]),
        }
    state["stage"] = stage
    return state


def run_filter(entities, policy, message):
    """Activate, filter, deliver and log one message in a single call."""
    session = open_filter(entities, policy, message)
    for stage in ("activated", "filtered", "delivered", "logged"):
        session = advance_filter(session, stage)
    return dict(session["report"])