"""The vectors every SEAL implementation is tested against (RFC section 7.3)."""
import base64
import json
import math
from pathlib import Path

import pytest

from seal import SEALError, create_canonical_message, verify_seal_envelope
from seal.envelope import canonicalize

VECTORS = json.loads(
    (Path(__file__).resolve().parents[3] / "test-vectors" / "canonical-json.json").read_text("utf-8")
)
ANY_AGE = 10**10


@pytest.mark.parametrize("v", VECTORS["canonicalize"], ids=lambda v: v["name"])
def test_canonicalizes_as_jcs(v):
    # JCS reads every number as an IEEE 754 double (RFC 8785 section 3.2.2.3).
    value = json.loads(v["input"], parse_int=float)
    assert canonicalize(value) == v["expected"].encode("utf-8")


def test_refuses_a_number_that_is_not_finite():
    for bad in (math.nan, math.inf, -math.inf):
        with pytest.raises(ValueError):
            canonicalize({"n": bad})


@pytest.mark.parametrize("c", VECTORS["envelopes"]["cases"], ids=lambda c: c["name"])
def test_the_canonical_message_is_the_vectors_and_its_signature_verifies(c):
    payload = json.loads(c["payload"])
    message = create_canonical_message(c["security_token"], payload, c["timestamp_unix"])
    assert message == c["canonical"].encode("utf-8")

    envelope = {
        "protocol": "seal/v1",
        "security_token": c["security_token"],
        "signature": c["signature"],
        "payload": payload,
        "timestamp": c["timestamp"],
    }
    key = base64.b64decode(VECTORS["envelopes"]["public_key_base64"])
    assert verify_seal_envelope(envelope, key, max_age_seconds=ANY_AGE) == payload


@pytest.mark.parametrize("r", VECTORS["refuse_at_signing_and_verification"], ids=lambda r: r["name"])
def test_a_payload_outside_ijson_is_refused_at_signing_and_verification(r):
    payload = json.loads(r["payload"])
    with pytest.raises(ValueError, match="I-JSON"):
        create_canonical_message("t", payload, 1)
    envelope = {
        "protocol": "seal/v1",
        "security_token": "t",
        "signature": base64.b64encode(bytes(64)).decode(),
        "payload": payload,
        "timestamp": "2026-12-12T12:00:00Z",
    }
    key = base64.b64decode(VECTORS["envelopes"]["public_key_base64"])
    with pytest.raises(SEALError, match="I-JSON"):
        verify_seal_envelope(envelope, key, max_age_seconds=ANY_AGE)
