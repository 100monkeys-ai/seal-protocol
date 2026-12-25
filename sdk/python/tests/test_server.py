import time
import base64
import pytest
from datetime import datetime, timezone

from seal.crypto import Ed25519Key
from seal.envelope import create_canonical_message, create_seal_envelope
from seal.server import MemoryReplayStore, verify_seal_envelope
from seal.client import SEALError

def test_verify_valid_envelope():
    key = Ed25519Key.generate()
    payload = {"jsonrpc": "2.0", "method": "tools/call", "id": 1}
    token = "test.jwt.token"
    
    envelope = create_seal_envelope(token, payload, key)
    
    verified_payload = verify_seal_envelope(envelope, key.get_public_key_bytes())
    
    assert verified_payload == payload

def test_verify_rejects_modified_payload():
    key = Ed25519Key.generate()
    envelope = create_seal_envelope("token", {"id": 1}, key)
    
    # Tamper with the payload
    envelope["payload"]["id"] = 2
    
    with pytest.raises(SEALError) as exc_info:
        verify_seal_envelope(envelope, key.get_public_key_bytes())
        
    assert exc_info.value.status_code == 1001
    assert "signature verification failed" in str(exc_info.value).lower()

def test_verify_rejects_expired_envelope():
    key = Ed25519Key.generate()
    envelope = create_seal_envelope("token", {"id": 1}, key)
    
    # Simulate an old envelope by shifting the timestamp back
    old_time = int(time.time()) - 40
    dt = datetime.fromtimestamp(old_time, tz=timezone.utc)
    # create_seal_envelope uses ISO format with Z
    timestamp_iso = dt.isoformat(timespec='microseconds').replace('+00:00', 'Z')
    
    # We must properly sign the old envelope to just test the expiry rejection
    from seal.envelope import create_canonical_message
    canonical = create_canonical_message("token", {"id": 1}, old_time)
    signature = key.sign_base64(canonical)
    
    envelope["timestamp"] = timestamp_iso
    envelope["signature"] = signature
    
    with pytest.raises(SEALError) as exc_info:
        verify_seal_envelope(envelope, key.get_public_key_bytes())
        
    assert exc_info.value.status_code == 1003
    assert "outside the allowed" in str(exc_info.value).lower()

NOW = 1_766_200_000

def signed_at(key: Ed25519Key, timestamp: int, request_id: int = 1) -> dict:
    """An envelope of one token, signed by `key` at `timestamp`."""
    payload = {"jsonrpc": "2.0", "method": "tools/call", "id": request_id}
    return {
        "protocol": "seal/v1",
        "security_token": "test.jwt.token",
        "signature": key.sign_base64(create_canonical_message("test.jwt.token", payload, timestamp)),
        "payload": payload,
        "timestamp": datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
    }

def at(monkeypatch, now: int) -> None:
    """Set the verifier's clock."""
    monkeypatch.setattr("seal.server.time.time", lambda: float(now))

@pytest.mark.parametrize("skew", [-31, 31])
def test_verify_rejects_31_seconds_either_way(monkeypatch, skew):
    key = Ed25519Key.generate()
    at(monkeypatch, NOW)

    with pytest.raises(SEALError) as exc_info:
        verify_seal_envelope(signed_at(key, NOW + skew), key.get_public_key_bytes())

    assert exc_info.value.status_code == 1003

def test_a_store_admits_an_envelope_once(monkeypatch):
    key = Ed25519Key.generate()
    store = MemoryReplayStore()
    envelope = signed_at(key, NOW)

    # From the first second the timestamp is fresh to the last.
    at(monkeypatch, NOW - 30)
    verify_seal_envelope(envelope, key.get_public_key_bytes(), replay_store=store)
    for now in (NOW - 30, NOW, NOW + 30):
        at(monkeypatch, now)
        with pytest.raises(SEALError) as exc_info:
            verify_seal_envelope(envelope, key.get_public_key_bytes(), replay_store=store)
        assert exc_info.value.status_code == 1003
        assert "already used" in str(exc_info.value)

def test_a_store_admits_two_calls_under_one_token(monkeypatch):
    key = Ed25519Key.generate()
    store = MemoryReplayStore()
    at(monkeypatch, NOW)

    for request_id in (1, 2):
        payload = verify_seal_envelope(
            signed_at(key, NOW, request_id), key.get_public_key_bytes(), replay_store=store
        )
        assert payload["id"] == request_id

def test_a_store_does_not_record_an_envelope_with_a_wrong_signature(monkeypatch):
    key = Ed25519Key.generate()
    store = MemoryReplayStore()
    at(monkeypatch, NOW)
    envelope = signed_at(key, NOW)
    other = Ed25519Key.generate()

    with pytest.raises(SEALError) as exc_info:
        verify_seal_envelope(envelope, other.get_public_key_bytes(), replay_store=store)
    assert exc_info.value.status_code == 1001

    assert verify_seal_envelope(envelope, key.get_public_key_bytes(), replay_store=store) == envelope["payload"]

def test_a_repeat_is_refused_when_a_later_call_reached_the_store_first(monkeypatch):
    key = Ed25519Key.generate()
    store = MemoryReplayStore()
    envelope = signed_at(key, NOW)
    at(monkeypatch, NOW)
    verify_seal_envelope(envelope, key.get_public_key_bytes(), replay_store=store)

    # A call one second past the window drops what has expired by then.
    assert store.first_use("another call", NOW + 31, NOW + 92) is True

    at(monkeypatch, NOW + 30)
    with pytest.raises(SEALError) as exc_info:
        verify_seal_envelope(envelope, key.get_public_key_bytes(), replay_store=store)
    assert exc_info.value.status_code == 1003

@pytest.mark.parametrize("answer", [False, None, 1, "OK", object()])
def test_only_true_from_a_store_admits(monkeypatch, answer):
    class Store:
        def first_use(self, key, now, expires_at):
            return answer

    key = Ed25519Key.generate()
    at(monkeypatch, NOW)

    with pytest.raises(SEALError) as exc_info:
        verify_seal_envelope(signed_at(key, NOW), key.get_public_key_bytes(), replay_store=Store())
    assert exc_info.value.status_code == 1003

def test_without_a_store_nothing_is_remembered(monkeypatch):
    key = Ed25519Key.generate()
    at(monkeypatch, NOW)
    envelope = signed_at(key, NOW)

    for _ in range(2):
        assert verify_seal_envelope(envelope, key.get_public_key_bytes()) == envelope["payload"]

def test_verify_rejects_wrong_public_key():
    key1 = Ed25519Key.generate()
    key2 = Ed25519Key.generate()
    
    envelope = create_seal_envelope("token", {"id": 1}, key1)
    
    with pytest.raises(SEALError) as exc_info:
        # Verify with key2 instead of key1
        verify_seal_envelope(envelope, key2.get_public_key_bytes())
        
    assert exc_info.value.status_code == 1001
