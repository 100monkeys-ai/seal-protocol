import base64
import hashlib
import threading
import time
from typing import Any, Dict, Optional, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .client import SEALError
from .envelope import create_canonical_message

class ReplayStore(Protocol):
    """Remembers which envelopes have been seen."""

    def first_use(self, key: str, now: int, expires_at: int) -> bool:
        """
        Record `key` until `expires_at`; False when it was already recorded and
        has not expired. A key has expired once `now >= expires_at`. Look up
        and record in one step. Only `True` admits the envelope: any other
        answer, a coroutine among them, refuses it.
        """
        ...


class MemoryReplayStore:
    """
    A ReplayStore in this process's memory, for a receiver whose callers reach
    one process. Expired keys are dropped as new ones arrive.
    """

    def __init__(self) -> None:
        self._seen: Dict[str, int] = {}
        self._lock = threading.Lock()

    def first_use(self, key: str, now: int, expires_at: int) -> bool:
        """See ReplayStore.first_use."""
        with self._lock:
            self._seen = {k: until for k, until in self._seen.items() if until > now}
            if key in self._seen:
                return False
            self._seen[key] = expires_at
            return True


def verify_seal_envelope(
    envelope: Dict[str, Any],
    public_key_bytes: bytes,
    max_age_seconds: int = 30,
    replay_store: Optional[ReplayStore] = None,
) -> Dict[str, Any]:
    """
    Server-side primitive to verify an incoming SealEnvelope.
    
    1. Checks if the envelope format is valid.
    2. Validates timestamp freshness against current server time.
    3. Reconstructs the canonical message.
    4. Cryptographically verifies the Ed25519 signature.
    5. Given a replay store, refuses an envelope it has seen before.
    
    Args:
        envelope: The incoming JSON payload containing the SealEnvelope.
        public_key_bytes: The raw 32-byte Ed25519 public key of the agent (from their Attestation session).
        max_age_seconds: The maximum allowed age of the envelope in seconds.
        replay_store: Where admitted envelopes are remembered while their
            timestamp is fresh. Without one, nothing is remembered.
        
    Returns:
        The verified MCP JSON-RPC payload.
        
    Raises:
        SEALError: If verification fails (invalid format, expired, bad signature, already used).
    """
    # 1. Validate envelope structure
    if envelope.get("protocol") != "seal/v1":
        raise SEALError("Missing or invalid 'protocol' field. Expected 'seal/v1'.", 1000)
        
    security_token = envelope.get("security_token")
    if not security_token:
        raise SEALError("Missing 'security_token' field.", 1000)
        
    signature_b64 = envelope.get("signature")
    if not signature_b64:
        raise SEALError("Missing 'signature' field.", 1000)
        
    payload = envelope.get("payload")
    if not payload:
        raise SEALError("Missing 'payload' field.", 1000)
        
    timestamp_iso = envelope.get("timestamp")
    if not timestamp_iso:
        raise SEALError("Missing 'timestamp' field.", 1000)
        
    # 2. Check Timestamp limits
    try:
        from .envelope import parse_iso8601_to_unix
        timestamp_unix = parse_iso8601_to_unix(timestamp_iso)
    except ValueError:
        raise SEALError("Invalid 'timestamp' format. Expected ISO 8601.", 1000)
        
    current_time = int(time.time())
    if abs(current_time - timestamp_unix) > max_age_seconds:
        raise SEALError(f"Envelope timestamp is outside the allowed ±{max_age_seconds}s window.", 1003)
        
    # 3. Canonicalize message
    try:
        canonical_msg = create_canonical_message(security_token, payload, timestamp_unix)
    except Exception as e:
        raise SEALError(f"Failed to construct canonical message: {e}", 1000)
        
    # 4. Verify Signature
    try:
        signature_bytes = base64.b64decode(signature_b64)
    except Exception:
        raise SEALError("Invalid base64 encoding for 'signature'.", 1000)
        
    try:
        public_key = Ed25519PublicKey.from_public_bytes(public_key_bytes)
    except ValueError:
        raise SEALError("Invalid Ed25519 public key bytes provided by server configuration.", 3000)
        
    try:
        public_key.verify(signature_bytes, canonical_msg)
    except InvalidSignature:
        raise SEALError("Ed25519 signature verification failed.", 1001)

    # 5. Remember the message, which holds the security token, only once its
    # signature holds. It is kept for one window longer than its timestamp is
    # fresh, so that a call with a later clock does not drop it too early.
    if replay_store is not None:
        key = f"tool-call:{hashlib.sha256(canonical_msg).hexdigest()}"
        expires_at = timestamp_unix + 2 * max_age_seconds + 1
        if replay_store.first_use(key, current_time, expires_at) is not True:
            raise SEALError("The envelope was already used.", 1003)

    return payload
