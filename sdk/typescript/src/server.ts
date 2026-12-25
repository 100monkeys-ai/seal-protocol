import { createHash } from 'crypto';
import * as ed from '@noble/ed25519';
import { createCanonicalMessage, McpPayload } from './envelope.js';
import { SEALError } from './client.js';

/** Remembers which envelopes have been seen. A `ReplayStore` is one; a store shared by several processes may answer later. */
export interface EnvelopeReplayStore {
    /**
     * Record `key` until `expiresAt`; false when it was already recorded. A key has expired once `now >= expiresAt`.
     * Look up and record in one step. Only `true` admits the envelope.
     */
    firstUse(key: string, now: number, expiresAt: number): boolean | Promise<boolean>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isMcpPayload(value: unknown): value is McpPayload {
    if (!isRecord(value)) {
        return false;
    }

    const jsonrpc = value.jsonrpc;
    const id = value.id;
    const method = value.method;
    const params = value.params;

    return (
        typeof jsonrpc === 'string' &&
        (typeof id === 'string' || typeof id === 'number') &&
        typeof method === 'string' &&
        (params === undefined || isRecord(params))
    );
}

/**
 * Server-side primitive to verify an incoming SealEnvelope.
 * 
 * 1. Checks if the envelope format is valid.
 * 2. Validates timestamp freshness against current server time.
 * 3. Reconstructs the canonical message.
 * 4. Cryptographically verifies the Ed25519 signature.
 * 5. Given a replay store, refuses an envelope it has seen before.
 * 
 * @param envelope The incoming JSON payload containing the SealEnvelope.
 * @param publicKeyBytes The raw 32-byte Ed25519 public key of the agent.
 * @param maxAgeSeconds The maximum allowed age of the envelope in seconds.
 * @param replayStore Where admitted envelopes are remembered while their timestamp is fresh. Without one, nothing is remembered.
 * @returns The verified MCP JSON-RPC payload.
 * @throws SEALError If verification fails.
 */
export async function verifySealEnvelope(
    envelope: unknown,
    publicKeyBytes: Uint8Array,
    maxAgeSeconds: number = 30,
    replayStore?: EnvelopeReplayStore
): Promise<McpPayload> {
    if (!isRecord(envelope)) {
        throw new SEALError('Missing or invalid envelope object.', 1000);
    }

    // 1. Validate envelope structure
    if (envelope.protocol !== 'seal/v1') {
        throw new SEALError("Missing or invalid 'protocol' field. Expected 'seal/v1'.", 1000);
    }

    const securityToken = envelope.security_token;
    if (!securityToken || typeof securityToken !== 'string') {
        throw new SEALError("Missing or invalid 'security_token' field.", 1000);
    }

    const signatureB64 = envelope.signature;
    if (!signatureB64 || typeof signatureB64 !== 'string') {
        throw new SEALError("Missing or invalid 'signature' field.", 1000);
    }

    const payload = envelope.payload;
    if (!isMcpPayload(payload)) {
        throw new SEALError("Missing or invalid 'payload' field.", 1000);
    }

    const timestampIso = envelope.timestamp;
    if (!timestampIso || typeof timestampIso !== 'string') {
        throw new SEALError("Missing or invalid 'timestamp' field.", 1000);
    }

    // 2. Check Timestamp limits
    const timestampMs = Date.parse(timestampIso);
    if (isNaN(timestampMs)) {
        throw new SEALError("Invalid 'timestamp' format. Expected ISO 8601.", 1000);
    }

    const timestampUnix = Math.floor(timestampMs / 1000);
    const currentTimeMs = Date.now();
    const currentTimeUnix = Math.floor(currentTimeMs / 1000);

    if (Math.abs(currentTimeUnix - timestampUnix) > maxAgeSeconds) {
        throw new SEALError(`Envelope timestamp is outside the allowed ±${maxAgeSeconds}s window.`, 1003);
    }

    // 3. Canonicalize message
    let canonicalMsg: Uint8Array;
    try {
        canonicalMsg = createCanonicalMessage(securityToken, payload, timestampUnix);
    } catch (error) {
        const message = error instanceof Error ? error.message : 'Unknown error';
        throw new SEALError(`Failed to construct canonical message: ${message}`, 1000);
    }

    // 4. Verify Signature
    let signatureBytes: Uint8Array;
    try {
        signatureBytes = Buffer.from(signatureB64, 'base64');
    } catch {
        throw new SEALError("Invalid base64 encoding for 'signature'.", 1000);
    }

    let isValid: boolean;
    try {
        isValid = await ed.verifyAsync(signatureBytes, canonicalMsg, publicKeyBytes);
    } catch {
        throw new SEALError("Ed25519 signature verification failed.", 1001);
    }

    if (!isValid) {
        throw new SEALError("Ed25519 signature verification failed.", 1001);
    }

    // 5. Remember the message, which holds the security token, only once its
    // signature holds. It is kept for one window longer than its timestamp is
    // fresh, so that a call with a later clock does not drop it too early.
    if (replayStore) {
        const key = `tool-call:${createHash('sha256').update(canonicalMsg).digest('hex')}`;
        const expiresAt = timestampUnix + 2 * maxAgeSeconds + 1;
        if ((await replayStore.firstUse(key, currentTimeUnix, expiresAt)) !== true) {
            throw new SEALError('The envelope was already used.', 1003);
        }
    }

    return payload;
}
