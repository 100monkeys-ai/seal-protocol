import { Ed25519Key } from './crypto.js';

/**
 * Standard standard json-rpc definition constraints matching MCP payloads.
 */
export interface McpPayload {
    jsonrpc: string;
    id: string | number;
    method: string;
    params?: Record<string, unknown>;
}

/**
 * High-fidelity wrapping envelope structure capturing security rules.
 */
export interface SealEnvelope {
    protocol: string;
    security_token: string;
    signature: string;
    payload: McpPayload;
    timestamp: string;
}

/** The largest magnitude an I-JSON number may have (RFC 7493 section 2.2). */
const IJSON_LIMIT = Number.MAX_SAFE_INTEGER;

/**
 * Refuses a payload outside I-JSON (RFC 7493): a number that is not finite or
 * whose magnitude exceeds 2^53 - 1 cannot be signed or verified (SEAL v1 RFC
 * section 7.3).
 */
export function assertIJson(value: unknown, path = 'payload'): void {
    if (typeof value === 'number') {
        if (!Number.isFinite(value) || Math.abs(value) > IJSON_LIMIT) {
            throw new Error(`${path} is outside I-JSON: ${value} is not a finite number within +/-(2^53-1)`);
        }
    } else if (Array.isArray(value)) {
        value.forEach((v, i) => assertIJson(v, `${path}[${i}]`));
    } else if (value !== null && typeof value === 'object') {
        for (const [k, v] of Object.entries(value)) assertIJson(v, `${path}.${k}`);
    }
}

/**
 * The JSON Canonicalization Scheme (RFC 8785) serialization of a value: keys
 * sorted by UTF-16 code units at every level, ECMAScript number and string
 * serialization, no whitespace. A member whose value is undefined is left out,
 * as JSON.stringify leaves it out.
 */
export function canonicalize(value: unknown): string {
    if (typeof value === 'number') {
        if (!Number.isFinite(value)) {
            throw new Error(`JCS cannot serialize the number ${value}`);
        }
        return JSON.stringify(value);
    }
    if (value === null || typeof value !== 'object') {
        return JSON.stringify(value);
    }
    if (Array.isArray(value)) {
        return '[' + value.map(canonicalize).join(',') + ']';
    }
    const record = value as Record<string, unknown>;
    const members = Object.keys(record)
        .sort()
        .filter((k) => record[k] !== undefined)
        .map((k) => JSON.stringify(k) + ':' + canonicalize(record[k]));
    return '{' + members.join(',') + '}';
}

/**
 * The canonical message an envelope's signature covers (SEAL v1 RFC section
 * 7.3): the JCS serialization of {payload, security_token, timestamp}, the
 * timestamp in Unix seconds, as UTF-8. A payload outside I-JSON is refused.
 */
export function createCanonicalMessage(
    securityToken: string,
    payload: McpPayload,
    timestampUnix: number
): Uint8Array {
    assertIJson(payload);
    return new TextEncoder().encode(
        canonicalize({
            payload,
            security_token: securityToken,
            timestamp: timestampUnix,
        }),
    );
}

/**
 * Wrap an MCP JSON-RPC payload in a SEAL Security Envelope v1.
 */
export async function createSealEnvelope(
    securityToken: string,
    mcpPayload: McpPayload,
    privateKey: Ed25519Key
): Promise<SealEnvelope> {
    const now = new Date();

    // Create precisely formatted timestamps
    const timestampIso = now.toISOString();
    // Math.floor required to resolve unix equivalent properly
    const timestampUnix = Math.floor(now.getTime() / 1000);

    const canonicalBytes = createCanonicalMessage(
        securityToken,
        mcpPayload,
        timestampUnix
    );

    const signatureB64 = await privateKey.signBase64(canonicalBytes);

    return {
        protocol: 'seal/v1',
        security_token: securityToken,
        signature: signatureB64,
        payload: mcpPayload,
        timestamp: timestampIso,
    };
}
