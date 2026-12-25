import { afterEach, describe, expect, it, jest } from '@jest/globals';
import { verifySealEnvelope } from '../src/server';
import { MemoryReplayStore } from '../src/service';
import { createSealEnvelope, McpPayload } from '../src/envelope';
import { Ed25519Key } from '../src/crypto';
import { SEALError } from '../src/client';
import { createCanonicalMessage } from '../src/envelope';

describe('SEAL Server Verification', () => {
    it('verifies a valid envelope', async () => {
        const key = await Ed25519Key.generate();
        const payload: McpPayload = { jsonrpc: '2.0', id: 1, method: 'tools/call' };
        const token = 'test.jwt.token';

        const envelope = await createSealEnvelope(token, payload, key);

        const verifiedPayload = await verifySealEnvelope(envelope, key.getPublicKeyBytes());

        expect(verifiedPayload).toEqual(payload);
    });

    it('rejects tampered payload', async () => {
        const key = await Ed25519Key.generate();
        const payload: McpPayload = { jsonrpc: '2.0', id: 1, method: 'tools/call' };
        const envelope = await createSealEnvelope('token', payload, key);

        // Tamper with the payload
        const tamperedEnvelope = {
            ...envelope,
            payload: { ...envelope.payload, id: 2 }
        };

        await expect(verifySealEnvelope(tamperedEnvelope, key.getPublicKeyBytes()))
            .rejects.toThrow(SEALError);
    });

    it('rejects expired envelope', async () => {
        const key = await Ed25519Key.generate();
        const payload: McpPayload = { jsonrpc: '2.0', id: 1, method: 'tools/call' };
        const oldTimeUnix = Math.floor(Date.now() / 1000) - 40;
        const timestampIso = new Date(oldTimeUnix * 1000).toISOString();

        const canonical = createCanonicalMessage('token', payload, oldTimeUnix);
        const signature = await key.signBase64(canonical);

        const expiredEnvelope = {
            protocol: 'seal/v1',
            security_token: 'token',
            signature: signature,
            payload: payload,
            timestamp: timestampIso
        };

        await expect(verifySealEnvelope(expiredEnvelope, key.getPublicKeyBytes()))
            .rejects.toThrow(/outside the allowed/);
    });

    it('rejects wrong public key', async () => {
        const key1 = await Ed25519Key.generate();
        const key2 = await Ed25519Key.generate();
        const payload: McpPayload = { jsonrpc: '2.0', id: 1, method: 'tools/call' };

        const envelope = await createSealEnvelope('token', payload, key1);

        await expect(verifySealEnvelope(envelope, key2.getPublicKeyBytes()))
            .rejects.toThrow(/verification failed/);
    });
});

/** The verifier's clock, in Unix seconds. */
const NOW = 1_766_200_000;

function at(now: number): void {
    jest.spyOn(Date, 'now').mockReturnValue(now * 1000);
}

/** An envelope of one token, signed by `key` at `timestamp`. */
async function signedAt(key: Ed25519Key, timestamp: number, id = 1) {
    const payload: McpPayload = { jsonrpc: '2.0', id, method: 'tools/call' };
    return {
        protocol: 'seal/v1',
        security_token: 'test.jwt.token',
        signature: await key.signBase64(createCanonicalMessage('test.jwt.token', payload, timestamp)),
        payload,
        timestamp: new Date(timestamp * 1000).toISOString()
    };
}

describe('the freshness window and the replay store', () => {
    afterEach(() => {
        jest.restoreAllMocks();
    });

    it.each([-31, 31])('rejects a timestamp %i seconds from the clock', async (skew) => {
        const key = await Ed25519Key.generate();
        const envelope = await signedAt(key, NOW + skew);
        at(NOW);

        await expect(verifySealEnvelope(envelope, key.getPublicKeyBytes()))
            .rejects.toMatchObject({ code: 1003 });
    });

    it('a store admits an envelope once, while its timestamp is fresh', async () => {
        const key = await Ed25519Key.generate();
        const store = new MemoryReplayStore();
        const envelope = await signedAt(key, NOW);

        at(NOW - 30);
        await verifySealEnvelope(envelope, key.getPublicKeyBytes(), 30, store);
        for (const now of [NOW - 30, NOW, NOW + 30]) {
            at(now);
            await expect(verifySealEnvelope(envelope, key.getPublicKeyBytes(), 30, store))
                .rejects.toMatchObject({ code: 1003, message: expect.stringContaining('already used') });
        }
    });

    it('a store admits two calls under one token', async () => {
        const key = await Ed25519Key.generate();
        const store = new MemoryReplayStore();
        at(NOW);

        for (const id of [1, 2]) {
            const payload = await verifySealEnvelope(await signedAt(key, NOW, id), key.getPublicKeyBytes(), 30, store);
            expect(payload.id).toBe(id);
        }
    });

    it('a store does not record an envelope with a wrong signature', async () => {
        const key = await Ed25519Key.generate();
        const other = await Ed25519Key.generate();
        const store = new MemoryReplayStore();
        const envelope = await signedAt(key, NOW);
        at(NOW);

        await expect(verifySealEnvelope(envelope, other.getPublicKeyBytes(), 30, store))
            .rejects.toMatchObject({ code: 1001 });
        await expect(verifySealEnvelope(envelope, key.getPublicKeyBytes(), 30, store))
            .resolves.toEqual(envelope.payload);
    });

    it('a repeat is refused when a later call reached the store first', async () => {
        const key = await Ed25519Key.generate();
        const store = new MemoryReplayStore();
        const envelope = await signedAt(key, NOW);
        at(NOW);
        await verifySealEnvelope(envelope, key.getPublicKeyBytes(), 30, store);

        // A call one second past the window drops what has expired by then.
        expect(store.firstUse('another call', NOW + 31, NOW + 92)).toBe(true);

        at(NOW + 30);
        await expect(verifySealEnvelope(envelope, key.getPublicKeyBytes(), 30, store))
            .rejects.toMatchObject({ code: 1003 });
    });

    it('waits for a store that answers later', async () => {
        const key = await Ed25519Key.generate();
        const envelope = await signedAt(key, NOW);
        at(NOW);

        await expect(verifySealEnvelope(envelope, key.getPublicKeyBytes(), 30, { firstUse: async () => true }))
            .resolves.toEqual(envelope.payload);
        await expect(verifySealEnvelope(envelope, key.getPublicKeyBytes(), 30, { firstUse: async () => false }))
            .rejects.toMatchObject({ code: 1003 });
    });

    it('without a store nothing is remembered', async () => {
        const key = await Ed25519Key.generate();
        const envelope = await signedAt(key, NOW);
        at(NOW);

        for (let i = 0; i < 2; i += 1) {
            await expect(verifySealEnvelope(envelope, key.getPublicKeyBytes())).resolves.toEqual(envelope.payload);
        }
    });
});
