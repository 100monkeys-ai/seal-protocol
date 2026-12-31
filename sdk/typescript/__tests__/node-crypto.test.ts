/**
 * The SDK signs and verifies Ed25519 with Node's own `node:crypto` and has
 * no runtime dependency (zaru ITEM-1463, ITEM-1806).
 *
 * aegis-temporal-worker vendors `src/` to verify SEAL service envelopes. With
 * `@noble/ed25519` a runtime dependency, the vendored copy needed it in the
 * worker's package-lock.json, which no change could add without npm. The SDK
 * already runs on Node only (`engines.node >=22`; `client.ts` and
 * `service.ts` import `crypto`), so Node's Ed25519 replaces the dependency.
 *
 * The keys, signatures and refusals are RFC 8032's: test 1's seed gives its
 * public key and its signature of the empty message, and a signature whose S
 * is not reduced below the group order L is refused (the strictness the SDK
 * asked of `@noble/ed25519` with `zip215: false`).
 */
import { describe, expect, it } from '@jest/globals';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Ed25519Key, verifyEd25519 } from '../src/crypto';

const sdk = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const SEED = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';
const PUBLIC = 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a';
const SIGNATURE =
    'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b';
/** The order of the Ed25519 group. */
const L = (1n << 252n) + 27742317777372353535851937790883648493n;

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex');
const bytes = (text: string) => new Uint8Array(Buffer.from(text, 'hex'));

/** `signature` with L added to its S, little-endian in the last 32 bytes. */
function unreduced(signature: Uint8Array): Uint8Array {
    let s = 0n;
    for (let i = 63; i >= 32; i--) s = (s << 8n) | BigInt(signature[i]);
    s += L;
    const out = Uint8Array.from(signature);
    for (let i = 32; i < 64; i++) {
        out[i] = Number(s & 0xffn);
        s >>= 8n;
    }
    return out;
}

describe('Ed25519 through node:crypto', () => {
    it('declares no runtime dependency and imports nothing outside node: and src/', () => {
        const pkg = JSON.parse(readFileSync(path.join(sdk, 'package.json'), 'utf8'));
        expect(pkg.dependencies ?? {}).toEqual({});
        const src = path.join(sdk, 'src');
        for (const file of readdirSync(src).filter((f) => f.endsWith('.ts'))) {
            const text = readFileSync(path.join(src, file), 'utf8');
            for (const [, specifier] of text.matchAll(/from\s+'([^']+)'/g)) {
                const local = specifier.startsWith('./') || specifier.startsWith('node:');
                const builtin = specifier === 'crypto';
                expect({ file, specifier, ok: local || builtin }).toEqual({ file, specifier, ok: true });
            }
        }
    });

    it("gives RFC 8032 test 1's public key and signature", async () => {
        const key = await Ed25519Key.fromSeed(bytes(SEED));
        expect(hex(key.getPublicKeyBytes())).toBe(PUBLIC);
        expect(hex(await key.sign(new Uint8Array()))).toBe(SIGNATURE);
    });

    it('verifies a signature and refuses another message, another key and an unreduced S', async () => {
        const signature = bytes(SIGNATURE);
        expect(verifyEd25519(signature, new Uint8Array(), bytes(PUBLIC))).toBe(true);
        expect(verifyEd25519(signature, new Uint8Array([0]), bytes(PUBLIC))).toBe(false);
        const other = await Ed25519Key.generate();
        expect(verifyEd25519(signature, new Uint8Array(), other.getPublicKeyBytes())).toBe(false);
        expect(verifyEd25519(unreduced(signature), new Uint8Array(), bytes(PUBLIC))).toBe(false);
        expect(verifyEd25519(signature, new Uint8Array(), new Uint8Array(31))).toBe(false);
    });

    it('signs with a generated key what its public key verifies', async () => {
        const key = await Ed25519Key.generate();
        const message = new TextEncoder().encode('seal/v1');
        const signature = await key.sign(message);
        expect(signature.length).toBe(64);
        expect(verifyEd25519(signature, message, key.getPublicKeyBytes())).toBe(true);
    });
});
