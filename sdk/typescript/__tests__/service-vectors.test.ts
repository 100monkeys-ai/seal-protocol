import { describe, expect, it } from '@jest/globals';
import { readFileSync } from 'fs';
import { join } from 'path';
import { Ed25519Key } from '../src/crypto';
import {
    CHECKS,
    Check,
    envelopeFromHeader,
    envelopeFromJson,
    envelopeToHeader,
    envelopeToJson,
    JwksCache,
    MemoryReplayStore,
    Refusal,
    Request,
    RoleTable,
    ServiceEnvelope,
    serviceCanonicalMessage,
    signServiceEnvelope,
    Verifier,
} from '../src/service';

// The vectors the Rust crate runs too (RFC Appendix G): every valid envelope
// is accepted and re-signed byte for byte, and every refused one fails
// exactly the check it names, each of the seven checks failing alone.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const v: any = JSON.parse(
    readFileSync(join(process.cwd(), '..', '..', 'test-vectors', 'service-envelope.json'), 'utf8'),
);

function verifier(): Verifier {
    const roles = new RoleTable();
    for (const [role, prefixes] of Object.entries(v.role_table.routes as Record<string, string[]>)) {
        for (const p of prefixes) roles.allow(role, p);
    }
    for (const role of v.role_table.act_roles as string[]) roles.allowAct(role);
    return new Verifier(
        { issuer: v.issuer, receiver: v.receiver, roles },
        JwksCache.fromDocument(v.jwks, 0),
        new MemoryReplayStore(),
    );
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function request(r: any): Request {
    return {
        method: r.method,
        pathOrRpc: r.path_or_rpc,
        body: Buffer.from(r.body_base64, 'base64'),
        tenantId: r.tenant_id,
        executionId: r.execution_id,
    };
}

async function refusalOf(p: Promise<unknown>): Promise<Refusal> {
    try {
        await p;
    } catch (e) {
        if (e instanceof Refusal) return e;
        throw e;
    }
    throw new Error('accepted');
}

describe('valid service envelopes', () => {
    for (const c of v.valid) {
        it(`accepts ${c.name}, whose canonical message is the vector's`, async () => {
            const e = envelopeFromJson(Buffer.from(JSON.stringify(c.envelope)));
            expect(new TextDecoder().decode(serviceCanonicalMessage(e))).toBe(c.canonical);
            const caller = await verifier().verify(e, request(c.request), v.now);
            expect(caller.claims.sub).toBe(c.caller.sub);
            expect(caller.claims.role).toBe(c.caller.role);
            expect(caller.act?.exec_id ?? null).toBe(c.caller.act_exec_id);
            expect(envelopeFromJson(envelopeToJson(e))).toEqual(e);
            expect(envelopeFromHeader(envelopeToHeader(e))).toEqual(e);
        });

        it(`re-signs ${c.name} byte for byte`, async () => {
            const name = Object.keys(v.keys).find((k) => v.keys[k].public_key === c.envelope.public_key)!;
            const key = await Ed25519Key.fromSeed(Buffer.from(v.keys[name].seed_base64url, 'base64url'));
            const r = request(c.request);
            const signed = await signServiceEnvelope(key, {
                securityToken: c.envelope.security_token,
                actToken: c.envelope.act_token,
                method: r.method,
                pathOrRpc: r.pathOrRpc,
                body: r.body,
            }, c.envelope.timestamp);
            expect(signed).toEqual(c.envelope as ServiceEnvelope);
        });
    }
});

describe('the matrix: each refused envelope fails exactly its check', () => {
    const covered = new Set<Check>();
    for (const c of v.refused) {
        covered.add(c.check);
        it(`refuses ${c.name} at ${c.check}`, async () => {
            const e = envelopeFromJson(Buffer.from(JSON.stringify(c.envelope)));
            const verify = verifier();
            if (c.repeat) await verify.verify(e, request(c.request), v.now);
            const refusal = await refusalOf(verify.verify(e, request(c.request), v.now));
            expect(refusal.check).toBe(c.check);
        });
    }

    it('covers every one of the seven checks', () => {
        expect([...covered].sort()).toEqual([...CHECKS].sort());
    });
});

describe('the proof of possession at the attestation', () => {
    it('is taken on the attestation route, and nowhere through verify', async () => {
        const p = v.possession;
        const e = envelopeFromJson(Buffer.from(JSON.stringify(p.valid.envelope)));
        const key = await verifier().verifyPossession(e, request(p.valid.request), v.now);
        expect(Buffer.from(key).toString('base64url')).toBe(p.valid.public_key);
        const refusal = await refusalOf(verifier().verify(e, request(p.valid.request), v.now));
        expect(refusal.check).toBe('token_signature');
    });

    for (const c of v.possession.refused) {
        it(`refuses ${c.name} at ${c.check}`, async () => {
            const e = envelopeFromJson(Buffer.from(JSON.stringify(c.envelope)));
            const refusal = await refusalOf(verifier().verifyPossession(e, request(c.request), v.now));
            expect(refusal.check).toBe(c.check);
        });
    }
});

describe('the issuer keys', () => {
    it('fetches an unknown kid at most once per 30 seconds', async () => {
        const cache = JwksCache.fromDocument(v.jwks, 0);
        let fetches = 0;
        const fetch = async () => {
            fetches += 1;
            return v.jwks;
        };
        expect(await cache.ensure('unknown', 10, fetch)).toBe(false);
        expect(fetches).toBe(0);
        expect(await cache.ensure('unknown', 30, fetch)).toBe(false);
        expect(await cache.ensure('unknown', 59, fetch)).toBe(false);
        expect(fetches).toBe(1);
    });

    it('refuses an envelope with an unknown member', () => {
        expect(() => envelopeFromJson(Buffer.from('{"protocol":"seal/v1","extra":1}'))).toThrow(/unknown member/);
    });
});
