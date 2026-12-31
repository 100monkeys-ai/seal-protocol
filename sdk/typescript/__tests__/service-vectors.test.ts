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
    MAX_SKEW_SECONDS,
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

function verifier(jwks: unknown = v.jwks): Verifier {
    const roles = new RoleTable();
    for (const [role, prefixes] of Object.entries(v.role_table.routes as Record<string, string[]>)) {
        for (const p of prefixes) roles.allow(role, p);
    }
    for (const role of v.role_table.act_roles as string[]) roles.allowAct(role);
    return new Verifier(
        { issuer: v.issuer, receiver: v.receiver, roles },
        JwksCache.fromDocument(jwks, 0),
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

// aegis-architecture ITEM-47: an envelope is remembered for as long as
// freshness still admits it. First seen when the receiver's clock is
// MAX_SKEW_SECONDS behind its timestamp, it is still fresh MAX_SKEW_SECONDS
// after its timestamp; a copy replayed at that edge is refused at check 4 as
// already used, not admitted a second time.
describe('the replay window', () => {
    it('refuses an envelope replayed at the far edge of its freshness window', async () => {
        const c = v.valid[0];
        const e = envelopeFromJson(Buffer.from(JSON.stringify(c.envelope)));
        const verify = verifier();
        await verify.verify(e, request(c.request), e.timestamp - MAX_SKEW_SECONDS);
        const refusal = await refusalOf(verify.verify(e, request(c.request), e.timestamp + MAX_SKEW_SECONDS));
        expect(refusal.check).toBe('freshness');
        expect(refusal.reason).toBe('the envelope was already used');
    });
});

// RFC sections 4.2.1 and 7.2.2: a run's security token, the act token, is
// RS256 or EdDSA, under a published key of its own type. Appendix G.1: a
// service token is RS256 alone. The cases of `rust/tests/vectors.rs`.
describe("a token's algorithm", () => {
    const RSA_KID: string = v.jwks.keys[0].kid;
    const published = Ed25519Key.fromSeed(new Uint8Array(32).fill(9));

    /** The issuer's keys with an Ed25519 key published beside its RSA key. */
    async function withEddsaKey(): Promise<unknown> {
        const x = Buffer.from((await published).getPublicKeyBytes()).toString('base64url');
        const jwk = { kty: 'OKP', crv: 'Ed25519', alg: 'EdDSA', use: 'sig', kid: 'ed-1', x };
        return { keys: [...v.jwks.keys, jwk] };
    }

    /** `token`'s claims under another header, signed by `key`. */
    async function resigned(token: string, header: object, key: Ed25519Key): Promise<string> {
        const head = Buffer.from(JSON.stringify(header)).toString('base64url');
        const message = `${head}.${token.split('.')[1]}`;
        const signature = await key.signBase64(new TextEncoder().encode(message));
        return `${message}.${Buffer.from(signature, 'base64').toString('base64url')}`;
    }

    /** The valid envelope with an act token, signed again with other tokens. */
    async function verifyWith(tokens: {
        service?: (token: string) => Promise<string>;
        act?: (token: string) => Promise<string>;
    }) {
        const c = v.valid.find(
            (one: { name: string }) => one.name === 'orchestrator-calls-for-a-run-with-its-act-token',
        );
        const name = Object.keys(v.keys).find((k) => v.keys[k].public_key === c.envelope.public_key)!;
        const caller = await Ed25519Key.fromSeed(Buffer.from(v.keys[name].seed_base64url, 'base64url'));
        const { security_token: service, act_token: act, timestamp } = c.envelope;
        const r = request(c.request);
        const e = await signServiceEnvelope(caller, {
            securityToken: tokens.service ? await tokens.service(service) : service,
            actToken: tokens.act ? await tokens.act(act) : act,
            method: r.method,
            pathOrRpc: r.pathOrRpc,
            body: r.body,
        }, timestamp);
        return verifier(await withEddsaKey()).verify(e, r, v.now);
    }

    it('accepts an act token signed with EdDSA under a published key', async () => {
        const header = { alg: 'EdDSA', typ: 'JWT', kid: 'ed-1' };
        const caller = await verifyWith({ act: async (t) => resigned(t, header, await published) });
        expect(caller.act?.exec_id).toBe('exec-1');
    });

    for (const [alg, kid] of [
        ['EdDSA', RSA_KID],
        ['RS256', 'ed-1'],
        ['HS256', 'ed-1'],
        ['HS256', RSA_KID],
        ['ES256', 'ed-1'],
        ['none', 'ed-1'],
    ]) {
        it(`refuses an act token whose alg is ${alg} and whose kid is ${kid}`, async () => {
            const header = { alg, typ: 'JWT', kid };
            const refusal = await refusalOf(
                verifyWith({ act: async (t) => resigned(t, header, await published) }),
            );
            expect(refusal.check).toBe('act_token');
        });
    }

    it('refuses an EdDSA act token that another key signed', async () => {
        const other = await Ed25519Key.fromSeed(new Uint8Array(32).fill(10));
        const header = { alg: 'EdDSA', typ: 'JWT', kid: 'ed-1' };
        const refusal = await refusalOf(verifyWith({ act: (t) => resigned(t, header, other) }));
        expect(refusal.check).toBe('act_token');
        expect(refusal.reason).toContain('does not verify');
    });

    it('refuses a service token signed with EdDSA', async () => {
        const header = { alg: 'EdDSA', typ: 'seal-service+jwt', kid: 'ed-1' };
        const refusal = await refusalOf(
            verifyWith({ service: async (t) => resigned(t, header, await published) }),
        );
        expect(refusal.check).toBe('token_signature');
        expect(refusal.reason).toContain('not RS256');
    });

    it('refuses an RS256 service token that names an Ed25519 key', async () => {
        const header = { alg: 'RS256', typ: 'seal-service+jwt', kid: 'ed-1' };
        const refusal = await refusalOf(
            verifyWith({ service: async (t) => resigned(t, header, await published) }),
        );
        expect(refusal.check).toBe('token_signature');
    });
});
