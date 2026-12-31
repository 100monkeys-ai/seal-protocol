/**
 * The SEAL v1 service envelope (RFC Appendix G): one AEGIS
 * service's call to another, signed by the caller's Ed25519 key and carrying
 * the service token the SEAL issuer bound to that key. The Rust crate in
 * `rust/` implements the same envelope and passes the same vectors,
 * `test-vectors/service-envelope.json`.
 */
import { createHash, createPublicKey, verify as verifySignature, KeyObject } from 'crypto';
import { Ed25519Key, verifyEd25519 } from './crypto.js';
import { canonicalize } from './envelope.js';

export const SERVICE_PROTOCOL = 'seal/v1';
export const SERVICE_TOKEN_TYP = 'seal-service+jwt';
export const GRPC_METADATA_KEY = 'seal-envelope-bin';
export const HTTP_HEADER = 'Seal-Envelope';
export const GRPC_METHOD = 'GRPC';
export const SERVICE_ATTEST_PATH = '/v1/seal/service-attest';
export const MAX_SKEW_SECONDS = 30;
export const MAX_TOKEN_LIFETIME_SECONDS = 3600;
export const JWKS_REFRESH_INTERVAL_SECONDS = 30;
export const MAX_ENVELOPE_BYTES = 64 * 1024;
export const EXECUTION_EVENTS_PREFIX = '/aegis.execution_events.v1.ExecutionEvents/';

/** One call's envelope. */
export interface ServiceEnvelope {
    protocol: string;
    /** The caller's service token; empty only on the attestation that issues it. */
    security_token: string;
    /** The run's own security token, on a call made for a run. */
    act_token?: string;
    /** The caller's Ed25519 public key, unpadded base64url; its thumbprint is `cnf.jkt`. */
    public_key: string;
    /** SHA-256 of the body's bytes as sent, lowercase hex. */
    payload_digest: string;
    /** The HTTP method, uppercase, or `GRPC`. */
    method: string;
    /** The HTTP path with its query, or the gRPC path `/package.Service/Method`. */
    path_or_rpc: string;
    /** Unix seconds. */
    timestamp: number;
    /** Ed25519 over the canonical message, standard base64. */
    signature: string;
}

/** What a caller signs: the request it is about to send. */
export interface SignedRequest {
    securityToken: string;
    actToken?: string;
    method: string;
    pathOrRpc: string;
    /** The body's bytes exactly as they go on the wire. */
    body: Uint8Array;
}

export interface ServiceClaims {
    iss: string;
    sub: string;
    aud: string | string[];
    role: string;
    cnf: { jkt: string };
    tid?: string;
    iat: number;
    exp: number;
    jti: string;
}

export interface ActClaims {
    iss: string;
    sub: string;
    exec_id: string;
    tenant_id?: string;
    act_sub?: string;
    exp: number;
}

/** The SHA-256 of `body`, lowercase hex. */
export function payloadDigest(body: Uint8Array): string {
    return createHash('sha256').update(body).digest('hex');
}

/** The RFC 7638 thumbprint of an Ed25519 public key: a token's `cnf.jkt`. */
export function ed25519Thumbprint(publicKey: Uint8Array): string {
    const x = Buffer.from(publicKey).toString('base64url');
    return createHash('sha256')
        .update(`{"crv":"Ed25519","kty":"OKP","x":"${x}"}`)
        .digest('base64url');
}

/**
 * The bytes the signature covers: the JCS serialization of every member but
 * `signature`, `act_token` left out when absent.
 */
export function serviceCanonicalMessage(envelope: ServiceEnvelope): Uint8Array {
    if (!Number.isSafeInteger(envelope.timestamp)) {
        throw new Error("the envelope's timestamp is not an I-JSON integer");
    }
    const message: Record<string, unknown> = {
        protocol: envelope.protocol,
        security_token: envelope.security_token,
        public_key: envelope.public_key,
        payload_digest: envelope.payload_digest,
        method: envelope.method,
        path_or_rpc: envelope.path_or_rpc,
        timestamp: envelope.timestamp,
    };
    if (envelope.act_token !== undefined) {
        message.act_token = envelope.act_token;
    }
    return new TextEncoder().encode(canonicalize(message));
}

/** Sign `request` with `key` at `timestamp` (Unix seconds). */
export async function signServiceEnvelope(
    key: Ed25519Key,
    request: SignedRequest,
    timestamp: number,
): Promise<ServiceEnvelope> {
    const envelope: ServiceEnvelope = {
        protocol: SERVICE_PROTOCOL,
        security_token: request.securityToken,
        public_key: Buffer.from(key.getPublicKeyBytes()).toString('base64url'),
        payload_digest: payloadDigest(request.body),
        method: request.method,
        path_or_rpc: request.pathOrRpc,
        timestamp,
        signature: '',
    };
    if (request.actToken !== undefined) {
        envelope.act_token = request.actToken;
    }
    envelope.signature = await key.signBase64(serviceCanonicalMessage(envelope));
    return envelope;
}

const MEMBERS = new Set([
    'protocol', 'security_token', 'act_token', 'public_key', 'payload_digest',
    'method', 'path_or_rpc', 'timestamp', 'signature',
]);

/** The envelope's JSON bytes, as `seal-envelope-bin` carries them. */
export function envelopeToJson(envelope: ServiceEnvelope): Buffer {
    return Buffer.from(JSON.stringify(envelope));
}

/** Read an envelope from its JSON bytes; anything else is refused. */
export function envelopeFromJson(bytes: Uint8Array): ServiceEnvelope {
    if (bytes.length > MAX_ENVELOPE_BYTES) {
        throw new Error(`the envelope is larger than ${MAX_ENVELOPE_BYTES} bytes`);
    }
    const value: unknown = JSON.parse(Buffer.from(bytes).toString('utf8'));
    if (typeof value !== 'object' || value === null || Array.isArray(value)) {
        throw new Error('the envelope is not an object');
    }
    const record = value as Record<string, unknown>;
    for (const k of Object.keys(record)) {
        if (!MEMBERS.has(k)) throw new Error(`the envelope has an unknown member ${k}`);
    }
    for (const k of ['protocol', 'security_token', 'public_key', 'payload_digest', 'method', 'path_or_rpc', 'signature']) {
        if (typeof record[k] !== 'string') throw new Error(`the envelope's ${k} is not a string`);
    }
    if (record.act_token !== undefined && typeof record.act_token !== 'string') {
        throw new Error("the envelope's act_token is not a string");
    }
    if (!Number.isSafeInteger(record.timestamp)) {
        throw new Error("the envelope's timestamp is not an integer");
    }
    return record as unknown as ServiceEnvelope;
}

/** The `Seal-Envelope` HTTP header's value: base64url of the JSON. */
export function envelopeToHeader(envelope: ServiceEnvelope): string {
    return envelopeToJson(envelope).toString('base64url');
}

export function envelopeFromHeader(value: string): ServiceEnvelope {
    return envelopeFromJson(Buffer.from(value, 'base64url'));
}

/** The seven checks, in order, by name. */
export type Check =
    | 'token_signature'
    | 'token_claims'
    | 'envelope_signature'
    | 'freshness'
    | 'binding'
    | 'role'
    | 'act_token';

export const CHECKS: Check[] = [
    'token_signature', 'token_claims', 'envelope_signature', 'freshness', 'binding', 'role', 'act_token',
];

/** A refused envelope: the check that failed and why. For the log only. */
export class Refusal extends Error {
    constructor(public readonly check: Check, public readonly reason: string) {
        super(`SEAL service envelope refused at check ${CHECKS.indexOf(check) + 1} (${check}): ${reason}`);
        this.name = 'Refusal';
    }
}

/** The request as the receiver received it. */
export interface Request {
    method: string;
    pathOrRpc: string;
    body: Uint8Array;
    tenantId?: string;
    executionId?: string;
}

/** Which role may call which routes, and which may present an act token. */
export class RoleTable {
    private routes = new Map<string, string[]>();
    private actRoles = new Set<string>();

    allow(role: string, prefix: string): RoleTable {
        this.routes.set(role, [...(this.routes.get(role) ?? []), prefix]);
        return this;
    }

    allowAct(role: string): RoleTable {
        this.actRoles.add(role);
        return this;
    }

    /** `worker` calls ExecutionEvents only; `orchestrator` and `gateway` may act for a run. */
    static aegis(): RoleTable {
        return new RoleTable()
            .allow('worker', EXECUTION_EVENTS_PREFIX)
            .allowAct('orchestrator')
            .allowAct('gateway');
    }

    permits(role: string, pathOrRpc: string): boolean {
        return (this.routes.get(role) ?? []).some((p) => pathOrRpc.startsWith(p));
    }

    mayAct(role: string): boolean {
        return this.actRoles.has(role);
    }
}

export interface IssuerKeys {
    key(kid: string): KeyObject | undefined;
}

/** The issuer's JWKS by `kid`; an unknown `kid` is fetched at most once per 30 s. */
export class JwksCache implements IssuerKeys {
    private keys = new Map<string, KeyObject>();
    private lastRefresh?: number;

    static fromDocument(document: unknown, now: number): JwksCache {
        const cache = new JwksCache();
        cache.replace(document, now);
        return cache;
    }

    replace(document: unknown, now: number): void {
        const set = document as { keys?: Array<Record<string, unknown>> };
        if (!set || !Array.isArray(set.keys)) throw new Error('the JWKS is not a JWK set');
        const keys = new Map<string, KeyObject>();
        for (const jwk of set.keys) {
            if (typeof jwk.kid !== 'string') continue;
            keys.set(jwk.kid, createPublicKey({ key: jwk as never, format: 'jwk' }));
        }
        this.keys = keys;
        this.lastRefresh = now;
    }

    shouldRefresh(kid: string, now: number): boolean {
        return !this.keys.has(kid)
            && (this.lastRefresh === undefined || now - this.lastRefresh >= JWKS_REFRESH_INTERVAL_SECONDS);
    }

    async ensure(kid: string, now: number, fetch: () => Promise<unknown>): Promise<boolean> {
        if (this.shouldRefresh(kid, now)) {
            this.lastRefresh = now;
            this.replace(await fetch(), now);
        }
        return this.keys.has(kid);
    }

    key(kid: string): KeyObject | undefined {
        return this.keys.get(kid);
    }
}

export interface ReplayStore {
    /** Record `key` until `expiresAt`; false when it was already recorded. A key has expired once `now >= expiresAt`. */
    firstUse(key: string, now: number, expiresAt: number): boolean;
}

export class MemoryReplayStore implements ReplayStore {
    private seen = new Map<string, number>();

    firstUse(key: string, now: number, expiresAt: number): boolean {
        for (const [k, until] of this.seen) if (until <= now) this.seen.delete(k);
        if (this.seen.has(key)) return false;
        this.seen.set(key, expiresAt);
        return true;
    }
}

export interface VerifierConfig {
    issuer: string;
    receiver: string;
    roles: RoleTable;
}

export interface VerifiedCaller {
    claims: ServiceClaims;
    act?: ActClaims;
    envelopeDigest: string;
}

interface Jwt {
    header: Record<string, unknown>;
    claims: Record<string, unknown>;
    signingInput: Buffer;
    signature: Buffer;
}

function parseJwt(token: string): Jwt | undefined {
    const parts = token.split('.');
    if (parts.length !== 3) return undefined;
    try {
        const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
        const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
        if (typeof header !== 'object' || header === null || typeof claims !== 'object' || claims === null) {
            return undefined;
        }
        return {
            header,
            claims,
            signingInput: Buffer.from(`${parts[0]}.${parts[1]}`),
            signature: Buffer.from(parts[2], 'base64url'),
        };
    } catch {
        return undefined;
    }
}

/** The algorithms a security token may be signed with (RFC section 4.2.1), each with its key's type and digest. */
const TOKEN_ALGORITHMS = {
    RS256: { keyType: 'rsa', digest: 'sha256' },
    EdDSA: { keyType: 'ed25519', digest: null },
} as const;

type TokenAlgorithm = keyof typeof TOKEN_ALGORITHMS;

const isString = (v: unknown): v is string => typeof v === 'string';
const isInteger = (v: unknown): v is number => Number.isSafeInteger(v);

function asServiceClaims(c: Record<string, unknown>): ServiceClaims | undefined {
    const aud = c.aud;
    const cnf = c.cnf as Record<string, unknown> | undefined;
    const audOk = isString(aud) || (Array.isArray(aud) && aud.every(isString));
    if (isString(c.iss) && isString(c.sub) && audOk && isString(c.role)
        && cnf && typeof cnf === 'object' && isString(cnf.jkt)
        && (c.tid === undefined || isString(c.tid))
        && isInteger(c.iat) && isInteger(c.exp) && isString(c.jti)) {
        return c as unknown as ServiceClaims;
    }
    return undefined;
}

function asActClaims(c: Record<string, unknown>): ActClaims | undefined {
    if (isString(c.iss) && isString(c.sub) && isString(c.exec_id) && isInteger(c.exp)
        && (c.tenant_id === undefined || isString(c.tenant_id))
        && (c.act_sub === undefined || isString(c.act_sub))) {
        return c as unknown as ActClaims;
    }
    return undefined;
}

/** The shared verifier: the seven checks of RFC Appendix G.4. */
export class Verifier {
    private actGrace?: (act: ActClaims, now: number) => boolean;

    constructor(
        private readonly config: VerifierConfig,
        private readonly keys: IssuerKeys,
        private readonly replay: ReplayStore,
    ) {}

    /** Accept an expired act token when `grace` says its run is within its grace. */
    withActGrace(grace: (act: ActClaims, now: number) => boolean): Verifier {
        this.actGrace = grace;
        return this;
    }

    /** Run the seven checks over `envelope` for `request`, received at `now` (Unix seconds). */
    async verify(envelope: ServiceEnvelope, request: Request, now: number): Promise<VerifiedCaller> {
        const claims = this.checkToken(envelope.security_token);
        this.checkClaims(claims, now);
        const message = await checkEnvelopeSignature(envelope, claims.cnf.jkt);
        const digest = createHash('sha256').update(message).digest('hex');
        this.checkFreshness(envelope, claims.jti, digest, now);
        checkBinding(envelope, request);
        if (!this.config.roles.permits(claims.role, envelope.path_or_rpc)) {
            throw new Refusal('role', `role ${claims.role} may not call ${envelope.path_or_rpc}`);
        }
        const act = envelope.act_token === undefined
            ? undefined
            : this.checkAct(claims, envelope.act_token, request, now);
        return { claims, act, envelopeDigest: digest };
    }

    /**
     * The attestation's proof of possession, on the attestation route only:
     * no token, no act token, signed by the key it carries, fresh, unseen and
     * bound to the request. Answers the key.
     */
    async verifyPossession(envelope: ServiceEnvelope, request: Request, now: number): Promise<Uint8Array> {
        if (request.pathOrRpc !== SERVICE_ATTEST_PATH) {
            throw new Refusal('token_signature',
                `an envelope with no token is taken only on ${SERVICE_ATTEST_PATH}, not ${request.pathOrRpc}`);
        }
        if (envelope.security_token !== '' || envelope.act_token !== undefined) {
            throw new Refusal('token_signature', 'a proof of possession carries no token and no act token');
        }
        const message = await checkEnvelopeSignature(envelope, undefined);
        const digest = createHash('sha256').update(message).digest('hex');
        this.checkFreshness(envelope, 'attest', digest, now);
        checkBinding(envelope, request);
        return publicKey(envelope);
    }

    /** Verify a token's signature by `alg`, and by a published key of its type only. */
    private verifyJwt(jwt: Jwt, alg: TokenAlgorithm, check: Check): void {
        const kid = jwt.header.kid;
        if (!isString(kid)) throw new Refusal(check, 'the token names no kid');
        const key = this.keys.key(kid);
        if (!key) throw new Refusal(check, `the issuer publishes no key ${kid}`);
        const { keyType, digest } = TOKEN_ALGORITHMS[alg];
        if (key.asymmetricKeyType !== keyType) {
            throw new Refusal(check, `alg ${alg}, but key ${kid} is of type ${String(key.asymmetricKeyType)}`);
        }
        if (!verifySignature(digest, jwt.signingInput, key, jwt.signature)) {
            throw new Refusal(check, 'signature: the token does not verify');
        }
    }

    private checkToken(token: string): ServiceClaims {
        if (token === '') throw new Refusal('token_signature', 'the envelope carries no token');
        const jwt = parseJwt(token);
        if (!jwt) throw new Refusal('token_signature', 'not a JWT');
        if (jwt.header.alg !== 'RS256') throw new Refusal('token_signature', `alg ${String(jwt.header.alg)}, not RS256`);
        if (jwt.header.typ !== SERVICE_TOKEN_TYP) {
            throw new Refusal('token_signature', `typ ${String(jwt.header.typ)}, not ${SERVICE_TOKEN_TYP}`);
        }
        this.verifyJwt(jwt, 'RS256', 'token_signature');
        const claims = asServiceClaims(jwt.claims);
        if (!claims) throw new Refusal('token_claims', 'claims: not a service token');
        return claims;
    }

    private checkClaims(claims: ServiceClaims, now: number): void {
        if (claims.iss !== this.config.issuer) {
            throw new Refusal('token_claims', `iss ${claims.iss}, not ${this.config.issuer}`);
        }
        const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
        if (!aud.includes(this.config.receiver)) {
            throw new Refusal('token_claims', `aud ${JSON.stringify(aud)} does not name ${this.config.receiver}`);
        }
        if (claims.exp <= now) throw new Refusal('token_claims', `expired at ${claims.exp}`);
        if (claims.iat > now + MAX_SKEW_SECONDS) throw new Refusal('token_claims', `issued in the future, ${claims.iat}`);
        if (claims.exp - claims.iat > MAX_TOKEN_LIFETIME_SECONDS) {
            throw new Refusal('token_claims', `lives ${claims.exp - claims.iat} s, over ${MAX_TOKEN_LIFETIME_SECONDS}`);
        }
    }

    private checkFreshness(envelope: ServiceEnvelope, jti: string, digest: string, now: number): void {
        if (Math.abs(now - envelope.timestamp) > MAX_SKEW_SECONDS) {
            throw new Refusal('freshness', `timestamp ${envelope.timestamp} is not within ${MAX_SKEW_SECONDS} s of ${now}`);
        }
        // Remembered while freshness still admits the envelope, through
        // now === timestamp + MAX_SKEW_SECONDS: a store drops a key at
        // expiresAt, so the record ends one second after that.
        if (!this.replay.firstUse(`${jti}:${digest}`, now, envelope.timestamp + MAX_SKEW_SECONDS + 1)) {
            throw new Refusal('freshness', 'the envelope was already used');
        }
    }

    private checkAct(claims: ServiceClaims, actToken: string, request: Request, now: number): ActClaims {
        if (!this.config.roles.mayAct(claims.role)) {
            throw new Refusal('act_token', `role ${claims.role} may not act for a run`);
        }
        const jwt = parseJwt(actToken);
        if (!jwt) throw new Refusal('act_token', 'not a JWT');
        // RFC sections 4.2.1 and 7.2.2: a security token is one of the two.
        // A service token (Appendix G.1) is RS256 alone.
        const { alg } = jwt.header;
        if (alg !== 'RS256' && alg !== 'EdDSA') {
            throw new Refusal('act_token', `alg ${String(alg)}, neither RS256 nor EdDSA`);
        }
        if (jwt.header.typ !== undefined && jwt.header.typ !== 'JWT') {
            throw new Refusal('act_token', `typ ${String(jwt.header.typ)} is not a run's security token`);
        }
        this.verifyJwt(jwt, alg, 'act_token');
        const act = asActClaims(jwt.claims);
        if (!act) throw new Refusal('act_token', "claims: not a run's security token");
        if (act.iss !== this.config.issuer) throw new Refusal('act_token', `iss ${act.iss}, not ${this.config.issuer}`);
        if (act.exp <= now && !(this.actGrace?.(act, now) ?? false)) {
            throw new Refusal('act_token', `expired at ${act.exp}`);
        }
        if (request.tenantId !== undefined && act.tenant_id !== request.tenantId) {
            throw new Refusal('act_token', `the request names tenant ${request.tenantId}, the act token ${String(act.tenant_id)}`);
        }
        if (request.executionId !== undefined && act.exec_id !== request.executionId) {
            throw new Refusal('act_token', `the request names execution ${request.executionId}, the act token ${act.exec_id}`);
        }
        return act;
    }
}

function publicKey(envelope: ServiceEnvelope): Uint8Array {
    const key = Buffer.from(envelope.public_key, 'base64url');
    if (key.length !== 32 || key.toString('base64url') !== envelope.public_key) {
        throw new Refusal('envelope_signature', 'public_key is not 32 bytes of base64url');
    }
    return new Uint8Array(key);
}

async function checkEnvelopeSignature(envelope: ServiceEnvelope, jkt: string | undefined): Promise<Uint8Array> {
    if (envelope.protocol !== SERVICE_PROTOCOL) {
        throw new Refusal('envelope_signature', `protocol ${envelope.protocol}, not ${SERVICE_PROTOCOL}`);
    }
    const key = publicKey(envelope);
    if (jkt !== undefined && ed25519Thumbprint(key) !== jkt) {
        throw new Refusal('envelope_signature', 'public_key is not the key the token is bound to (cnf.jkt)');
    }
    const signature = Buffer.from(envelope.signature, 'base64');
    if (signature.length !== 64) throw new Refusal('envelope_signature', 'signature is not 64 bytes of base64');
    let message: Uint8Array;
    try {
        message = serviceCanonicalMessage(envelope);
    } catch (e) {
        throw new Refusal('envelope_signature', String(e));
    }
    const ok = verifyEd25519(signature, message, key);
    if (!ok) throw new Refusal('envelope_signature', 'the signature does not verify');
    return message;
}

function checkBinding(envelope: ServiceEnvelope, request: Request): void {
    if (envelope.method !== request.method) {
        throw new Refusal('binding', `method ${envelope.method}, the request's ${request.method}`);
    }
    if (envelope.path_or_rpc !== request.pathOrRpc) {
        throw new Refusal('binding', `path_or_rpc ${envelope.path_or_rpc}, the request's ${request.pathOrRpc}`);
    }
    if (envelope.payload_digest !== payloadDigest(request.body)) {
        throw new Refusal('binding', "payload_digest is not the body's");
    }
}
