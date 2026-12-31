import {
    createPrivateKey,
    createPublicKey,
    generateKeyPairSync,
    sign as ed25519Sign,
    verify as ed25519Verify,
    KeyObject,
} from 'node:crypto';

/** DER of a PKCS #8 Ed25519 private key, less its 32-byte seed (RFC 8410). */
const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
/** DER of an SPKI Ed25519 public key, less its 32 bytes (RFC 8410). */
const SPKI_ED25519_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

function privateKeyOf(seed: Uint8Array): KeyObject {
    return createPrivateKey({
        key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
        format: 'der',
        type: 'pkcs8',
    });
}

function publicKeyBytesOf(privateKey: KeyObject): Uint8Array {
    const jwk = createPublicKey(privateKey).export({ format: 'jwk' });
    return new Uint8Array(Buffer.from(jwk.x as string, 'base64url'));
}

/**
 * Whether `signature` is the Ed25519 signature (RFC 8032) of `message` by
 * the 32-byte `publicKey`, through Node's own implementation. A signature
 * whose S is not below the group order, a key or signature of the wrong
 * length, or a key that is no curve point, is refused.
 */
export function verifyEd25519(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
    if (signature.length !== 64 || publicKey.length !== 32) {
        return false;
    }
    try {
        const key = createPublicKey({
            key: Buffer.concat([SPKI_ED25519_PREFIX, publicKey]),
            format: 'der',
            type: 'spki',
        });
        return ed25519Verify(null, message, key, signature);
    } catch {
        return false;
    }
}

/**
 * Manages ephemeral Ed25519 cryptographic keys for the SEAL Protocol.
 * Keys are generated dynamically and stored only in memory per execution
 * for high security according to the SEAL spec.
 */
export class Ed25519Key {
    private privateKey: Uint8Array | null = null;
    private publicKey: Uint8Array | null = null;

    private constructor() { }

    /**
     * Generate a new ephemeral Ed25519 keypair.
     */
    public static async generate(): Promise<Ed25519Key> {
        const key = new Ed25519Key();
        const { privateKey } = generateKeyPairSync('ed25519');
        const jwk = privateKey.export({ format: 'jwk' });
        key.privateKey = new Uint8Array(Buffer.from(jwk.d as string, 'base64url'));
        key.publicKey = publicKeyBytesOf(privateKey);
        return key;
    }

    /**
     * The keypair of a 32-byte Ed25519 seed: a service's persistent key, read
     * from where the service keeps it. The seed is copied; the caller's bytes
     * are left as they are.
     */
    public static async fromSeed(seed: Uint8Array): Promise<Ed25519Key> {
        if (seed.length !== 32) {
            throw new Error('An Ed25519 seed is 32 bytes');
        }
        const key = new Ed25519Key();
        key.privateKey = Uint8Array.from(seed);
        key.publicKey = publicKeyBytesOf(privateKeyOf(key.privateKey));
        return key;
    }

    /**
     * Produce an Ed25519 signature of the given canonical message bytes.
     */
    public async sign(message: Uint8Array): Promise<Uint8Array> {
        if (!this.privateKey) {
            throw new Error("Private key has been erased or is not initialized");
        }
        return new Uint8Array(ed25519Sign(null, message, privateKeyOf(this.privateKey)));
    }

    /**
     * Produce a base64 encoded Ed25519 signature.
     */
    public async signBase64(message: Uint8Array): Promise<string> {
        const signature = await this.sign(message);
        return Buffer.from(signature).toString('base64');
    }

    /**
     * Get the public key in raw binary format.
     */
    public getPublicKeyBytes(): Uint8Array {
        if (!this.publicKey) {
            throw new Error("Public key has been erased or is not initialized");
        }
        return this.publicKey;
    }

    /**
     * Get the public key encoded in base64 format.
     */
    public getPublicKeyBase64(): string {
        return Buffer.from(this.getPublicKeyBytes()).toString('base64');
    }

    /**
     * Erase the memory storing the keys.
     */
    public erase(): void {
        if (this.privateKey) {
            this.privateKey.fill(0);
            this.privateKey = null;
        }
        if (this.publicKey) {
            this.publicKey.fill(0);
            this.publicKey = null;
        }
    }
}
