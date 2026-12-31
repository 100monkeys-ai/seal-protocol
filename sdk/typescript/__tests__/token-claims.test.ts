/**
 * The specification says which Security Token claims an issuer includes.
 *
 * `jti` SHOULD be in every Security Token, since a receiver can only track
 * replays of a token it can name. The specification listed it as optional,
 * for revocation alone, beside a gateway requirement to reject a `jti` it has
 * already seen.
 */
import { describe, expect, it } from '@jest/globals';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const spec = readFileSync(path.join(repo, 'RFC/seal-v1-specification.md'), 'utf8');

/** The claims section 4.2.2 lists under `heading`, one line each. */
function claimsUnder(heading: string): string[] {
    const section = spec.split('#### 4.2.2. JWT Claims')[1]?.split('#### 4.2.3.')[0] ?? '';
    const group = section.split(`**${heading}**:`)[1]?.split('\n**')[0] ?? '';
    return group.split('\n').filter((line) => line.startsWith('- '));
}

describe('the Security Token claims of section 4.2.2', () => {
    it('recommend jti, for replay tracking within the token lifetime', () => {
        const [jti, ...others] = claimsUnder('Recommended Claims');
        expect(others).toEqual([]);
        expect(jti).toMatch(/^- `jti` \(JWT ID, SHOULD\)/);
        expect(jti).toContain('#91-replay-attack-prevention');
    });

    it('do not list jti as optional', () => {
        const optional = claimsUnder('Optional Claims');
        expect(optional.length).toBeGreaterThan(0);
        expect(optional.filter((line) => line.includes('`jti`'))).toEqual([]);
    });
});
