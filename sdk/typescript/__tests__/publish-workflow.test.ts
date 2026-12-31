/**
 * The shape of npm-publish.yml (zaru ITEM-1937).
 *
 * This test fails when:
 *
 * - the workflow grants write access to every job, or the jobs' own grants
 *   are anything but `packages` for publish and `contents` for release;
 * - a checkout keeps credentials;
 * - the job that is given the registry token restores a cache, installs
 *   with install scripts on, or publishes with lifecycle scripts on
 *   (package.json's `prepare` builds, so the build is its own step);
 * - the token is given to any step but the one that publishes.
 *
 * It reads the YAML line by line, as node-version.test.ts reads its files.
 */
import { describe, expect, it } from '@jest/globals';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const sdk = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const repo = path.resolve(sdk, '../..');
const FILE = '.github/workflows/npm-publish.yml';
const text = readFileSync(path.join(repo, FILE), 'utf8').split(/\r?\n/);

/** The lines before `jobs:`, and each job's lines by its id. */
function parts(): { head: string[]; jobs: Record<string, string[]> } {
    const at = text.indexOf('jobs:');
    const jobs: Record<string, string[]> = {};
    let id: string | null = null;
    for (const line of text.slice(at + 1)) {
        const m = /^ {2}([A-Za-z0-9_-]+):\s*$/.exec(line);
        if (m) {
            id = m[1];
            jobs[id] = [];
        } else if (id !== null) {
            jobs[id].push(line);
        }
    }
    return { head: text.slice(0, at), jobs };
}

const { head, jobs } = parts();

/** What a `permissions:` mapping at this indent grants write access to. */
function writes(lines: string[], indent: string): string[] {
    const start = lines.indexOf(`${indent}permissions:`);
    const out: string[] = [];
    if (start === -1) return out;
    const entry = new RegExp(`^${indent}  ([a-z-]+): ([a-z]+)\\s*$`);
    for (const line of lines.slice(start + 1)) {
        const m = entry.exec(line);
        if (!m) break;
        if (m[2] === 'write') out.push(m[1]);
    }
    return out;
}

/** A job's steps, each as its lines. */
function steps(lines: string[]): string[][] {
    const out: string[][] = [];
    for (const line of lines) {
        if (/^ {6}- /.test(line)) out.push([]);
        if (out.length > 0) out[out.length - 1].push(line);
    }
    return out;
}

describe('npm-publish.yml', () => {
    it('grants write access to the job that needs it, alone', () => {
        expect(writes(head, '')).toEqual([]);
        const granted: Record<string, string[]> = {};
        for (const [id, lines] of Object.entries(jobs)) granted[id] = writes(lines, '    ');
        expect(granted).toEqual({ verify: [], publish: ['packages'], release: ['contents'] });
    });

    it('has no checkout that keeps credentials', () => {
        for (const [id, lines] of Object.entries(jobs)) {
            const checkouts = lines.filter((l) => /uses: actions\/checkout@/.test(l)).length;
            const without = lines.filter((l) => /^\s+persist-credentials: false\s*$/.test(l)).length;
            expect({ id, without }).toEqual({ id, without: checkouts });
        }
    });

    it('restores no cache and runs no install or lifecycle script in the job with the registry token', () => {
        const holders = Object.keys(jobs).filter((id) => jobs[id].some((l) => l.includes('NODE_AUTH_TOKEN')));
        expect(holders).toEqual(['publish']);
        const lines = jobs.publish;
        expect(lines.filter((l) => /^\s+cache(-dependency-path)?:/.test(l))).toEqual([]);
        const npm = lines.map((l) => l.trim()).filter((l) => /^(run: )?npm (ci|install|publish)\b/.test(l));
        expect(npm.some((l) => l.startsWith('run: npm ci '))).toBe(true);
        for (const line of npm) expect(line).toMatch(/ --ignore-scripts\b/);
    });

    it('gives the registry token to the step that publishes, alone', () => {
        const holders = steps(jobs.publish).filter((s) => s.some((l) => l.includes('NODE_AUTH_TOKEN')));
        expect(holders).toHaveLength(1);
        const run = holders[0].map((l) => l.trim()).filter((l) => l.startsWith('run:'));
        expect(run).toEqual(['run: npm publish --ignore-scripts --tag beta']);
    });
});
