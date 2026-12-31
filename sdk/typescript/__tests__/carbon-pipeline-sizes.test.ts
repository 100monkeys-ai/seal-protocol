/**
 * What this repository's Carbon pipeline asks of the server it lands on (zaru
 * ITEM-1939).
 *
 * AEGIS gives a step to whichever server's worker asks first. Three of our
 * four servers have 2 CPUs and 7 GB and also run production, so the steps that
 * can run at one time must together fit beside it.
 */
import { describe, expect, it } from '@jest/globals';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import yaml from 'js-yaml';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

/** The most the steps that can run at one time may ask for together. */
const MOST_MEMORY_MIB = 3072;
const MOST_CPU_MILLICORES = 2500;

type State = { kind: string; needs?: string[]; resources?: { cpu?: number; memory?: string; timeout?: string } };

const workflow = (): { timeout?: string; states: Record<string, State> } =>
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (yaml.safeLoad(readFileSync(path.join(repo, '.carbon/pipelines/seal-protocol-ci.yaml'), 'utf8')) as any).spec.spec;

const states = (): Record<string, State> => workflow().states;

const mebibytes = (memory: string | undefined): number => {
    const found = /^(\d+)(Mi|Gi)$/.exec(memory ?? '');
    if (!found) throw new Error(`memory '${memory}' is not a number of Mi or Gi`);
    return Number(found[1]) * (found[2] === 'Gi' ? 1024 : 1);
};

/** The states `name` waits for, directly or through others. */
const waitsFor = (all: Record<string, State>, name: string): Set<string> => {
    const found = new Set<string>();
    const pending = [...(all[name].needs ?? [])];
    while (pending.length > 0) {
        const next = pending.pop() as string;
        if (found.has(next)) continue;
        found.add(next);
        pending.push(...(all[next].needs ?? []));
    }
    return found;
};

/** Every set of steps that can run at one time: none waits for another. */
const together = (all: Record<string, State>): string[][] => {
    let sets: string[][] = [[]];
    for (const name of Object.keys(all).filter((n) => all[n].kind === 'ContainerRun')) {
        const joined = sets
            .filter((set) => set.every((o) => !waitsFor(all, name).has(o) && !waitsFor(all, o).has(name)))
            .map((set) => [...set, name]);
        sets = [...sets, ...joined];
    }
    return sets;
};

describe('what seal-protocol-ci asks of its server', () => {
    it('names the CPU, the memory and the time limit of every step', () => {
        for (const [name, state] of Object.entries(states())) {
            if (state.kind !== 'ContainerRun') continue;
            const { cpu, memory, timeout } = state.resources ?? {};
            expect({ name, cpu: typeof cpu, timeout: typeof timeout }).toEqual({
                name,
                cpu: 'number',
                timeout: 'string',
            });
            expect(mebibytes(memory)).toBeGreaterThan(0);
        }
    });

    it('never asks for more at one time than a small server holds beside production', () => {
        const all = states();
        const over = together(all)
            .map((set) => ({
                set,
                memory: set.reduce((sum, name) => sum + mebibytes(all[name].resources?.memory), 0),
                cpu: set.reduce((sum, name) => sum + (all[name].resources?.cpu ?? 0), 0),
            }))
            .filter(({ memory, cpu }) => memory > MOST_MEMORY_MIB || cpu > MOST_CPU_MILLICORES);
        expect(over).toEqual([]);
    });

    // Its `memory-peak` was the whole of 512 MiB in two runs of three on
    // 2026-12-24, so what it needs may be more.
    it('gives the npm audit room above what it was seen to use', () => {
        expect(mebibytes(states().NPM_AUDIT.resources?.memory)).toBe(1024);
    });

    // The hours a step waits for room count against the run, and a run that
    // names no limit has six (AEGIS ADR-015, Update of 2026-12-23).
    it('lets the run wait for room for twelve hours', () => {
        expect(workflow().timeout).toBe('12h');
    });

    // Held back by a failed check, an audit has no result to compare with
    // GitHub's, where it waits for none (zaru ITEM-158).
    it('starts every audit by itself, as its GitHub job does', () => {
        const all = states();
        for (const name of ['NPM_AUDIT', 'PIP_AUDIT']) {
            expect({ name, needs: all[name].needs }).toEqual({ name, needs: ['START'] });
        }
    });

    // An advisory published today fails an audit with nothing broken here.
    it('holds no step back for an audit', () => {
        const all = states();
        for (const name of Object.keys(all)) {
            const audits = [...waitsFor(all, name)].filter((need) => need.endsWith('_AUDIT'));
            expect({ name, audits }).toEqual({ name, audits: [] });
        }
    });
});
