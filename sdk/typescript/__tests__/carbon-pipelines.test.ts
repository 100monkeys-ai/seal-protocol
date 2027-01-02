/**
 * This repository's Carbon pipeline (zaru ITEM-1132; Carbon Forge ADR-0216,
 * ADR-0217 D2.2 and D4; zaru ADR-0229).
 *
 * `.carbon/pipelines/seal-protocol-ci.yaml` is the checks of
 * `.github/workflows/*.yml` translated onto AEGIS: one inline manifest that
 * Carbon Forge dispatches on every landing and every cut, and on a lane only
 * when asked (`on: manual`), never on each of its patches. These
 * tests read it as Carbon Forge's pipeline reader takes it: exactly the keys
 * `name`, `on`, `concurrency` and `spec`, `name` the file's, `spec` an inline
 * manifest of kind Workflow. The pipeline is named for the tree, because a
 * pipeline name is unique in a workspace (Carbon SCM R12.1) and
 * aegis-orchestrator's is `ci`.
 *
 * Every job of every GitHub workflow is in JOBS: translated, naming the
 * states that run it, or not yet or kept on GitHub, naming why. A job added
 * to a workflow without its entry fails here, as does an entry naming a job or
 * a state that is not there. ci.yml's test matrix is one state per Node line, the engines
 * floor and .nvmrc, each in that line's image (node-version.test.ts holds
 * the matrix itself to the same two).
 */
import { describe, expect, it } from '@jest/globals';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import yaml from 'js-yaml';

const sdk = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const repo = path.resolve(sdk, '../..');
const read = (file: string) => readFileSync(path.join(repo, file), 'utf8');
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const load = (file: string): any => yaml.safeLoad(read(file));

const PIPELINE = 'seal-protocol-ci';

const major = readFileSync(path.join(sdk, '.nvmrc'), 'utf8').trim();
const floor = String(JSON.parse(readFileSync(path.join(sdk, 'package.json'), 'utf8')).engines.node).replace(
    /^>=/,
    '',
);
const nodeLines = [...new Set([floor, major])];

type Job = { states: string[] } | { notYet: string } | { github: string };

/** Every job of .github/workflows, by workflow file and job id. */
const JOBS: Record<string, Job> = {
    'ci.yml lint-and-build': { states: ['LINT_AND_BUILD'] },
    'ci.yml test': { states: nodeLines.map((n) => `TEST_NODE_${n}`) },
    'ci.yml python-test': { states: ['PYTHON_TEST'] },
    'security.yml pip-audit': { states: ['PIP_AUDIT'] },
    'security.yml npm-audit': { states: ['NPM_AUDIT'] },
    'codeql.yml codeql': {
        github: 'the licence of CodeQL allows it in a pipeline only for open source hosted on GitHub.com; it scans each cut on the mirror, after the cutover too (ADR-0229 D1.6, zaru ITEM-719)',
    },
    'npm-publish.yml verify': {
        notYet: 'runs on a version tag only, ahead of the GitHub Packages publish it guards, and moves with that publish at the cutover',
    },
    'npm-publish.yml publish': {
        notYet: 'publishing to GitHub Packages waits for the cutover (ADR-0229 D2)',
    },
    'npm-publish.yml release': {
        notYet: 'creates the GitHub release, which stays on GitHub until the cutover',
    },
};

const pipeline = () => load(`.carbon/pipelines/${PIPELINE}.yaml`);
const states = () => pipeline().spec.spec.states as Record<string, Record<string, unknown>>;

const githubJobs = (): string[] =>
    readdirSync(path.join(repo, '.github/workflows'))
        .filter((f) => /\.ya?ml$/.test(f))
        .sort()
        .flatMap((file) => Object.keys(load(`.github/workflows/${file}`).jobs).map((job) => `${file} ${job}`));

describe(PIPELINE, () => {
    // Under `set -e` a command in front of `&&` may fail without ending the
    // script: a step whose copy of the tree failed on one file went on in a
    // folder without its files, and failed later with a sentence about another
    // thing. So the copy stands on a line of its own.
    it('copies its tree in no step in front of &&', () => {
        const hidden = read(`.carbon/pipelines/${PIPELINE}.yaml`)
            .split('\n')
            .map((line) => line.trim())
            .filter((line) => line.startsWith('cp ') && line.includes('&&'));
        expect(hidden).toEqual([]);
    });

    it('is the only pipeline of this tree', () => {
        expect(readdirSync(path.join(repo, '.carbon/pipelines')).sort()).toEqual([`${PIPELINE}.yaml`]);
    });

    it('has the envelope Carbon Forge reads', () => {
        const p = pipeline();
        expect(Object.keys(p).sort()).toEqual(['concurrency', 'name', 'on', 'spec']);
        expect(p.name).toBe(PIPELINE);
        expect(p.spec.kind).toBe('Workflow');
    });

    // A cut's candidate starts a run, so what is cut has been tested. A
    // landing and the cut itself start none (zaru ITEM-1341).
    it('runs on every candidate of a cut, and on a lane only when asked', () => {
        const on = pipeline().on as Record<string, Record<string, unknown> | null>;
        expect(Object.keys(on).sort()).toEqual(['cut.prepared', 'manual']);
        for (const [event, filters] of Object.entries(on)) {
            expect(`${event}: ${JSON.stringify(filters ?? {})}`).toBe(`${event}: {}`);
        }
    });

    // A cut reaches GitHub as a push to main, and is compared with this
    // pipeline's run of it until the cutover (Carbon Forge ADR-0229 D2). A
    // commit with one side missing keeps the tree from cutting over (D3), so
    // neither workflow that is compared may skip a push for its paths.
    it('has a GitHub result on every push to main', () => {
        for (const file of ['ci.yml', 'security.yml']) {
            const on = load(`.github/workflows/${file}`).on as Record<string, unknown>;
            expect({ file, push: on.push }).toEqual({ file, push: { branches: ['main'] } });
        }
    });

    it('starts every state from START', () => {
        expect(pipeline().spec.spec.initial_state).toBe('START');
        const all = states();
        expect(Object.keys(all)).toContain('START');
        for (const [name, state] of Object.entries(all)) {
            if (name === 'START') continue;
            const needs = (state.needs ?? []) as string[];
            expect(`${name} needs ${needs.length}`).not.toBe(`${name} needs 0`);
            for (const need of needs) {
                expect(`${name} needs ${need}: ${need in all}`).toBe(`${name} needs ${need}: true`);
            }
        }
    });

    it('gives every GitHub job its states or a reason', () => {
        const jobs = githubJobs();
        expect(jobs.filter((job) => !(job in JOBS))).toEqual([]);
        expect(Object.keys(JOBS).filter((job) => !jobs.includes(job))).toEqual([]);
        const all = states();
        for (const [job, what] of Object.entries(JOBS)) {
            if ('states' in what) {
                expect(what.states.length).toBeGreaterThan(0);
                expect(what.states.filter((s) => !(s in all)).map((s) => `${job}: ${s}`)).toEqual([]);
            } else {
                expect(('github' in what ? what.github : what.notYet).trim()).not.toBe('');
            }
        }
    });

    // The cutover removes the workflows whose jobs run on Carbon. CodeQL has
    // no such job, so it needs a file of its own that starts by itself.
    // Removing that file fails here, so the scan cannot end unnoticed.
    it('keeps CodeQL on GitHub, in a workflow that needs no other', () => {
        const { on, jobs } = load('.github/workflows/codeql.yml');
        expect(Object.keys(on).sort()).toEqual(['pull_request', 'push', 'schedule']);
        expect(on.push).toEqual({ branches: ['main'] });
        expect(Object.keys(jobs)).toEqual(['codeql']);

        const { steps, permissions, ...job } = jobs.codeql;
        expect(Object.keys(job).sort()).toEqual(['name', 'runs-on']);
        expect(permissions['security-events']).toBe('write');
        expect(steps.map((s: { uses: string }) => s.uses.split('@')[0])).toEqual([
            'actions/checkout',
            'github/codeql-action/init',
            'github/codeql-action/analyze',
        ]);
        expect(steps[1].with.languages.split(',').sort()).toEqual(['actions', 'javascript-typescript', 'python']);
    });

    it('tests each Node line in its own image, and runs every other Node job on .nvmrc', () => {
        const all = states();
        for (const n of nodeLines) {
            expect(all[`TEST_NODE_${n}`]?.image).toMatch(
                new RegExp(`^ghcr\\.io/100monkeys-ai/mirror/public\\.ecr\\.aws/docker/library/node:${n}-[a-z-]+@sha256:[0-9a-f]{64}$`),
            );
        }
        for (const name of ['LINT_AND_BUILD', 'NPM_AUDIT']) {
            expect(all[name].image).toMatch(new RegExp(`/library/node:${major}-[a-z-]+@sha256:`));
        }
    });

    // pip-audit audits pip itself, and the pinned Python image's pip has
    // published advisories (zaru ITEM-1341).
    it('upgrades pip before pip-audit audits it', () => {
        const command = (states().PIP_AUDIT.command as string[]).join('\n');
        const upgrade = command.indexOf('pip install --upgrade pip\n');
        expect(upgrade).toBeGreaterThanOrEqual(0);
        expect(upgrade).toBeLessThan(command.search(/^\s*pip-audit$/m));
    });

    // The engine can bind an empty folder where the tree should be, and says
    // nothing: the copy then succeeds and a check over no file ends green. So
    // each step looks first, and prints how many files it sees. To go once
    // AEGIS itself refuses such a step (zaru ITEM-2026).
    it('makes every step look for its tree before anything else', () => {
        const first = [
            'set -eu',
            `trap 'echo "memory-peak $(cat /sys/fs/cgroup/memory.peak || echo unknown)"' EXIT`,
            '[ -n "$(ls -A /workspace)" ] || { echo "the tree is not mounted"; exit 1; }',
            'echo "tree-files $(find /workspace ! -type d | wc -l)"',
        ];
        const steps = Object.entries(states()).filter(([, state]) => state.kind === 'ContainerRun');
        expect(steps.length).toBeGreaterThan(0);
        for (const [name, state] of steps) {
            const lines = (state.command as string[]).join('\n').split('\n').slice(0, first.length);
            expect({ name, lines }).toEqual({ name, lines: first });
        }
    });

    // Every image a state or service pulls is ours or our mirror's, or a
    // template naming a built image.
    it('pulls every image from our registry', () => {
        const refused: string[] = [];
        const walk = (v: unknown, at: string) => {
            if (Array.isArray(v)) {
                v.forEach((x, i) => walk(x, `${at}[${i}]`));
            } else if (v && typeof v === 'object') {
                for (const [k, x] of Object.entries(v)) {
                    if (
                        k === 'image' &&
                        typeof x === 'string' &&
                        !x.includes('{{') &&
                        !x.startsWith('ghcr.io/100monkeys-ai/')
                    ) {
                        refused.push(`${at}.${k}: ${x}`);
                    }
                    walk(x, `${at}.${k}`);
                }
            }
        };
        walk(pipeline().spec, 'spec');
        expect(refused).toEqual([]);
    });
});
