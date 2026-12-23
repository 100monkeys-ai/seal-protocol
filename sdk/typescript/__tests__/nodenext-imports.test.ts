/**
 * The SDK loads under Node's own ESM resolution (`module`/`moduleResolution`
 * Node16 or NodeNext), not only under a bundler.
 *
 * package.json says `"type": "module"`, so Node loads `dist/*.js` as ES
 * modules, and an ES module's relative import names its file in full:
 * `./crypto.js`, never `./crypto`. The SDK was built with
 * `moduleResolution: bundler`, which accepts the extensionless form, so tsc
 * emitted `dist/index.js` with `export * from './client'` and Node refused it
 * (ERR_MODULE_NOT_FOUND). A consumer that type-checks with Node16 or NodeNext,
 * such as aegis-temporal-worker vendoring `service.ts` (zaru ITEM-1463), got
 * TS2835 on every relative import.
 *
 * This test compiles `src/` under NodeNext and asserts no diagnostics, checks
 * that the package's own tsconfig builds that way, and that every relative
 * specifier in `src/` ends in `.js`.
 */
import { describe, expect, it } from '@jest/globals';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const sdk = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const src = path.join(sdk, 'src');
const sources = readdirSync(src)
    .filter((f) => f.endsWith('.ts') && !f.endsWith('.d.ts'))
    .map((f) => path.join(src, f));

function parsedConfig(): ts.ParsedCommandLine {
    const file = path.join(sdk, 'tsconfig.json');
    const read = ts.readConfigFile(file, ts.sys.readFile);
    if (read.error) throw new Error(ts.flattenDiagnosticMessageText(read.error.messageText, '\n'));
    return ts.parseJsonConfigFileContent(read.config, ts.sys, sdk);
}

function relativeSpecifiers(file: string): string[] {
    return ts.preProcessFile(readFileSync(file, 'utf8'), true, true).importedFiles
        .map((f) => f.fileName)
        .filter((spec) => spec.startsWith('./') || spec.startsWith('../'));
}

describe('NodeNext module resolution', () => {
    it('the package builds with module and moduleResolution NodeNext', () => {
        const { options } = parsedConfig();
        expect(options.module).toBe(ts.ModuleKind.NodeNext);
        expect(options.moduleResolution).toBe(ts.ModuleResolutionKind.NodeNext);
    });

    it('every relative import and export in src names its .js file', () => {
        const bare: string[] = [];
        for (const file of sources) {
            for (const spec of relativeSpecifiers(file)) {
                if (!spec.endsWith('.js')) bare.push(`${path.basename(file)}: ${spec}`);
            }
        }
        expect(sources.length).toBeGreaterThan(0);
        expect(bare).toEqual([]);
    });

    it('src type-checks under NodeNext with no diagnostics', () => {
        const { options } = parsedConfig();
        const program = ts.createProgram(sources, {
            ...options,
            module: ts.ModuleKind.NodeNext,
            moduleResolution: ts.ModuleResolutionKind.NodeNext,
            noEmit: true,
            declaration: false,
        });
        const messages = ts.getPreEmitDiagnostics(program).map((d) => {
            const where = d.file ? `${path.relative(sdk, d.file.fileName)}: ` : '';
            return `${where}TS${d.code} ${ts.flattenDiagnosticMessageText(d.messageText, ' ')}`;
        });
        expect(messages).toEqual([]);
    });
});
