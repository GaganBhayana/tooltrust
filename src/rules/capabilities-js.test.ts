import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { JS_CAPABILITY_RULES, JS_TOO_LONG_RULE, MAX_JS_SOURCE_LENGTH, scanJsCapabilities } from './capabilities-js.ts';

/** `rule@line` for each finding, in report order. */
const hits = (source: string) => scanJsCapabilities(source).map((f) => `${f.ruleId}@${f.evidence.line}`);

// Source snippets are inert test strings; nothing here is executed.
const DETECTED: readonly { name: string; source: string; expected: readonly string[] }[] = [
  { name: 'require child_process', source: "const cp = require('child_process');\ncp.execSync('ls');", expected: ['capability.shell@1', 'capability.shell@2'] },
  { name: 'import node:child_process', source: "import { spawn } from 'node:child_process';\n\nspawn('git', ['status']);", expected: ['capability.shell@1', 'capability.shell@3'] },
  { name: 'escaped module name', source: "require('child\\x5fprocess').exec(cmd);", expected: ['capability.shell@1'] },
  { name: 'eval', source: 'const x = 1;\neval(code);', expected: ['capability.eval@2'] },
  { name: 'indirect eval', source: 'const run = (0, eval);', expected: ['capability.eval@1'] },
  { name: 'new Function', source: "const f = new Function('a', body);", expected: ['capability.eval@1'] },
  { name: 'string timer', source: "setTimeout('tick()', 10);", expected: ['capability.eval@1'] },
  { name: 'vm module', source: "import vm from 'node:vm';", expected: ['capability.eval@1'] },
  { name: 'fs write', source: "import { writeFileSync } from 'node:fs';\nwriteFileSync(p, data);", expected: ['capability.fs-write@2'] },
  { name: 'fs/promises member call', source: "import fsp from 'fs/promises';\nawait fsp.rm(dir, { recursive: true });", expected: ['capability.fs-write@2'] },
  { name: 'fetch', source: "const res = await fetch(url);", expected: ['capability.network@1'] },
  { name: 'https module', source: "const https = require('https');\nhttps.get(url);", expected: ['capability.network@1'] },
  { name: 'websocket', source: 'const ws = new WebSocket(url);', expected: ['capability.network@1'] },
  { name: 'axios subpath', source: "import axios from 'axios/dist/node/axios.cjs';", expected: ['capability.network@1'] },
  { name: 'process.env dot', source: 'const key = process.env.API_KEY;', expected: ['capability.env-read@1'] },
  { name: 'process.env destructuring', source: 'const { HOME, TOKEN } = process.env;', expected: ['capability.env-read@1'] },
  { name: 'process env bracket', source: "const e = process['env'];", expected: ['capability.env-read@1'] },
  { name: 'computed require', source: 'const mod = require(name);', expected: ['capability.dynamic-load@1'] },
  { name: 'computed import', source: 'await import(`./plugins/${name}.js`);', expected: ['capability.dynamic-load@1'] },
  { name: 'concatenated literal', source: "require('child_' + 'process');", expected: ['capability.dynamic-load@1'] },
  { name: 'template expression is code', source: 'const s = `${process.env.SECRET}`;', expected: ['capability.env-read@1'] },
  { name: 'nested template expression', source: 'log(`a ${f({ k: `b ${eval(x)}` })} c`);', expected: ['capability.eval@1'] },
  {
    name: 'TypeScript with types',
    source: "import type { Server } from 'node:http';\nimport { execFile } from 'node:child_process';\nexport function run(cmd: string): Promise<void> {\n  execFile(cmd, [] as string[]);\n  return Promise.resolve();\n}",
    expected: ['capability.shell@2', 'capability.shell@4'],
  },
  { name: 'CRLF line endings', source: "const a = 1;\r\n// eval(x)\r\nconst k = process.env.K;\r\nfetch(u);", expected: ['capability.network@4', 'capability.env-read@3'] },
  { name: 'lone CR line endings', source: 'const a = 1;\reval(x);', expected: ['capability.eval@2'] },
  { name: 'regex then code', source: "const re = /eval\\(/g;\nconst k = process.env.K;", expected: ['capability.env-read@2'] },
  { name: 'type-only export does not hide a later import', source: "export type A = 1\nimport http from 'http'", expected: ['capability.network@2'] },
  { name: 'env imported from node:process', source: "import { argv, env } from 'node:process';\nsend(env.TOKEN);", expected: ['capability.env-read@1'] },
  { name: 'env destructured from process', source: 'const x = 1;\nconst { env } = process;', expected: ['capability.env-read@2'] },
  { name: 'env destructured from require', source: "const { env: e } = require('process');", expected: ['capability.env-read@1'] },
  { name: 'eval and Function through a global object', source: "globalThis.eval(code);\nglobal . eval(code);\nnew window.Function('return 1');", expected: ['capability.eval@1', 'capability.eval@2', 'capability.eval@3'] },
  { name: 'fetch through global', source: 'global.fetch(url);', expected: ['capability.network@1'] },
  { name: 'module.require loads by name', source: "module.require('child_process').exec(cmd);\nprocess.mainModule.require('vm');", expected: ['capability.shell@1', 'capability.eval@2'] },
  { name: 'createRequire hides what it loads', source: "import { createRequire } from 'node:module';\nconst r = createRequire(import.meta.url);\nr('child_process').exec(cmd);", expected: ['capability.dynamic-load@2'] },
];

const IGNORED: readonly { name: string; source: string }[] = [
  { name: 'line comment', source: "// require('child_process').exec(cmd); eval(x); process.env.X" },
  { name: 'block comment', source: '/* fetch(url)\n   new Function(body) */\nconst a = 1;' },
  { name: 'single-quoted string', source: "const help = 'run eval(x) or fetch(url)';" },
  { name: 'double-quoted string', source: 'const help = "process.env.TOKEN and require(name)";' },
  { name: 'template text', source: 'const doc = `call fetch(url) then eval(code)`;' },
  { name: 'regex literal', source: 'const re = /fetch\\(|eval\\(|process\\.env/;' },
  { name: 'hashbang', source: '#!/usr/bin/env node eval(x)\nconst a = 1;' },
  { name: 'literal require', source: "const path = require('node:path');\nconst m = await import('./local.js');" },
  { name: 'type-only import of a network module', source: "import type { IncomingMessage } from 'node:http';" },
  { name: 'regex exec without a process module', source: 'const m = /a(b)/.exec(text);' },
  { name: 'fs-like calls without an fs module', source: 'list.remove(item);\nawait mkdir(dir);' },
  { name: 'member fetch and eval', source: 'await client.fetch(id);\nmath.eval(expr);' },
  { name: 'env-like names that are not process env', source: "import { environment, argv } from 'node:process';\nconst { env } = config;\nconst { env: e } = require('./process');\nconst v = myglobal.eval;" },
  { name: 'empty input', source: '' },
];

describe('scanJsCapabilities: detects capabilities with their line', () => {
  for (const c of DETECTED) it(c.name, () => assert.deepEqual(hits(c.source), c.expected));
});

describe('scanJsCapabilities: ignores comments, strings and look-alikes', () => {
  for (const c of IGNORED) it(c.name, () => assert.deepEqual(hits(c.source), []));
});

describe('scanJsCapabilities: findings', () => {
  it('carry path, offset, excerpt and the rule severity', () => {
    const [f] = scanJsCapabilities('const a = 1;\n  eval(code);  ', { path: 'dist/index.js' });
    assert.deepEqual(f, {
      ruleId: 'capability.eval',
      severity: 'high',
      message: 'Runs code built at runtime: eval',
      evidence: { path: 'dist/index.js', excerpt: 'eval(code);', offset: 15, line: 2 },
    });
  });

  it('report one finding per rule per line and respect maxPerRule', () => {
    assert.equal(scanJsCapabilities('eval(a); eval(b);').length, 1);
    const many = Array.from({ length: 30 }, (_, i) => `eval(x${i});`).join('\n');
    assert.equal(scanJsCapabilities(many).length, 10);
    assert.equal(scanJsCapabilities(many, { maxPerRule: 3 }).length, 3);
    assert.throws(() => scanJsCapabilities('', { maxPerRule: 0 }), RangeError);
  });

  it('cut long minified lines to a window and reveal hidden characters', () => {
    const [f] = scanJsCapabilities(`${'a;'.repeat(500)}eval(x)\u202e;${'b;'.repeat(500)}`);
    assert.ok(f !== undefined && f.evidence.excerpt.length < 200);
    assert.match(f.evidence.excerpt, /^…a;.*eval\(x\)<U\+202E>;b;.*…$/);
  });

  it('show untrusted module names safely', () => {
    const [f] = scanJsCapabilities("require('node:http/\\u200b\\n')");
    assert.equal(f?.message, 'Makes network connections: loads "node:http/<U+200B> "');
  });

  it('report text past the length limit', () => {
    const findings = scanJsCapabilities(`${' '.repeat(MAX_JS_SOURCE_LENGTH)}eval(x)`);
    assert.deepEqual(findings.map((f) => f.ruleId), [JS_TOO_LONG_RULE.id]);
  });

  it('list each capability once with a rationale', () => {
    assert.equal(new Set(JS_CAPABILITY_RULES.map((r) => r.capability)).size, JS_CAPABILITY_RULES.length);
    for (const rule of JS_CAPABILITY_RULES) assert.ok(rule.id.startsWith('capability.') && rule.rationale.length > 0);
  });
});
