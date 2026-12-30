import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { runInNewContext } from 'node:vm';
import { auditFile, LIMITS, presets } from '../js/app.js';
import { credentialPatterns, forbidden } from '../scripts/hygiene.mjs';

const read = path => readFileSync(new URL('../' + path, import.meta.url), 'utf8');
const [env, openapi, actions, docker, sql, kube] = presets;
const aws = 'AKIA' + 'IOSFODNN7EXAMPLE';
const stripe = 'sk_live_' + '51H8abcdefghijklmnopqrstuv';
const fixture = [
  [env, 'EnvGuard', 59, 'F', 3, 'EG-SEC-001'],
  [openapi, 'SpecGuard', 76, 'C', 3, 'SG-LINT-002'],
  [actions, 'ActionGuard', 83, 'B', 4, 'AG-007'],
  [docker, 'DockerGuard', 85, 'B', 4, 'DG-001'],
  [sql, 'SQLGuard', 71, 'C', 7, 'SG-005'],
  [kube, 'KubeGuard', 14, 'F', 12, 'KG-004'],
];
const sample = (run, item, dialect) => run(item.name, item.text, dialect);
for (const [item, label, score, grade, count, first] of fixture) {
  const scan = () => sample(auditFile, item);
  test(item.id + ' classifies by path', () => assert.equal(scan().domain, item.id));
  test(item.id + ' detects pasted text', () => assert.equal(auditFile('', item.text).domain, item.id));
  test(item.id + ' shows the correct engine', () => assert.equal(scan().engine, label));
  test(item.id + ' has the reference score and grade', () => {
    assert.deepEqual([scan().posture.score, scan().posture.grade], [score, grade]);
  });
  test(item.id + ' counts all findings', () => assert.equal(scan().total, count));
  test(item.id + ' starts with the highest-priority rule', () => assert.equal(scan().findings[0].ruleId, first));
}

const nearLineLimit = 'X=ok\n'.repeat(300);
const bytePrefix = 'X=';
const exactlyBytes = bytePrefix + 'x'.repeat(23998);
const sqlite = 'CREATE INDEX idx_orders_user ON orders (user_id);';
const outcomes = [
  ['accepts exactly 300 lines and one trailing newline', a => assert.equal(a('.env', nearLineLimit).domain, 'env')],
  ['rejects 301 lines', a => assert.match(a('.env', nearLineLimit + 'X=ok').error, /300 lines/)],
  ['counts CRLF correctly', a => assert.equal(a('.env', nearLineLimit.replaceAll('\n', '\r\n')).domain, 'env')],
  ['counts lone CR lines', a => assert.match(a('.env', 'X=ok\r'.repeat(301)).error, /300 lines/)],
  ['accepts exactly 24 KB', a => assert.equal(a('.env', exactlyBytes).domain, 'env')],
  ['rejects one byte beyond 24 KB', a => assert.match(a('.env', exactlyBytes + 'x').error, /24 KB/)],
  ['counts UTF-8 bytes', a => assert.match(a('.env', bytePrefix + 'é'.repeat(12000)).error, /24 KB/)],
  ['rejects NUL in text', a => assert.match(a('.env', 'X=ok\0').error, /UTF-8/)],
  ['blank source has no score', a => assert.deepEqual(Object.keys(a('.env', '  \t')), ['message'])],
  ['unrecognized source has no score', a => assert.match(a('file.txt', 'plain text').error, /Unknown/)],
  ['rejects a short unknown file without a score', a => assert.equal(a('readme.txt', 'words').posture, undefined)],
  ['trims file names before classification', a => assert.equal(a(' .env.local ', '# comment').domain, 'env')],
  ['caps display at eight findings', a => assert.equal(sample(a, kube).findings.length, 8)],
  ['orders priority before line', a => assert.equal(sample(a, kube).findings[0].severity, 'critical')],
  ['scores hidden findings as well', a => assert.equal(sample(a, kube).posture.score, 14)],
  ['uses the selected SQL dialect', a => assert.equal(a('x.sql', sqlite, 'sqlite').posture.score, 100)],
  ['defaults to PostgreSQL', a => assert.equal(a('x.sql', sqlite).posture.score, 93)],
  ['redacts both tokens outside the editor', a => {
    const report = JSON.stringify(sample(a, env));
    assert.ok(!report.includes(aws) && !report.includes(stripe));
    assert.match(report, /REDACTED/);
  }],
  ['caps score at 69 on critical findings', a => assert.equal(a('.env', 'AWS_ACCESS_KEY_ID=' + aws).posture.score, 69)],
  ['clean audited file reaches 100/A', a => {
    const { posture, total } = a('.env', 'SAFE=ok');
    assert.deepEqual([posture.score, posture.grade, total], [100, 'A', 0]);
  }],
];
for (const [label, verify] of outcomes) test(label, () => verify(auditFile));

test('the public bundle has no paid scanner or report functions', () => {
  assert.doesNotMatch(read('js/app.js') + read('js/guardsuite-demo-bundle.js'), forbidden);
  assert.equal(LIMITS.files, 1);
});
test('strict policy and relative assets are present in the page', () => {
  const html = read('index.html');
  assert.match(html, /default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'/);
  assert.deepEqual([...html.matchAll(/(?:src|href)="(\.\/[^"]+)"/g)].map(match => match[1]),
    ['./favicon.png', './css/styles.css', './js/app.js', './favicon.png']);
});
test('token-shaped fixtures are rejected by the hygiene patterns', () => {
  for (const token of [aws, stripe, 'ghp_' + 'Z'.repeat(36), 'xoxb-' + '1'.repeat(18), 'sk-proj-' + 'X'.repeat(30)]) {
    assert.ok(credentialPatterns.some(pattern => pattern.test(token)));
  }
  assert.ok(!credentialPatterns.some(pattern => pattern.test(read('js/app.js'))));
});
test('all eight extension source links are present and no page offers the former paid CLI', () => {
  const html = read('index.html');
  assert.equal([...html.matchAll(/href="https:\/\/github\.com\/loaitayem\/(?!guardsuite-cli\/blob\/)/g)].length, 8);
  for (const page of ['index.html', 'tools/index.html', 'README.md', ...['dockerfile-audit', 'env-schema-diff', 'github-actions-lint', 'kubernetes-manifest-audit', 'openapi-breaking-changes', 'secrets-scan', 'sql-migration-lint', 'terraform-iam-audit'].map((name) => `tools/${name}/index.html`)]) assert.doesNotMatch(read(page), /itch\.io\/guardsuite|\$29|class="buy"|Pro Offline/, page);
});

const mutants = [
  [0, 'lines > LIMITS.lines', 'lines >= LIMITS.lines'],
  [1, 'lines > LIMITS.lines', 'lines > LIMITS.lines + 1'],
  [2, "text.replace(/\\n$/, '')", 'text'],
  [3, "source.replace(/\\r\\n?/g, '\\n')", 'source'],
  [4, 'length > LIMITS.bytes', 'length >= LIMITS.bytes'],
  [5, 'length > LIMITS.bytes', 'length > LIMITS.bytes + 1'],
  [6, 'new TextEncoder().encode(text).length', 'text.length'],
  [7, "text.includes('\\0')", 'false'],
  [8, '!text.trim()', '!text'],
  [9, 'engine.detectDomain(text)', "engine.detectDomain(text) || 'env'"],
  [10, 'if (!domain)', "if (!domain) return { posture: { score: 100 } }; if (false)"],
  [11, 'name.trim()', 'name'],
  [12, 'ordered.slice(0, LIMITS.findings)', 'ordered'],
  [13, 'const ordered = [...all].sort((a, b) => engine.SEVERITIES.indexOf(a.severity)', 'const ordered = [...all].sort((a, b) => -engine.SEVERITIES.indexOf(a.severity)'],
  [14, 'engine.computeScore(all,', 'engine.computeScore(all.slice(0, 8),'],
  [15, 'text, { dialect }', 'text, {}'],
  [16, "dialect = 'postgres'", "dialect = 'sqlite'"],
];

for (const [index, from, to] of mutants) {
  const [label, verify] = outcomes[index];
  test('mutation killer: ' + label, () => {
    const source = auditFile.toString();
    assert.ok(source.includes(from));
    const context = { LIMITS, TextEncoder, GuardSuite: globalThis.GuardSuite };
    const mutant = runInNewContext('(' + source.replace(from, to) + ')', context);
    verify(auditFile);
    assert.throws(() => verify(mutant), { name: 'AssertionError' });
  });
}
