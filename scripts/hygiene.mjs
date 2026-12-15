import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const credentialPatterns = [
  /\b(?:AKIA|ASIA|AIDA|AROA|ABIA|ACCA)[0-9A-Z]{16}\b/,
  /\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{20,}\b/,
  /\b[srp]k_(?:live|test)_[A-Za-z0-9]{12,}\b/,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/,
  /\bAIza[A-Za-z0-9_-]{30,}\b/,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/,
  /\bsk-(?:proj-|ant-|svcacct-)?[A-Za-z0-9_-]{20,}\b/,
  /\b(?:npm_|pypi-|glpat-|SG\.)[A-Za-z0-9_.-]{20,}\b/,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\r\n]+[A-Za-z0-9+/]{32,}/,
  /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s:/@'"<>]+:[^\s/@'"<>]+@/i,
];

export const forbidden = /\b(?:toHtml|toSarif|toCsv|toJson|scanDirectory|showDirectoryPicker|createObjectURL)\b|(?:src\/)?(?:exporters|scanner)\.js\b/;
const approved = [
  '.nojekyll', 'LICENSE', 'README.md', 'index.html', 'favicon.png', 'css/styles.css', 'js/app.js',
  'js/guardsuite-demo-bundle.js', 'scripts/hygiene.mjs', 'scripts/sync-demo.mjs', 'scripts/verify-chrome.mjs',
  'test/site.test.mjs',
].sort();

function hygiene() {
  const root = fileURLToPath(new URL('../', import.meta.url));
  const files = [];
  function walk(dir) {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      assert.notEqual(entry.name, 'node_modules');
      assert.ok(entry.isDirectory() || entry.isFile(), 'Unexpected entry ' + relative(root, full));
      if (entry.isDirectory()) walk(full);
      else {
        const rel = relative(root, full);
        const data = readFileSync(full).toString('latin1');
        assert.ok(!credentialPatterns.some(pattern => pattern.test(data)), 'Credential-shaped literal in ' + rel);
        if (rel.startsWith('js/')) assert.doesNotMatch(data, forbidden);
        files.push(rel);
      }
    }
  }
  walk(root);
  assert.deepEqual(files.sort(), approved);
  const html = readFileSync(join(root, 'index.html'), 'utf8');
  const policy = html.match(/http-equiv="Content-Security-Policy" content="([^"]+)"/)?.[1] || '';
  for (const directive of ["default-src 'none'", "script-src 'self'", "style-src 'self'", "img-src 'self' data:", "connect-src 'none'"]) {
    assert.ok(policy.split('; ').includes(directive), 'Missing CSP directive: ' + directive);
  }
  assert.doesNotMatch(html, /<(?:iframe|object|embed|style)\b|<script(?![^>]*\bsrc=)|\s(?:on\w+|style|ping)=/i);
  const sources = [...html.matchAll(/\b(?:src|href)="([^"]+)"/g)].map(match => match[1]);
  assert.ok(sources.every(url => /^(?:\.\/|#|https:\/\/(?:github\.com\/loaitayem\/|loaitayem\.itch\.io\/guardsuite-cli$))/.test(url)));
  assert.doesNotMatch(readFileSync(join(root, 'css/styles.css'), 'utf8'), /@import|url\s*\(/i);
  const size = Number(execFileSync('du', ['-sk', root], { encoding: 'utf8' }).trim().split(/\s+/)[0]);
  assert.ok(size < 240, `Site uses ${size} KiB (limit < 240)`);
  console.log(`HYGIENE_CLEAN files=${files.length} size_kib=${size} node_modules=0 credential_literals=0 paid_modules=0`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) hygiene();
