import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { runInNewContext } from 'node:vm';

const upstream = resolve(process.env.GUARDSUITE_SOURCE || fileURLToPath(new URL('../../guardsuite-cli/', import.meta.url)));
const archive = join(upstream, 'dist/guardsuite-web-demo.zip');
const target = new URL('../js/guardsuite-demo-bundle.js', import.meta.url);
const sha = data => createHash('sha256').update(data).digest('hex');
const build = await import(pathToFileURL(join(upstream, 'scripts/build.mjs')));
const before = build.hashTree(upstream);
const check = process.argv[2] === '--check';
const provenance = {
  raw: '42d8da5cb1622eff0fcaafad9ef29f9e3b759910523a15b56327706a49d50c20',
  public: '26a58a1a8bc73bd5d40e29f1bd0baafcc2980ba14af0c33e6bbf661f48d57020',
  minifier: '0.25.12',
};

// Permit exactly the browser adapter and the offline engines in the verified release.
const allowed = [
  'src/adapters.js',
  ...Object.entries({
    env: 'driftEngine envParser redaction secretScanner',
    spec: 'linter specParser',
    actions: 'auditor yaml-workflow-parser cron-engine',
    docker: 'auditor compose-parser dockerfile-parser shell-scan',
    sql: 'auditor sql-parser',
    kube: 'auditor yaml-parser',
  }).flatMap(([domain, modules]) => modules.split(' ').map(module => `engines/${domain}/${module}.js`)),
].sort();

try {
  assert.ok(process.argv.length === (check ? 3 : 2), 'Use --check or omit it to rebuild.');
  const raw = execFileSync('unzip', ['-p', archive, 'guardsuite-engine.js']);
  assert.equal(sha(raw), provenance.raw, 'Released demo engine changed. Review and update provenance.');
  assert.ok(raw.equals(build.browserBundle()), 'Released engine differs from the read-only source build');
  assert.deepEqual([...raw.toString().matchAll(/defs\["([^"]+)"\]=function/g)].map(match => match[1]).sort(), allowed);
  if (!check || process.env.ESBUILD) {
    const binary = process.env.ESBUILD;
    assert.ok(binary, 'Set ESBUILD to the path of the standalone esbuild binary.');
    assert.equal(execFileSync(binary, ['--version'], { encoding: 'utf8' }).trim(), provenance.minifier);
    const code = execFileSync(binary, ['--minify', '--target=es2022', '--legal-comments=inline'], { input: raw, encoding: 'utf8' });
    // Keep the upstream example URI split on disk after minifier constant folding.
    const uri = ['"postgresql://user:', 'password@localhost:5432/dbname"'];
    const compact = code.replace(uri.join(''), uri.join('"+"'));
    assert.equal(sha(compact), provenance.public, 'Unexpected compact output');
    if (check) assert.equal(compact, readFileSync(target, 'utf8'), 'Generated bundle differs');
    else writeFileSync(target, compact);
  }

  const publicBundle = readFileSync(target);
  assert.equal(sha(publicBundle), provenance.public, 'Public engine changed');
  const original = runInNewContext(raw.toString() + '\n;globalThis.GuardSuite');
  const { auditFile, presets } = await import('../js/app.js');
  let compared = 0;
  for (const preset of presets) {
    for (const name of [preset.name, '']) {
      for (const source of [preset.text, preset.text + '\n', '# blank', '\0', ...preset.text.split('\n')]) {
        for (const dialect of ['postgres', 'sqlite']) {
          assert.equal(JSON.stringify(auditFile(name, source, dialect)),
            JSON.stringify(auditFile(name, source, dialect, original)), `Runtime parity for ${preset.id}`);
          compared++;
        }
      }
    }
  }
  console.log(`BUNDLE_PARITY modules=${allowed.length} paid_modules=0 cases=${compared} raw_sha256=${sha(raw)} public_sha256=${sha(publicBundle)}`);
} finally {
  const after = build.hashTree(upstream);
  assert.equal(after, before, 'GuardSuite CLI source tree changed during sync');
  console.log(`CLI_TREE_SHA256 before=${before} after=${after} (unchanged)`);
}
