// Serve fixtures through Chrome's DevTools pipe. No server, DNS, socket, or external browser profile.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const origin = 'https://guardsuite.test';
const mounts = ['/', '/guardsuite-cli/'];
const assets = {
  'index.html': 'text/html', 'css/styles.css': 'text/css', 'favicon.png': 'image/png',
  'js/app.js': 'text/javascript', 'js/guardsuite-demo-bundle.js': 'text/javascript',
};
const profile = mkdtempSync(join(tmpdir(), 'guardsuite-chrome-'));
const browser = spawn(process.env.CHROME_PATH || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', [
  '--headless=new', '--remote-debugging-pipe', '--disable-background-networking',
  '--disable-component-update', '--disable-sync', '--disable-extensions', '--no-first-run',
  '--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND', '--window-size=1280,1000',
  '--user-data-dir=' + profile, 'about:blank',
], { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'] });
const pending = new Map();
const done = once(browser, 'close');
void done.catch(() => {});
let serial = 0;
let sessionId;
let receive = () => {};
let frame = '';
let startupError;

function call(method, params = {}, session = sessionId) {
  const id = ++serial;
  return new Promise((resolve, reject) => {
    if (startupError) return reject(startupError);
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error(method + ' timed out'));
    }, 8000);
    pending.set(id, ({ result, error }) => {
      clearTimeout(timer);
      if (error) reject(new Error(method + ': ' + error.message));
      else resolve(result);
    });
    browser.stdio[3].write(JSON.stringify({ id, method, params, sessionId: session }) + '\0');
  });
}

function fail(error) {
  startupError = error;
  for (const answer of pending.values()) answer({ error });
  pending.clear();
}
browser.on('error', fail);
browser.stdio[3].on('error', fail);
browser.stdio[4].setEncoding('utf8');
browser.stdio[4].on('data', chunk => {
  frame += chunk;
  for (let i = frame.indexOf('\0'); i >= 0; i = frame.indexOf('\0')) {
    const message = JSON.parse(frame.slice(0, i));
    frame = frame.slice(i + 1);
    if (message.id) {
      pending.get(message.id)?.(message);
      pending.delete(message.id);
    } else if (message.sessionId === sessionId) receive(message.method, message.params);
  }
});

async function evaluate(body) {
  const reply = await call('Runtime.evaluate', {
    expression: `(async()=>{
      const $ = id => document.getElementById(id);
      const input = (id, value, event = 'input') => {
        $(id).value = value; $(id).dispatchEvent(new Event(event,{bubbles:true}));
      };
      const pick = id => document.querySelector('[data-preset="'+id+'"]').click();
      const file = (name, text, mode='drop', more=false) => {
        const data = new DataTransfer();
        data.items.add(new File([text],name));
        if (more) data.items.add(new File(['A=B'],'.env'));
        if (mode==='open') {
          $('local-file').files=data.files; $('local-file').dispatchEvent(new Event('change'));
        } else $('source').dispatchEvent(new DragEvent('drop',{bubbles:true,cancelable:true,dataTransfer:data}));
      };
      const state = () => [$('engine').textContent,$('score').textContent,$('grade').textContent,
        $('findings').children.length,$('scan-status').textContent,$('file-status').textContent];
      ${body}
    })()`, awaitPromise: true, returnByValue: true,
  });
  assert.ok(!reply.exceptionDetails, reply.exceptionDetails?.exception?.description);
  return reply.result.value;
}

async function waitFor(body) {
  for (let i = 0; i < 80; i++) {
    const ready = await evaluate(body);
    if (ready) return ready;
    await new Promise(resolve => setTimeout(resolve, 25));
  }
  assert.fail('Chrome condition timed out: ' + body);
}

let flows = 0;
try {
  const { targetId } = await call('Target.createTarget', { url: 'about:blank' });
  ({ sessionId } = await call('Target.attachToTarget', { targetId, flatten: true }));
  await Promise.all(['Runtime', 'Page', 'Log', 'Network', 'Fetch'].map(domain => call(domain + '.enable')));
  for (const mount of mounts) {
    const served = new Set();
    const errors = { console: [], page: [], external: [] };
    const expected = new Set();
    let probing = false;
    const start = flows;
    const pass = () => flows++;
    receive = (event, data) => {
      if (event === 'Fetch.requestPaused') {
        const url = new URL(data.request.url);
        const relative = url.pathname.startsWith(mount) && (url.pathname.slice(mount.length) || 'index.html');
        const allowed = url.origin === origin && !url.search && Object.hasOwn(assets, relative) && data.request.method === 'GET';
        const requestId = data.requestId;
        if (allowed) {
          served.add(relative);
          void call('Fetch.fulfillRequest', {
            requestId, responseCode: 200, responseHeaders: [{ name: 'Content-Type', value: assets[relative] }],
            body: readFileSync(new URL('../' + relative, import.meta.url)).toString('base64'),
          }).catch(error => errors.page.push(error.message));
        } else {
          errors.external.push(url.href);
          void call('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' }).catch(error => errors.page.push(error.message));
        }
      }
      if (event === 'Runtime.exceptionThrown') errors.page.push(data.exceptionDetails.text);
      if (event === 'Runtime.consoleAPICalled' && ['error', 'warning', 'assert'].includes(data.type)) errors.console.push(data.type);
      if (event === 'Log.entryAdded' && data.entry.level === 'error') {
        const { source, text } = data.entry;
        const probeMessage = text.includes(origin + '/csp-probe') && (
          (source === 'security' && text.includes("connect-src 'none'"))
          || text.endsWith("Refused to connect because it violates the document's Content Security Policy."));
        if (probing && probeMessage) expected.add(text);
        else errors.console.push(text);
      }
    };

    await call('Page.navigate', { url: origin + mount });
    await waitFor(`return location.href === ${JSON.stringify(origin + mount)} && $('score')?.textContent === '59';`);
    assert.equal(await waitFor('return document.readyState === "complete" && getComputedStyle($("source")).resize === "vertical"'), true); pass();
    for (const [id, score, grade, shown] of [
      ['env','59','F',3], ['openapi','76','C',3], ['actions','83','B',4],
      ['docker','85','B',4], ['sql','71','C',7], ['k8s','14','F',8],
    ]) {
      assert.deepEqual(await evaluate(`pick('${id}'); return state().slice(1,4);`), [score, 'Grade ' + grade, shown]); pass();
    }
    assert.match(await evaluate("return $('cap-note').textContent"), /Showing 8 of 12/); pass();
    await evaluate("$('clear').click()");
    await call('Input.insertText', { text: 'SAFE=ok' });
    assert.deepEqual(await evaluate('return state().slice(0,4);'), ['EnvGuard', '100', 'Grade A', 0]); pass();
    await evaluate(`file('test.sql','CREATE INDEX idx_orders_user ON orders (user_id);');`);
    assert.equal(await waitFor("return state()[5] === 'Opened locally.' && state()[1]"), '93'); pass();
    assert.equal(await evaluate("input('dialect','sqlite','change'); return state()[1];"), '100'); pass();
    assert.match(await evaluate("file('Dockerfile','FROM node:latest','drop',true); return state()[5];"), /one file/); pass();
    await evaluate(`file('Dockerfile','FROM node:latest','open');`);
    assert.equal(await waitFor("return state()[5] === 'Opened locally.' && state()[0]"), 'DockerGuard'); pass();
    assert.match(await evaluate(`input('source','x\\n'.repeat(301)); return state()[4];`), /300 lines/); pass();
    assert.equal(await evaluate(`return [...document.links].filter(a=>new URL(a.href).origin!==location.origin).length;`), 10); pass();

    await call('Emulation.setDeviceMetricsOverride', { width: 375, height: 800, deviceScaleFactor: 1, mobile: true });
    assert.equal(await evaluate(`return document.documentElement.scrollWidth <= 375
      && $('source').getBoundingClientRect().bottom < $('score').getBoundingClientRect().top;`), true); pass();
    await call('Emulation.clearDeviceMetricsOverride');
    assert.deepEqual(errors, { console: [], page: [], external: [] });
    probing = true;
    const blocked = await evaluate(`
      const violation = new Promise(resolve => addEventListener('securitypolicyviolation',
        event => resolve([event.effectiveDirective,event.disposition]), {once:true}));
      let rejected = false;
      try { await fetch('/csp-probe'); } catch { rejected = true; }
      return [rejected, await violation];
    `);
    assert.deepEqual(blocked, [true, ['connect-src', 'enforce']]); pass();
    assert.deepEqual([...served].sort(), Object.keys(assets).sort());
    assert.deepEqual(errors, { console: [], page: [], external: [] });
    console.log(`${mount} flows=${flows - start} console=0 page=0 external=0 CSP=blocked (expected browser log entries: ${expected.size})`);
  }
  assert.ok(flows >= 24);
  console.log(`CHROME_OK flows=${flows} console_errors=0 page_errors=0 external_requests=0`);
} finally {
  await call('Browser.close', {}, null).catch(() => browser.kill());
  await done.catch(() => {});
  rmSync(profile, { recursive: true, force: true });
}
