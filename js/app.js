import './guardsuite-demo-bundle.js';

export const LIMITS = Object.freeze({ files: 1, lines: 300, bytes: 24000, findings: 8 });

export const presets = [
  { id: 'env', label: '.env', name: '.env', text: [
    'NODE_ENV=production',
    'AWS_ACCESS_KEY_ID=' + 'AKIA' + 'IOSFODNN7EXAMPLE',
    'STRIPE_SECRET_KEY=' + 'sk_live_' + '51H8abcdefghijklmnopqrstuv',
    'DEBUG=true', 'DEBUG=false',
  ].join('\n') },
  { id: 'openapi', label: 'OpenAPI 3.0', name: 'openapi.yaml', text: `openapi: 3.0.3
info:
  title: Orders API
paths:
  /orders/{orderId}:
    get:
      operationId: getOrder
      responses:
        "200":
          description: OK
  /orders:
    post:
      operationId: getOrder
      responses:
        "201":
          description: Created` },
  { id: 'actions', label: 'GitHub Actions', name: '.github/workflows/ci.yml', text: `name: CI
on: pull_request
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@main
      - run: npm ci && npm test` },
  { id: 'docker', label: 'Dockerfile', name: 'Dockerfile', text: `FROM node:latest
COPY . .
RUN npm install
EXPOSE 22 3000
CMD ["node", "server.js"]` },
  { id: 'sql', label: 'SQL migration', name: 'migrations/002_orders.sql', text: `CREATE INDEX idx_orders_user ON orders (user_id);
ALTER TABLE orders ADD COLUMN status text NOT NULL;
ALTER TABLE orders ALTER COLUMN total TYPE numeric(12,2);
DELETE FROM sessions;
DROP TABLE legacy_orders;` },
  { id: 'k8s', label: 'Kubernetes YAML', name: 'deployment.yaml', text: `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  replicas: 1
  selector:
    matchLabels:
      app: web
  template:
    metadata:
      labels:
        app: web
    spec:
      hostNetwork: true
      containers:
        - name: web
          image: nginx:latest
          securityContext:
            privileged: true` },
];

export function auditFile(name, source, dialect = 'postgres', engine = globalThis.GuardSuite) {
  const text = source.replace(/\r\n?/g, '\n');
  const lines = text.replace(/\n$/, '').split('\n').length;
  if (lines > LIMITS.lines || new TextEncoder().encode(text).length > LIMITS.bytes) {
    return { error: 'File exceeds 300 lines or 24 KB.' };
  }
  if (text.includes('\0')) return { error: 'Open a UTF-8 text file.' };
  if (!text.trim()) return { message: 'Paste a file or pick a sample.' };
  const file = name.trim() || 'pasted.txt';
  const domain = engine.classify(file, text)[0] || engine.detectDomain(text);
  if (!domain) return { error: 'Unknown file type. Try a matching file name or sample.' };

  const all = engine.auditText(domain, file, text, { dialect });
  const posture = engine.computeScore(all, { [domain]: 1 });
  const ordered = [...all].sort((a, b) => engine.SEVERITIES.indexOf(a.severity)
    - engine.SEVERITIES.indexOf(b.severity) || a.line - b.line);
  return {
    domain, posture, total: all.length, findings: ordered.slice(0, LIMITS.findings),
    engine: engine.DOMAINS.find(item => item.id === domain).engine,
  };
}

function init(document) {
  const get = id => document.getElementById(id);
  const [source, name, dialect, list, grade, findings, counts, capNote, drop, fileInput, fileStatus] = [
    'source', 'filename', 'dialect', 'presets', 'grade', 'findings', 'counts',
    'cap-note', 'drop', 'local-file', 'file-status',
  ].map(get);
  let revision = 0;

  function make(tag, text, className = '') {
    const node = document.createElement(tag);
    node.textContent = text;
    node.className = className;
    return node;
  }

  function render(result) {
    const scanStatus = get('scan-status');
    get('dialect-row').hidden = result.domain !== 'sql';
    get('engine').textContent = result.engine || '';
    get('score').textContent = result.posture?.score ?? '–';
    grade.textContent = result.posture ? 'Grade ' + result.posture.grade : '–';
    grade.dataset.grade = result.posture?.grade ?? '';
    findings.replaceChildren();
    counts.replaceChildren();
    capNote.hidden = true;
    scanStatus.classList.toggle('error', Boolean(result.error));
    if (!result.posture) {
      scanStatus.textContent = result.error || result.message;
      return;
    }

    const { total } = result;
    scanStatus.textContent = total ? `${total} finding${total === 1 ? '' : 's'} · ${result.posture.score}/100 · Grade ${result.posture.grade}`
      : 'No findings from these checks · 100/100 · Grade A';
    for (const [severity, count] of Object.entries(result.posture.counts)) {
      counts.append(make('span', `${count} ${severity}`, count ? severity : ''));
    }
    for (const finding of result.findings) {
      const item = document.createElement('li');
      const head = make('div', '', 'finding-head');
      head.append(make('span', finding.severity, 'severity ' + finding.severity),
        make('span', `${finding.ruleId} · line ${finding.line}`));
      item.append(head, make('p', finding.message), make('p', finding.remediation, 'remediation'));
      findings.append(item);
    }
    capNote.hidden = total <= result.findings.length;
    capNote.textContent = capNote.hidden ? '' : `Showing ${result.findings.length} of ${total} findings. The score uses all ${total}.`;
  }

  function scan() {
    render(auditFile(name.value, source.value, dialect.value));
  }

  function selectPreset(id) {
    for (const button of list.children) button.setAttribute('aria-pressed', String(button.dataset.preset === id));
  }

  function fileMessage(message, error = false) {
    fileStatus.textContent = error ? message + ' Current audit kept.' : message;
    fileStatus.classList.toggle('error', error);
  }

  function resetSelection() {
    revision++;
    selectPreset();
    fileMessage('');
  }

  for (const preset of presets) {
    const button = make('button', preset.label);
    button.type = 'button';
    button.dataset.preset = preset.id;
    button.addEventListener('click', () => {
      resetSelection();
      name.value = preset.name;
      source.value = preset.text;
      dialect.value = 'postgres';
      selectPreset(preset.id);
      scan();
    });
    list.append(button);
  }

  get('clear').addEventListener('click', () => {
    resetSelection();
    name.value = '';
    source.value = '';
    dialect.value = 'postgres';
    scan();
    source.focus();
  });

  function rescan() {
    resetSelection();
    scan();
  }
  source.addEventListener('input', rescan);
  name.addEventListener('input', rescan);
  dialect.addEventListener('change', rescan);

  async function readLocal(files) {
    if (!files?.length) return;
    const ticket = ++revision;
    if (files.length !== LIMITS.files) {
      return fileMessage('Open or drop one file.', true);
    }
    const file = files[0];
    if (file.size > LIMITS.bytes) {
      return fileMessage('That file exceeds 24 KB.', true);
    }
    let text;
    try {
      text = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer());
      if (text.includes('\0')) throw new Error();
    } catch {
      if (ticket === revision) fileMessage('Use UTF-8 text.', true);
      return;
    }
    if (ticket !== revision) return;
    selectPreset();
    name.value = file.name.slice(0, name.maxLength);
    source.value = text;
    fileMessage('Opened locally.');
    scan();
  }

  fileInput.addEventListener('change', () => {
    void readLocal(Array.from(fileInput.files));
    fileInput.value = '';
  });

  document.addEventListener('dragover', event => {
    if (!event.dataTransfer?.types.includes('Files')) return;
    event.preventDefault();
    drop.classList.toggle('active', drop.contains(event.target));
  });
  drop.addEventListener('dragleave', event => {
    if (!drop.contains(event.relatedTarget)) drop.classList.remove('active');
  });
  document.addEventListener('drop', event => {
    const files = Array.from(event.dataTransfer?.files ?? []);
    if (!event.dataTransfer?.types.includes('Files')) return;
    event.preventDefault();
    drop.classList.remove('active');
    if (drop.contains(event.target)) void readLocal(files);
  });

  list.firstElementChild.click();
}

if (typeof document !== 'undefined') init(document);
