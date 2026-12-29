import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(REPO_ROOT, 'bin', 'cli.mjs');
const ACTION_PATH = path.join(REPO_ROOT, 'bin', 'action-entry.mjs');

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeRel(root, rel, content) {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, 'utf8');
  return abs;
}

function runNode(scriptPath, args = [], env = {}) {
  return spawnSync(process.execPath, [scriptPath, ...args], {
    cwd: REPO_ROOT,
    env: { ...process.env, ...env },
    encoding: 'utf8',
  });
}

function parseGitHubOutput(text) {
  const out = {};
  for (const line of text.split(/\r?\n/)) {
    if (!line) continue;
    const eq = line.indexOf('=');
    if (eq > 0) out[line.slice(0, eq)] = line.slice(eq + 1);
  }
  return out;
}

describe('CLI & GitHub Action E2E (M56)', () => {
  it('CLI: --help, --version, and rules --json expose all 14 DORA rules', () => {
    const help = runNode(CLI_PATH, ['--help']);
    assert.equal(help.status, 0);
    assert.ok(help.stdout.includes('DORA & NIS2 ICT Subprocessor & Resilience Gate'));

    assert.equal(runNode(CLI_PATH, ['--version']).stdout.trim(), '1.0.0');

    const rules = runNode(CLI_PATH, ['rules', '--json']);
    assert.equal(rules.status, 0);
    const list = JSON.parse(rules.stdout);
    assert.equal(list.length, 14);
    assert.equal(list[0].id, 'DORA-001');
    assert.equal(list[13].id, 'DORA-014');
  });

  it('CLI: scans workspace, writes SARIF/CSV/JSON/RoI B_05.01, and enforces fail-on / --disable-rules', () => {
    const tmp = makeTempDir('dora-cli-');
    try {
      writeRel(tmp, '.env.example', 'STRIPE_API_KEY=sk_test\n');
      const sarif = path.join(tmp, 'dora.sarif');
      const csv = path.join(tmp, 'dora.csv');
      const jsonFile = path.join(tmp, 'dora.json');
      const roi = path.join(tmp, 'roi-b0501.csv');

      const failRes = runNode(CLI_PATH, ['scan', tmp, '--sarif', sarif, '--csv', csv, '--json-file', jsonFile, '--roi', roi]);
      assert.equal(failRes.status, 1);
      assert.equal(JSON.parse(fs.readFileSync(sarif, 'utf8')).version, '2.1.0');
      assert.ok(fs.readFileSync(roi, 'utf8').includes('B_05.01.0010_ProviderCode'));
      assert.ok(fs.readFileSync(roi, 'utf8').includes('stripe'));

      const passRes = runNode(CLI_PATH, ['scan', tmp, '--disable-rules', 'DORA-001']);
      assert.equal(passRes.status, 0);

      const strictRes = runNode(CLI_PATH, ['scan', tmp, '--disable-rules', 'DORA-001', '--strict']);
      assert.equal(strictRes.status, 1);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('CLI: returns exit code 2 on invalid arguments or missing vendor register', () => {
    assert.equal(runNode(CLI_PATH, ['badcmd']).status, 2);
    assert.equal(runNode(CLI_PATH, ['--nope']).status, 2);
    assert.equal(runNode(CLI_PATH, ['scan', '.', '--vendor-register', 'does-not-exist.json']).status, 2);
  });

  it('Action: writes GITHUB_OUTPUT, GITHUB_STEP_SUMMARY, annotations, SARIF, CSV, JSON, and RoI B_05.01 file', () => {
    const tmp = makeTempDir('dora-act-');
    try {
      writeRel(tmp, 'src/pay.js', "import Stripe from 'stripe';\nawait axios.get('https://api.stripe.com/v1/balance');\n");
      const outPath = path.join(tmp, 'gh-out.txt');
      const sumPath = path.join(tmp, 'gh-sum.md');

      const res = runNode(ACTION_PATH, [], {
        GITHUB_WORKSPACE: tmp,
        INPUT_PATH: '.',
        INPUT_SARIF_FILE: 'out/dora.sarif',
        INPUT_CSV_FILE: 'out/dora.csv',
        INPUT_JSON_FILE: 'out/dora.json',
        INPUT_ROI_FILE: 'out/roi-b0501.json',
        INPUT_WRITE_SUMMARY: 'true',
        GITHUB_OUTPUT: outPath,
        GITHUB_STEP_SUMMARY: sumPath,
      });

      assert.equal(res.status, 1);
      assert.ok(res.stdout.includes('::error file=src/pay.js'));
      const outputs = parseGitHubOutput(fs.readFileSync(outPath, 'utf8'));
      assert.equal(outputs.status, 'fail');
      assert.equal(outputs['vendors-discovered'], '1');
      assert.equal(outputs['unregistered-vendors'], '1');
      assert.equal(outputs['roi-file'], 'out/roi-b0501.json');
      assert.ok(fs.readFileSync(sumPath, 'utf8').includes('Discovered ICT Subprocessors'));
      assert.equal(JSON.parse(fs.readFileSync(path.join(tmp, 'out/roi-b0501.json'), 'utf8')).template, 'DORA_RoI_B_05.01');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('Action: passes with exit 0 when all vendors are registered with exit strategy and resilience docs exist', () => {
    const tmp = makeTempDir('dora-act-pass-');
    try {
      writeRel(tmp, '.env.example', 'STRIPE_API_KEY=placeholder\n');
      writeRel(tmp, 'dora-vendors.json', JSON.stringify({
        vendors: [{ id: 'stripe', name: 'Stripe', criticality: 'critical', exitStrategy: 'Adyen failover', dataExportFormat: 'JSON' }],
      }));
      writeRel(tmp, 'DISASTER_RECOVERY.md', 'RTO: 2h, RPO: 15m\n');
      writeRel(tmp, 'INCIDENT_RESPONSE.md', 'Reporting clocks: 4h initial, 24h early warning, 72h full report.\n');
      const outPath = path.join(tmp, 'gh-out.txt');

      const res = runNode(ACTION_PATH, [], {
        GITHUB_WORKSPACE: tmp,
        INPUT_PATH: '.',
        INPUT_STRICT: 'true',
        GITHUB_OUTPUT: outPath,
      });
      assert.equal(res.status, 0);
      const outputs = parseGitHubOutput(fs.readFileSync(outPath, 'utf8'));
      assert.equal(outputs.status, 'pass');
      assert.equal(outputs['vendors-discovered'], '1');
      assert.equal(outputs['unregistered-vendors'], '0');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
