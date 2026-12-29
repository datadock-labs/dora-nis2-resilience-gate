import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { RULES, resolveConfig, runPolicyGate, scanContent, scanDirectory } from '../src/index.js';

function ids(report) {
  return report.findings.map((f) => f.ruleId);
}

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeRel(root, rel, content) {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, 'utf8');
  return abs;
}

describe('DORA, NIS2 & EU Data Act Resilience Rules (DORA-001..DORA-014)', () => {
  it('exposes exactly 14 deterministic DORA rules', () => {
    assert.equal(RULES.length, 14);
    assert.equal(RULES[0].id, 'DORA-001');
    assert.equal(RULES[13].id, 'DORA-014');
  });

  it('DORA-001: flags unregistered external ICT providers and passes when registered', () => {
    const code = "import Stripe from 'stripe';\nconst url = 'https://api.stripe.com/v1/charges';\n";
    const unreg = scanContent('src/pay.js', code);
    assert.ok(ids(unreg).includes('DORA-001'));
    assert.equal(unreg.counts.vendorsDiscovered, 1);
    assert.equal(unreg.counts.unregisteredVendors, 1);

    const reg = scanContent('src/pay.js', code, { overrides: { approvedVendors: ['stripe'] } });
    assert.ok(!ids(reg).includes('DORA-001'));
    assert.equal(reg.counts.unregisteredVendors, 0);
  });

  it('DORA-002: flags JS/Python/Go/Java HTTP clients missing explicit timeout, passes with timeout', () => {
    const jsBad = "const r = await fetch('https://api.example.com/v1');\n";
    assert.ok(ids(scanContent('src/a.js', jsBad)).includes('DORA-002'));

    const jsOk = "const r = await fetch('https://api.example.com/v1', { signal: AbortSignal.timeout(5000) });\n";
    assert.ok(!ids(scanContent('src/a.js', jsOk)).includes('DORA-002'));

    const pyBad = "resp = requests.get('https://api.example.com/v1')\n";
    assert.ok(ids(scanContent('src/a.py', pyBad)).includes('DORA-002'));

    const pyOk = "resp = requests.get('https://api.example.com/v1', timeout=(3, 10))\n";
    assert.ok(!ids(scanContent('src/a.py', pyOk)).includes('DORA-002'));

    const goBad = 'client := &http.Client{}\n';
    assert.ok(ids(scanContent('main.go', goBad)).includes('DORA-002'));

    const javaBad = 'RestTemplate rt = new RestTemplate();\n';
    assert.ok(ids(scanContent('Client.java', javaBad)).includes('DORA-002'));
  });

  it('DORA-003: flags external ICT call lacking retry backoff / circuit breaker / fallback', () => {
    const noResilience = "await axios.get('https://api.example.com/data', { timeout: 3000 });\n";
    assert.ok(ids(scanContent('src/client.js', noResilience)).includes('DORA-003'));

    const retryNoBackoff = 'const client = axios.create({ timeout: 3000, retries: 5 });\n';
    assert.ok(ids(scanContent('src/client.js', retryNoBackoff)).includes('DORA-003'));

    const resilient = "const client = axios.create({ timeout: 3000, retries: 3, exponentialBackoff: true });\nawait client.get('https://api.example.com/data');\n";
    assert.ok(!ids(scanContent('src/client.js', resilient)).includes('DORA-003'));
  });

  it('DORA-004: flags multi_az = false, single replica without HA, and single-region Terraform', () => {
    const tfBad = 'provider "aws" {\n  region = "eu-central-1"\n}\nresource "aws_db_instance" "db" {\n  multi_az = false\n}\n';
    const res = scanContent('infra/main.tf', tfBad, { overrides: { approvedVendors: ['aws'] } });
    assert.ok(res.findings.filter((f) => f.ruleId === 'DORA-004').length >= 2);

    const k8sBad = 'apiVersion: apps/v1\nkind: Deployment\nspec:\n  replicas: 1\n';
    assert.ok(ids(scanContent('k8s/deploy.yaml', k8sBad)).includes('DORA-004'));

    const k8sOk = 'apiVersion: apps/v1\nkind: Deployment\nspec:\n  replicas: 3\n  topologySpreadConstraints: []\n';
    assert.ok(!ids(scanContent('k8s/deploy.yaml', k8sOk)).includes('DORA-004'));
  });

  it('DORA-005: flags disabled automated backups, PITR, and deletion_protection in Terraform', () => {
    const tf = 'resource "aws_db_instance" "main" {\n  backup_retention_period = 0\n  deletion_protection = false\n  point_in_time_recovery { enabled = false }\n}\n';
    const res = scanContent('infra/db.tf', tf);
    assert.ok(res.findings.filter((f) => f.ruleId === 'DORA-005').length >= 3);
  });

  it('DORA-006 & DORA-007: flags missing RTO/RPO and 4h/24h/72h incident runbook on directory scan, passes when documented', () => {
    const tmp = makeTempDir('dora-docs-');
    try {
      writeRel(tmp, '.env.example', 'STRIPE_API_KEY=sk_test_placeholder\n');
      const cfg = resolveConfig({ rootDir: tmp, overrides: { approvedVendors: ['stripe'] } });
      const missing = runPolicyGate(scanDirectory(tmp, cfg), cfg);
      assert.ok(ids(missing).includes('DORA-006'));
      assert.ok(ids(missing).includes('DORA-007'));

      writeRel(tmp, 'DISASTER_RECOVERY.md', '# DR Plan\nRTO: 1 hour\nRPO: 15 minutes\n');
      writeRel(tmp, 'INCIDENT_RESPONSE.md', '# Incident Response\nDORA initial notice within 4h, NIS2 early warning 24h, full report 72h.\n');
      const fixed = runPolicyGate(scanDirectory(tmp, cfg), cfg);
      assert.ok(!ids(fixed).includes('DORA-006'));
      assert.ok(!ids(fixed).includes('DORA-007'));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('DORA-008: flags proprietary cloud SDK imported in domain code, allows inside adapters/ layer', () => {
    const code = "import { DynamoDBClient } from '@aws-sdk/client-dynamodb';\n";
    const bad = scanContent('src/billing/invoiceService.js', code, { overrides: { approvedVendors: ['aws'] } });
    assert.ok(ids(bad).includes('DORA-008'));

    const good = scanContent('src/adapters/dynamoStore.js', code, { overrides: { approvedVendors: ['aws'] } });
    assert.ok(!ids(good).includes('DORA-008'));
  });

  it('DORA-009: flags plaintext http:// webhook URL and unverified webhook handler, passes verified https', () => {
    const badUrl = "const webhookUrl = 'http://hooks.partner.io/events';\n";
    assert.ok(ids(scanContent('src/hooks.js', badUrl)).includes('DORA-009'));

    const badHandler = "app.post('/webhooks/stripe', (req, res) => {\n  processEvent(req.body);\n  res.sendStatus(200);\n});\n";
    assert.ok(ids(scanContent('src/server.js', badHandler)).includes('DORA-009'));

    const goodHandler = "app.post('/webhooks/stripe', (req, res) => {\n  const sig = req.headers['stripe-signature'];\n  stripe.webhooks.constructEvent(req.rawBody, sig, secret);\n  res.sendStatus(200);\n});\n";
    assert.ok(!ids(scanContent('src/server.js', goodHandler)).includes('DORA-009'));
  });

  it('DORA-010: flags disabled TLS verification across Node, Python, Go, and Postgres configs', () => {
    assert.ok(ids(scanContent('a.js', 'const agent = new Agent({ rejectUnauthorized: false });')).includes('DORA-010'));
    assert.ok(ids(scanContent('a.py', "requests.get('https://x.io', timeout=5, verify=False)")).includes('DORA-010'));
    assert.ok(ids(scanContent('a.go', 'cfg := &tls.Config{ InsecureSkipVerify: true }')).includes('DORA-010'));
    assert.ok(ids(scanContent('.env.example', 'DATABASE_URL=postgres://u:p@db/app?sslmode=disable')).includes('DORA-010'));
  });

  it('DORA-011: flags external fourth-party CDN script missing integrity hash, passes with SRI', () => {
    const bad = '<script src="https://cdn.example.com/sdk.js"></script>';
    assert.ok(ids(scanContent('public/index.html', bad)).includes('DORA-011'));

    const good = '<script src="https://cdn.example.com/sdk.js" integrity="sha384-abc123" crossorigin="anonymous"></script>';
    assert.ok(!ids(scanContent('public/index.html', good)).includes('DORA-011'));
  });

  it('DORA-012: flags critical registered vendor missing exitStrategy / dataExportFormat', () => {
    const tmp = makeTempDir('dora-exit-');
    try {
      writeRel(tmp, 'src/pay.js', "import Stripe from 'stripe';\n");
      writeRel(tmp, 'dora-vendors.json', JSON.stringify({ vendors: [{ id: 'stripe', name: 'Stripe', criticality: 'critical' }] }));
      const cfg = resolveConfig({ rootDir: tmp });
      const res = runPolicyGate(scanDirectory(tmp, cfg), cfg);
      assert.ok(ids(res).includes('DORA-012'));

      writeRel(tmp, 'dora-vendors.json', JSON.stringify({
        vendors: [{ id: 'stripe', name: 'Stripe', criticality: 'critical', exitStrategy: 'Migrate to Adyen within 60d', dataExportFormat: 'JSON/CSV' }],
      }));
      const cfg2 = resolveConfig({ rootDir: tmp });
      const res2 = runPolicyGate(scanDirectory(tmp, cfg2), cfg2);
      assert.ok(!ids(res2).includes('DORA-012'));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('DORA-013: flags disabled audit logging and log retention < 90 days', () => {
    const tf = 'resource "aws_cloudwatch_log_group" "g" {\n  retention_in_days = 14\n}\nresource "aws_db" "d" {\n  enable_audit_log = false\n}\n';
    const res = scanContent('infra/logs.tf', tf);
    assert.equal(res.findings.filter((f) => f.ruleId === 'DORA-013').length, 2);

    const ok = 'resource "aws_cloudwatch_log_group" "g" {\n  retention_in_days = 365\n}\n';
    assert.ok(!ids(scanContent('infra/logs.tf', ok)).includes('DORA-013'));
  });

  it('DORA-014: flags floating wildcard dependencies, Dockerfile :latest, and http:// registry URLs', () => {
    const pkg = JSON.stringify({ dependencies: { foo: '*', bar: 'latest' } });
    assert.equal(scanContent('package.json', pkg).findings.filter((f) => f.ruleId === 'DORA-014').length, 2);

    const docker = 'FROM node:latest\nRUN npm ci\n';
    assert.ok(ids(scanContent('Dockerfile', docker)).includes('DORA-014'));

    const req = '--index-url http://pypi.internal.example/simple\nrequests==2.32.3\n';
    assert.ok(ids(scanContent('requirements.txt', req)).includes('DORA-014'));
  });
});
