import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  ICT_VENDOR_CATALOG,
  formatDoraRoi,
  resolveConfig,
  runPolicyGate,
  scanDirectory,
} from '../src/index.js';

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeRel(root, rel, content) {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, 'utf8');
  return abs;
}

describe('ICT Subprocessor Discovery & DORA RoI B_05.01 Export', () => {
  it('catalog contains >= 30 curated third-party ICT providers', () => {
    assert.ok(ICT_VENDOR_CATALOG.length >= 30);
    assert.ok(ICT_VENDOR_CATALOG.some((v) => v.id === 'aws'));
    assert.ok(ICT_VENDOR_CATALOG.some((v) => v.id === 'stripe'));
    assert.ok(ICT_VENDOR_CATALOG.some((v) => v.id === 'datadog'));
  });

  it('discovers ICT subprocessors across code, package.json, .env.example, Terraform, Helm, and Docker Compose', () => {
    const tmp = makeTempDir('dora-discover-');
    try {
      writeRel(tmp, 'src/notify.js', "const u = 'https://api.sendgrid.com/v3/mail/send';\n");
      writeRel(tmp, 'package.json', JSON.stringify({ dependencies: { stripe: '17.0.0', '@sentry/node': '8.0.0' } }));
      writeRel(tmp, '.env.example', 'DATADOG_API_KEY=placeholder\nOPENAI_API_KEY=placeholder\n');
      writeRel(tmp, 'infra/main.tf', 'provider "aws" {\n  region = "eu-central-1"\n}\nprovider "cloudflare" {}\n');
      writeRel(tmp, 'helm/values.yaml', 'endpoint: https://app.snowflakecomputing.com\n');
      writeRel(tmp, 'docker-compose.yml', 'services:\n  api:\n    environment:\n      - TWILIO_ACCOUNT_SID=AC000\n');

      const cfg = resolveConfig({ rootDir: tmp });
      const report = runPolicyGate(scanDirectory(tmp, cfg), cfg);
      const foundIds = report.vendors.map((v) => v.id);

      for (const expected of ['aws', 'cloudflare', 'datadog', 'openai', 'sendgrid', 'sentry', 'snowflake', 'stripe', 'twilio']) {
        assert.ok(foundIds.includes(expected), `expected vendor ${expected} in ${foundIds.join(',')}`);
      }
      assert.equal(report.counts.vendorsDiscovered, 9);
      assert.equal(report.counts.unregisteredVendors, 9);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('exports official DORA Register of Information (B_05.01) CSV with CRLF and required columns', () => {
    const tmp = makeTempDir('dora-roi-csv-');
    try {
      writeRel(tmp, '.env.example', 'STRIPE_API_KEY=test\nDATADOG_API_KEY=test\n');
      writeRel(tmp, 'dora-vendors.json', JSON.stringify({
        vendors: [{ id: 'stripe', name: 'Stripe', criticality: 'critical', exitStrategy: 'Adyen failover', dataExportFormat: 'JSON' }],
      }));
      const cfg = resolveConfig({ rootDir: tmp });
      const report = runPolicyGate(scanDirectory(tmp, cfg), cfg);
      const roiCsv = formatDoraRoi(report, { format: 'csv' });

      assert.ok(roiCsv.includes('\r\n'));
      assert.ok(roiCsv.startsWith('B_05.01.0010_ProviderCode,B_05.01.0020_ProviderName,B_05.01.0030_Category'));
      assert.ok(roiCsv.includes('stripe,Stripe,Payments,critical,REGISTERED,Documented,JSON'));
      assert.ok(roiCsv.includes('datadog,Datadog,Observability / SIEM,high,UNREGISTERED'));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('exports DORA RoI B_05.01 JSON with SHA-256 integrity envelope', () => {
    const tmp = makeTempDir('dora-roi-json-');
    try {
      writeRel(tmp, 'infra/main.tf', 'provider "google" {}\n');
      const cfg = resolveConfig({ rootDir: tmp });
      const report = runPolicyGate(scanDirectory(tmp, cfg), cfg);
      const roi = JSON.parse(formatDoraRoi(report, { format: 'json' }));

      assert.equal(roi.template, 'DORA_RoI_B_05.01');
      assert.equal(roi.totalProviders, 1);
      assert.equal(roi.unregisteredProviders, 1);
      assert.equal(roi.providers[0]['B_05.01.0010_ProviderCode'], 'gcp');
      assert.equal(roi.integrity.algorithm, 'SHA-256');
      assert.match(roi.integrity.sha256, /^[0-9a-f]{64}$/);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('supports .datadock-policy.json approvedVendors and ruleSeverities overrides', () => {
    const tmp = makeTempDir('dora-policy-');
    try {
      writeRel(tmp, '.env.example', 'STRIPE_API_KEY=x\n');
      writeRel(tmp, 'DISASTER_RECOVERY.md', 'RTO: 1h, RPO: 15m');
      writeRel(tmp, 'INCIDENT_RESPONSE.md', '4h / 24h / 72h reporting');
      writeRel(tmp, '.datadock-policy.json', JSON.stringify({
        approvedVendors: ['stripe'],
        disableRules: ['DORA-012'],
      }));
      const cfg = resolveConfig({ rootDir: tmp });
      const report = runPolicyGate(scanDirectory(tmp, cfg), cfg);
      assert.equal(report.status, 'pass');
      assert.equal(report.counts.total, 0);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('throws ConfigError on invalid vendor register JSON or missing file', () => {
    const tmp = makeTempDir('dora-bad-reg-');
    try {
      assert.throws(() => resolveConfig({ rootDir: tmp, vendorRegisterPath: 'missing.json' }), /Vendor register file not found/);
      const bad = writeRel(tmp, 'bad.json', '{not-json');
      assert.throws(() => resolveConfig({ rootDir: tmp, vendorRegisterPath: bad }), /Invalid JSON/);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
