import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { classifyFile, listRules, scanContent } from '../src/index.js';

describe('M56 Edge Cases, Multi-Language & Policy Options', () => {
  it('classifies code, Terraform, Helm, Docker Compose, env, manifests, docs, and ignores lockfiles', () => {
    assert.equal(classifyFile('src/app.ts'), 'code');
    assert.equal(classifyFile('worker.py'), 'code');
    assert.equal(classifyFile('infra/rds.tf'), 'terraform');
    assert.equal(classifyFile('charts/api/values-prod.yaml'), 'helm');
    assert.equal(classifyFile('docker-compose.prod.yml'), 'docker-compose');
    assert.equal(classifyFile('.env.example'), 'env');
    assert.equal(classifyFile('package.json'), 'manifest-json');
    assert.equal(classifyFile('requirements.txt'), 'manifest-text');
    assert.equal(classifyFile('Dockerfile.prod'), 'dockerfile');
    assert.equal(classifyFile('INCIDENT_RESPONSE.md'), 'doc');
    assert.equal(classifyFile('package-lock.json'), 'ignore');
  });

  it('listRules filters accurately by family', () => {
    const all = listRules();
    assert.equal(all.total, 14);
    const lockin = listRules({ family: 'eu-data-act-lockin' });
    assert.equal(lockin.total, 1);
    assert.equal(lockin.rules[0].id, 'DORA-008');
  });

  it('DORA-002: passes Go http.Client with Timeout and Java WebClient with responseTimeout', () => {
    const goOk = 'client := &http.Client{ Timeout: 5 * time.Second }\n';
    assert.ok(!scanContent('client.go', goOk).findings.some((f) => f.ruleId === 'DORA-002'));

    const javaOk = 'WebClient.builder().clientConnector(httpClient.responseTimeout(Duration.ofSeconds(5))).build();\n';
    assert.ok(!scanContent('Client.java', javaOk).findings.some((f) => f.ruleId === 'DORA-002'));
  });

  it('DORA-004: passes Terraform with secondary_region / failover_region configured', () => {
    const tfMulti = 'provider "aws" {\n  region = "eu-central-1"\n}\nvariable "failover_region" { default = "eu-west-1" }\n';
    const res = scanContent('infra/main.tf', tfMulti, { overrides: { approvedVendors: ['aws'] } });
    assert.ok(!res.findings.some((f) => f.ruleId === 'DORA-004'));
  });

  it('DORA-008: allows proprietary cloud SDKs under ports/, infra/, and gateways/ layers', () => {
    const gcp = "import { PubSub } from '@google-cloud/pubsub';\n";
    assert.ok(!scanContent('src/ports/queue.js', gcp, { overrides: { approvedVendors: ['gcp'] } }).findings.some((f) => f.ruleId === 'DORA-008'));
    assert.ok(!scanContent('src/infra/pubsub.js', gcp, { overrides: { approvedVendors: ['gcp'] } }).findings.some((f) => f.ruleId === 'DORA-008'));
    assert.ok(scanContent('src/orders/checkout.js', gcp, { overrides: { approvedVendors: ['gcp'] } }).findings.some((f) => f.ruleId === 'DORA-008'));
  });

  it('DORA-009: allows localhost http:// callbacks and Python hmac.compare_digest verified webhooks', () => {
    const local = "const webhookUrl = 'http://localhost:4000/hook';\n";
    assert.ok(!scanContent('src/dev.js', local).findings.some((f) => f.ruleId === 'DORA-009'));

    const pyVerified = "@app.post('/webhooks/adyen')\ndef handle():\n    hmac.compare_digest(sig, expected)\n    return 'ok'\n";
    assert.ok(!scanContent('src/hooks.py', pyVerified).findings.some((f) => f.ruleId === 'DORA-009'));
  });

  it('DORA-010: detects NODE_TLS_REJECT_UNAUTHORIZED=0 and TLSv1.0 in config/code', () => {
    assert.ok(scanContent('.env.example', 'NODE_TLS_REJECT_UNAUTHORIZED=0\n').findings.some((f) => f.ruleId === 'DORA-010'));
    assert.ok(scanContent('src/tls.js', "const opts = { minVersion: 'TLSv1.0' };\n").findings.some((f) => f.ruleId === 'DORA-010'));
  });

  it('DORA-013: honors custom minAuditLogRetentionDays policy threshold', () => {
    const tf = 'resource "aws_cloudwatch_log_group" "g" {\n  retention_in_days = 180\n}\n';
    assert.ok(!scanContent('infra/logs.tf', tf).findings.some((f) => f.ruleId === 'DORA-013'));
    assert.ok(
      scanContent('infra/logs.tf', tf, { overrides: { minAuditLogRetentionDays: 365 } }).findings.some(
        (f) => f.ruleId === 'DORA-013',
      ),
    );
  });

  it('DORA-014: passes pinned Dockerfile image and HTTPS package registries', () => {
    const dockerOk = 'FROM node:24-alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n';
    assert.ok(!scanContent('Dockerfile', dockerOk).findings.some((f) => f.ruleId === 'DORA-014'));

    const reqOk = '--index-url https://pypi.org/simple\nhttpx==0.28.1\n';
    assert.ok(!scanContent('requirements.txt', reqOk).findings.some((f) => f.ruleId === 'DORA-014'));
  });
});
