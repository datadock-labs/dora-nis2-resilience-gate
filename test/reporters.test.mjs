import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  SARIF_VERSION,
  formatCsv,
  formatJson,
  formatMarkdown,
  formatSarif,
  scanContent,
} from '../src/index.js';

describe('Reporters (SARIF, CSV, JSON, Markdown) — M56', () => {
  const sampleReport = scanContent(
    'src/payment.js',
    "import Stripe from 'stripe';\nconst r = await axios.post('https://api.stripe.com/v1/charges');\nconst hook = 'http://hooks.partner.io/cb';\n",
  );

  it('generates valid SARIF 2.1.0 with DORA/NIS2 regulation tags and zero egress', () => {
    const sarif = JSON.parse(formatSarif(sampleReport));
    assert.equal(sarif.version, SARIF_VERSION);
    assert.equal(sarif.runs[0].properties.externalEgress, false);
    assert.equal(sarif.runs[0].properties.piiCollected, false);
    assert.equal(sarif.runs[0].tool.driver.rules.length, 14);
    assert.ok(sarif.runs[0].results.length >= 3);
  });

  it('generates deterministic SHA-256 JSON integrity envelope', () => {
    const parsed = JSON.parse(formatJson(sampleReport));
    assert.equal(parsed.integrity.algorithm, 'SHA-256');
    const copy = { ...parsed };
    delete copy.integrity;
    const expected = crypto.createHash('sha256').update(JSON.stringify(copy)).digest('hex');
    assert.equal(parsed.integrity.sha256, expected);
  });

  it('generates RFC 4180 CRLF CSV with CWE-1236 formula neutralization', () => {
    const csv = formatCsv(sampleReport);
    assert.ok(csv.includes('\r\n'));
    assert.ok(csv.startsWith('severity,ruleId,regulation,roiRef,family,file,line,message,recommendation\r\n'));

    const safeCsv = formatCsv({
      ...sampleReport,
      findings: [{ ...sampleReport.findings[0], message: '+HYPERLINK("http://evil")' }],
    });
    assert.ok(safeCsv.includes("'+HYPERLINK"));
  });

  it('generates Markdown Step Summary with discovered ICT subprocessors table and SHA-256 digest', () => {
    const md = formatMarkdown(sampleReport);
    assert.ok(md.includes('DORA & NIS2 ICT Subprocessor & Resilience Gate'));
    assert.ok(md.includes('Discovered ICT Subprocessors'));
    assert.ok(md.includes('Stripe'));
    assert.ok(md.includes('SHA-256 Digest'));
  });

  it('generates passing Markdown summary when zero findings exist', () => {
    const clean = scanContent('src/util.js', 'export const sum = (a, b) => a + b;\n');
    assert.equal(clean.status, 'pass');
    assert.ok(formatMarkdown(clean).includes('**PASS**'));
  });
});
