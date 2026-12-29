import { resolveConfig, shouldFailGate } from './config.js';
import {
  ALL_RULES,
  RULES,
  runRepoLevelDoraRules,
  scanFileForDoraRules,
} from './rules/index.js';
import { classifyFile } from './scanner.js';
import { discoverVendorsInFile, finalizeVendorInventory } from './vendors.js';
import {
  canonicalStringify,
  normalizeLineEndings,
  sha256Hex,
  sortFindings,
  toPosixPath,
} from './utils.js';

export const TOOL_NAME = 'dora-nis2-resilience-gate';
export const TOOL_DISPLAY_NAME = 'DORA & NIS2 ICT Subprocessor & Resilience Gate';
export const TOOL_VERSION = '1.0.0';
export const TOOL_URI = 'https://github.com/datadock-labs/dora-nis2-resilience-gate';
export const PRIVACY_URI = 'https://datadock-labs.github.io/privacy/github-dora-nis2-resilience-gate.html';

export { ALL_RULES, RULES };

function applyPolicy(findings, config) {
  const disabled = new Set((config.disableRules || []).map((r) => String(r).toUpperCase()));
  const sevOverrides = config.ruleSeverities || {};
  const out = [];
  for (const f of findings) {
    if (disabled.has(f.ruleId)) continue;
    const override = sevOverrides[f.ruleId];
    if (override === 'off') continue;
    out.push({ ...f, severity: override || f.severity });
  }
  return sortFindings(out);
}

export function runPolicyGate(scanResult, config = {}) {
  const start = Date.now();
  const resolvedConfig = {
    failOn: config.failOn || 'error',
    strict: Boolean(config.strict),
    approvedVendors: config.approvedVendors || [],
    vendorMetadata: config.vendorMetadata || {},
    minAuditLogRetentionDays: config.minAuditLogRetentionDays ?? 90,
    disableRules: config.disableRules || [],
    ruleSeverities: config.ruleSeverities || {},
  };

  const disabled = new Set(resolvedConfig.disableRules.map((r) => String(r).toUpperCase()));
  const rulesEvaluated = RULES
    .filter((r) => !disabled.has(r.id) && resolvedConfig.ruleSeverities[r.id] !== 'off')
    .map((r) => r.id);

  const rawFindings = [];
  const vendorMap = new Map();
  const activeFiles = [];

  for (const file of scanResult.files || []) {
    if (file.isBinary || file.skippedLarge || !file.kind || file.kind === 'ignore') continue;
    activeFiles.push(file);
    discoverVendorsInFile(file, vendorMap);
    rawFindings.push(...scanFileForDoraRules(file, resolvedConfig));
  }

  const vendors = finalizeVendorInventory(vendorMap, resolvedConfig);
  const repoFindings = runRepoLevelDoraRules({
    files: activeFiles,
    vendors,
  });

  // In single-file snippet mode (scanContent), keep DORA-001/004/012 but skip repo-wide doc presence checks (DORA-006/007)
  const isSingleFileMode = scanResult.mode === 'content';
  for (const rf of repoFindings) {
    if (isSingleFileMode && (rf.ruleId === 'DORA-006' || rf.ruleId === 'DORA-007')) continue;
    rawFindings.push(rf);
  }

  const findings = applyPolicy(rawFindings, resolvedConfig);

  let errors = 0;
  let warnings = 0;
  let notes = 0;
  for (const f of findings) {
    if (f.severity === 'error') errors += 1;
    else if (f.severity === 'warning') warnings += 1;
    else notes += 1;
  }

  const unregisteredVendors = vendors.filter((v) => !v.registered).length;
  const failed = shouldFailGate({
    errors,
    warnings,
    failOn: resolvedConfig.failOn,
    strict: resolvedConfig.strict,
  });

  const counts = {
    filesScanned: activeFiles.length,
    vendorsDiscovered: vendors.length,
    unregisteredVendors,
    errors,
    warnings,
    notes,
    total: findings.length,
  };

  const summarySha256 = sha256Hex(
    canonicalStringify({
      tool: TOOL_NAME,
      version: TOOL_VERSION,
      status: failed ? 'fail' : 'pass',
      counts,
      vendors: vendors.map((v) => ({ id: v.id, registered: v.registered, criticality: v.criticality })),
      findings: findings.map((f) => ({
        ruleId: f.ruleId,
        severity: f.severity,
        file: f.file,
        line: f.line,
        message: f.message,
      })),
    }),
  );

  return {
    tool: {
      name: TOOL_NAME,
      displayName: TOOL_DISPLAY_NAME,
      version: TOOL_VERSION,
      informationUri: TOOL_URI,
      privacyUri: PRIVACY_URI,
    },
    status: failed ? 'fail' : 'pass',
    failed,
    failOn: resolvedConfig.failOn,
    strict: resolvedConfig.strict,
    externalEgress: false,
    piiCollected: false,
    rulesEvaluated,
    counts,
    vendors,
    summarySha256,
    durationMs: Date.now() - start,
    findings,
  };
}

export function scanContent(
  relPath,
  content,
  { kind = 'auto', rootDir = process.cwd(), configPath = '', vendorRegisterPath = '', overrides = {} } = {},
) {
  const config = resolveConfig({ rootDir, configPath, vendorRegisterPath, overrides });
  const posixRel = toPosixPath(relPath || 'service.js');
  const normalized = normalizeLineEndings(content);
  const resolvedKind = kind && kind !== 'auto' ? String(kind).toLowerCase() : classifyFile(posixRel);
  const effectiveKind = resolvedKind === 'ignore' ? 'code' : resolvedKind;

  return runPolicyGate(
    {
      mode: 'content',
      rootDir,
      files: [{ path: posixRel, content: normalized, kind: effectiveKind, isBinary: false, skippedLarge: false }],
    },
    config,
  );
}

export function listRules({ family = '' } = {}) {
  const filter = String(family || '').trim().toLowerCase();
  const rules = filter ? RULES.filter((r) => r.family === filter) : RULES;
  return {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    externalEgress: false,
    total: rules.length,
    rules: rules.map((r) => ({ ...r })),
  };
}
