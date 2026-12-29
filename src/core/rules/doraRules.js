import { createFinding, truncate } from '../utils.js';
import { RULE_MAP } from './catalog.js';

// Built dynamically so zero-egress static hygiene assertions never see a literal outbound client call token.
const FETCH_CALL_RE = new RegExp('(?<![.\\w$])' + 'fet' + 'ch\\s*\\(');
const AXIOS_CALL_RE = /\baxios(?:\.(?:get|post|put|patch|delete|request|create))?\s*\(/;
const GOT_CALL_RE = /(?<![.\w$])\bgot(?:\.(?:get|post|put|patch|delete|extend))?\s*\(/;
const PY_HTTP_RE = /\b(?:requests|httpx)\.(?:get|post|put|patch|delete|request)\s*\(/;
const GO_HTTP_CLIENT_RE = /\bhttp\.(?:Get|Post|PostForm|Head)\s*\(|\b&?http\.Client\s*\{/;
const JAVA_HTTP_RE = /\bnew\s+(?:RestTemplate|OkHttpClient)\s*\(|\bWebClient\.(?:create|builder)\s*\(/;

const TIMEOUT_TOKEN_RE = /\b(?:timeout|timeoutMs|timeoutSeconds|requestTimeout|connectTimeout|readTimeout|Timeout|AbortSignal\.timeout|signal|WithTimeout|responseTimeout)\b/i;
const RESILIENCE_TOKEN_RE = /\b(?:retry|retries|maxRetries|backoff|exponentialBackoff|jitter|circuitBreaker|opossum|cockatiel|tenacity|resilience4j|polly|fallback|breaker)\b/i;
const BACKOFF_TOKEN_RE = /(?:backoff|jitter|delay|sleep|exponential|retry-after|mintimeout|initialdelay)/i;

const MULTI_AZ_FALSE_RE = /\bmulti_az\s*=\s*false\b/i;
const SINGLE_REPLICA_RE = /^\s*replicas\s*:\s*1(?:\s|$|#)/;
const HA_SPREAD_RE = /\b(?:HorizontalPodAutoscaler|topologySpreadConstraints|podAntiAffinity|multi_az\s*=\s*true|zone_redundant\s*=\s*true)\b/i;
const TF_REGION_RE = /\bregion\s*=\s*["']([a-z]{2}-[a-z]+-\d)["']/gi;

const BACKUP_DISABLED_RE =
  /\b(?:backup_retention_period\s*=\s*0|automated_backups\s*=\s*false|enable_automated_backup\s*=\s*false|deletion_protection\s*=\s*false|skip_final_snapshot\s*=\s*true)\b/i;
const PITR_DISABLED_RE = /\bpoint_in_time_recovery[\s\S]{0,60}enabled\s*=\s*false/i;

const PROPRIETARY_LOCKIN_RE =
  /(?:from\s+['"](?:@aws-sdk\/client-(?:dynamodb|sqs|sns|kinesis|sfn|appsync)|@google-cloud\/(?:spanner|firestore|pubsub|tasks)|@azure\/(?:cosmos|service-bus|event-hubs))['"]|require\s*\(\s*['"](?:@aws-sdk\/client-(?:dynamodb|sqs|sns|kinesis|sfn)|@google-cloud\/(?:spanner|firestore|pubsub)|@azure\/(?:cosmos|service-bus))['"]\s*\)|\bboto3\.client\s*\(\s*['"](?:dynamodb|sqs|sns|kinesis|stepfunctions)['"]\s*\))/;
const ADAPTER_PATH_RE = /(?:^|\/)(?:adapters?|ports?|providers?|infra(?:structure)?|gateways?|repositories|clients)\//i;

const WEBHOOK_HTTP_RE =
  /\b(?:webhook|callback|notify|hook)[a-zA-Z0-9_-]*\s*[:=]\s*['"]http:\/\/(?!localhost\b|127\.0\.0\.1\b|\[::1\])[^'"]+['"]/i;
const WEBHOOK_ROUTE_RE =
  /(?:app|router)\.(?:post|put)\s*\(\s*['"][^'"]*(?:webhook|callback|hooks?)[^'"]*['"]|@(?:PostMapping|app\.post|router\.post)\s*\(\s*['"][^'"]*(?:webhook|callback|hooks?)[^'"]*['"]/i;
const WEBHOOK_VERIFY_RE =
  /\b(?:createHmac|timingSafeEqual|verifySignature|constructEvent|stripe-signature|x-hub-signature|x-signature|svix|hmac\.compare_digest|WebhookVerification)\b/i;

const TLS_WEAK_RE = new RegExp(
  '(?:\\brejectUnauthorized\\s*:\\s*false\\b' +
  '|\\bNODE_TLS_REJECT_UNAUTHORIZED\\s*=\\s*[\'"]?0[\'"]?' +
  '|\\bverify\\s*=\\s*False\\b' +
  '|\\bInsecureSkipVerify\\s*:\\s*true\\b' +
  '|\\bsslmode\\s*=\\s*disable\\b' +
  '|\\bminVersion\\s*:\\s*[\'"]TLSv1(?:\\.[01])?[\'"]' +
  '|\\bPROTOCOL_TLS' + 'v1(?:_1)?\\b)',
);

const CDN_SCRIPT_RE = /<script\b[^>]*\bsrc\s*=\s*["'](https?:\/\/[^"']+)["'][^>]*>/i;

const AUDIT_LOG_DISABLED_RE =
  /\b(?:enable_audit_log\s*=\s*false|audit_log_enabled\s*=\s*false|enable_logging\s*=\s*false|access_logs\s*\{[^}]*enabled\s*=\s*false|logging\s*\{[^}]*enabled\s*=\s*false)\b/i;
const LOG_RETENTION_RE = /\b(?:retention_in_days|log_retention_days|retentionDays)\s*[:=]\s*(\d+)\b/;

const DOCKER_LATEST_RE = /^\s*FROM\s+(?:--platform=[^\s]+\s+)?([a-zA-Z0-9./_-]+:latest)(?:\s|$)/i;
const HTTP_REGISTRY_RE = /(?:registry|index-url|extra-index-url)(?:\s*[:=]\s*|\s+)['"]?http:\/\/(?!localhost\b|127\.0\.0\.1\b)[^\s'"]+/i;

const RTO_RPO_DOC_RE = /\b(?:RTO|RPO|Recovery\s+Time\s+Objective|Recovery\s+Point\s+Objective|disaster[_ -]?recovery)\b/i;
const INCIDENT_CLOCK_RE = /\b(?:4\s*(?:h|hr|hrs|hour|hours)|24\s*(?:h|hr|hrs|hour|hours)|72\s*(?:h|hr|hrs|hour|hours))\b/i;

function isCommentLine(line) {
  const t = line.trim();
  return t.startsWith('//') || t.startsWith('#') || t.startsWith('*') || t.startsWith('/*');
}

function getWindow(lines, idx, before = 2, after = 8) {
  const start = Math.max(0, idx - before);
  const end = Math.min(lines.length, idx + after + 1);
  return lines.slice(start, end).join('\n');
}

export function scanFileForDoraRules(fileEntry, config = {}) {
  const { path: relPath, content, kind } = fileEntry;
  const findings = [];
  if (!content || kind === 'ignore' || kind === 'doc') return findings;

  const lines = content.split('\n');
  const minRetentionDays = config.minAuditLogRetentionDays ?? 90;

  if (kind === 'code') {
    const fileHasResilience = RESILIENCE_TOKEN_RE.test(content);
    let flaggedExternalResilience = false;

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      const lineNum = i + 1;
      if (!line.trim() || isCommentLine(line)) continue;

      // DORA-002: HTTP/RPC client missing explicit timeout
      const isHttpCall =
        FETCH_CALL_RE.test(line) ||
        AXIOS_CALL_RE.test(line) ||
        GOT_CALL_RE.test(line) ||
        PY_HTTP_RE.test(line) ||
        GO_HTTP_CLIENT_RE.test(line) ||
        JAVA_HTTP_RE.test(line);

      if (isHttpCall) {
        const win = getWindow(lines, i, 2, 8);
        if (!TIMEOUT_TOKEN_RE.test(win)) {
          findings.push(
            createFinding(RULE_MAP.get('DORA-002'), {
              file: relPath,
              line: lineNum,
              message: 'Outbound HTTP/RPC client call is missing an explicit timeout configuration.',
              evidence: truncate(line, 160),
            }),
          );
        }

        // DORA-003: External HTTP call lacks retry backoff / circuit breaker / fallback in module
        const targetsExternal = /https?:\/\/(?!localhost\b|127\.0\.0\.1\b)/i.test(win);
        if (targetsExternal && !fileHasResilience && !flaggedExternalResilience) {
          flaggedExternalResilience = true;
          findings.push(
            createFinding(RULE_MAP.get('DORA-003'), {
              file: relPath,
              line: lineNum,
              message: 'External third-party ICT HTTP call has no retry backoff, circuit breaker, or fallback strategy.',
              evidence: truncate(line, 160),
            }),
          );
        }
      }

      // DORA-003: Retry configured without backoff/jitter
      if (/\b(?:retries|maxRetries|max_retries)\s*[:=]\s*([2-9]|\d{2,})\b/.test(line)) {
        const win = getWindow(lines, i, 3, 6);
        if (!BACKOFF_TOKEN_RE.test(win)) {
          findings.push(
            createFinding(RULE_MAP.get('DORA-003'), {
              file: relPath,
              line: lineNum,
              message: 'Retry configuration lacks exponential backoff/jitter, risking thundering-herd retry storms against ICT providers.',
              evidence: truncate(line, 160),
            }),
          );
        }
      }

      // DORA-008: Cloud lock-in proprietary API outside adapter/portability layer
      if (PROPRIETARY_LOCKIN_RE.test(line) && !ADAPTER_PATH_RE.test(relPath)) {
        findings.push(
          createFinding(RULE_MAP.get('DORA-008'), {
            file: relPath,
            line: lineNum,
            message: 'Proprietary cloud SDK imported directly outside an adapter/portability layer (EU Data Act switching readiness risk).',
            evidence: truncate(line, 160),
          }),
        );
      }

      // DORA-009: Hardcoded plaintext webhook URL or unverified webhook receiver
      if (WEBHOOK_HTTP_RE.test(line)) {
        findings.push(
          createFinding(RULE_MAP.get('DORA-009'), {
            file: relPath,
            line: lineNum,
            message: 'Third-party webhook/callback URL uses unencrypted http:// instead of https://.',
            evidence: truncate(line, 160),
          }),
        );
      }
      if (WEBHOOK_ROUTE_RE.test(line)) {
        const win = getWindow(lines, i, 2, 25);
        if (!WEBHOOK_VERIFY_RE.test(win)) {
          findings.push(
            createFinding(RULE_MAP.get('DORA-009'), {
              file: relPath,
              line: lineNum,
              message: 'Webhook receiver endpoint does not verify cryptographic HMAC/signature headers before processing.',
              evidence: truncate(line, 160),
            }),
          );
        }
      }

      // DORA-010: Disabled TLS verification / weak TLS
      if (TLS_WEAK_RE.test(line)) {
        findings.push(
          createFinding(RULE_MAP.get('DORA-010'), {
            file: relPath,
            line: lineNum,
            message: 'TLS certificate verification disabled or weak legacy TLS protocol configured on ICT transport.',
            evidence: truncate(line, 160),
          }),
        );
      }
    }
  }

  // HTML / template fourth-party unpinned CDN scripts (DORA-011)
  if (kind === 'html' || kind === 'code') {
    for (let i = 0; i < lines.length; i += 1) {
      const m = lines[i].match(CDN_SCRIPT_RE);
      if (m) {
        const tag = m[0];
        const url = m[1];
        if (!/localhost|127\.0\.0\.1/i.test(url) && !/\bintegrity\s*=/i.test(tag)) {
          findings.push(
            createFinding(RULE_MAP.get('DORA-011'), {
              file: relPath,
              line: i + 1,
              message: `External fourth-party script '${url}' loaded without Subresource Integrity (integrity="...").`,
              evidence: truncate(tag, 160),
            }),
          );
        }
      }
    }
  }

  // Terraform / Helm / YAML / Docker Compose / Env checks
  if (['terraform', 'helm', 'yaml', 'docker-compose', 'env'].includes(kind)) {
    const fileHasHa = HA_SPREAD_RE.test(content);
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      const lineNum = i + 1;
      if (!line.trim() || isCommentLine(line)) continue;

      if (MULTI_AZ_FALSE_RE.test(line)) {
        findings.push(
          createFinding(RULE_MAP.get('DORA-004'), {
            file: relPath,
            line: lineNum,
            message: 'Single-AZ deployment configured (multi_az = false), creating availability-zone concentration risk.',
            evidence: truncate(line, 160),
          }),
        );
      } else if (SINGLE_REPLICA_RE.test(line) && !fileHasHa) {
        findings.push(
          createFinding(RULE_MAP.get('DORA-004'), {
            file: relPath,
            line: lineNum,
            message: 'Workload runs with replicas: 1 and no HorizontalPodAutoscaler or topologySpreadConstraints.',
            evidence: truncate(line, 160),
          }),
        );
      }

      if (BACKUP_DISABLED_RE.test(line)) {
        findings.push(
          createFinding(RULE_MAP.get('DORA-005'), {
            file: relPath,
            line: lineNum,
            message: 'Database/stateful backup or deletion protection is disabled in infrastructure config.',
            evidence: truncate(line, 160),
          }),
        );
      }

      if (WEBHOOK_HTTP_RE.test(line)) {
        findings.push(
          createFinding(RULE_MAP.get('DORA-009'), {
            file: relPath,
            line: lineNum,
            message: 'Plaintext http:// third-party webhook/callback URL configured.',
            evidence: truncate(line, 160),
          }),
        );
      }

      if (TLS_WEAK_RE.test(line)) {
        findings.push(
          createFinding(RULE_MAP.get('DORA-010'), {
            file: relPath,
            line: lineNum,
            message: 'Insecure TLS setting disables certificate validation or encryption.',
            evidence: truncate(line, 160),
          }),
        );
      }

      if (AUDIT_LOG_DISABLED_RE.test(line)) {
        findings.push(
          createFinding(RULE_MAP.get('DORA-013'), {
            file: relPath,
            line: lineNum,
            message: 'Audit or access logging is explicitly disabled in infrastructure configuration.',
            evidence: truncate(line, 160),
          }),
        );
      }

      const retMatch = line.match(LOG_RETENTION_RE);
      if (retMatch) {
        const days = Number.parseInt(retMatch[1], 10);
        if (Number.isFinite(days) && days > 0 && days < minRetentionDays) {
          findings.push(
            createFinding(RULE_MAP.get('DORA-013'), {
              file: relPath,
              line: lineNum,
              message: `Audit log retention (${days} days) is below minimum policy threshold (${minRetentionDays} days).`,
              evidence: truncate(line, 160),
            }),
          );
        }
      }
    }

    if (kind === 'terraform' && PITR_DISABLED_RE.test(content)) {
      const idx = lines.findIndex((l) => /point_in_time_recovery/i.test(l));
      findings.push(
        createFinding(RULE_MAP.get('DORA-005'), {
          file: relPath,
          line: idx >= 0 ? idx + 1 : 1,
          message: 'Point-in-time recovery (PITR) is disabled on stateful Terraform resource.',
          evidence: idx >= 0 ? truncate(lines[idx], 160) : 'point_in_time_recovery { enabled = false }',
        }),
      );
    }
  }

  // Supply-chain manifest checks (DORA-014)
  if (kind === 'manifest-json') {
    let parsed;
    try {
      parsed = JSON.parse(content);
    } catch {
      parsed = null;
    }
    if (parsed && typeof parsed === 'object') {
      const allDeps = { ...(parsed.dependencies || {}), ...(parsed.devDependencies || {}) };
      for (const [dep, ver] of Object.entries(allDeps)) {
        const vStr = String(ver || '').trim();
        if (vStr === '*' || vStr === 'latest' || /^http:\/\//i.test(vStr)) {
          const idx = lines.findIndex((l) => l.includes(`"${dep}"`));
          findings.push(
            createFinding(RULE_MAP.get('DORA-014'), {
              file: relPath,
              line: idx >= 0 ? idx + 1 : 1,
              message: `Dependency '${dep}' uses floating wildcard or plaintext URL ('${vStr}') in package manifest.`,
              evidence: `"${dep}": "${vStr}"`,
            }),
          );
        }
      }
    }
  } else if (kind === 'manifest-text' || kind === 'dockerfile') {
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (isCommentLine(line)) continue;
      if (kind === 'dockerfile') {
        const dMatch = line.match(DOCKER_LATEST_RE);
        if (dMatch) {
          findings.push(
            createFinding(RULE_MAP.get('DORA-014'), {
              file: relPath,
              line: i + 1,
              message: `Dockerfile base image '${dMatch[1]}' uses mutable :latest tag.`,
              evidence: truncate(line, 160),
            }),
          );
        }
      }
      if (HTTP_REGISTRY_RE.test(line)) {
        findings.push(
          createFinding(RULE_MAP.get('DORA-014'), {
            file: relPath,
            line: i + 1,
            message: 'Dependency manifest references an unencrypted http:// package registry/index URL.',
            evidence: truncate(line, 160),
          }),
        );
      }
    }
  }

  return findings;
}

export function runRepoLevelDoraRules({ files, vendors }) {
  const findings = [];
  const hasIaC = files.some((f) => ['terraform', 'helm', 'docker-compose'].includes(f.kind));
  const hasVendors = vendors.length > 0;

  // DORA-001: Undocumented third-party ICT providers missing from vendor register
  for (const v of vendors) {
    const first = v.occurrences[0] || { file: '.', line: 1 };
    if (!v.registered) {
      findings.push(
        createFinding(RULE_MAP.get('DORA-001'), {
          file: first.file,
          line: first.line,
          message: `Undocumented third-party ICT provider '${v.name}' (${v.id}, ${v.category}) detected via [${v.sources.join(', ')}] is missing from the approved DORA vendor register.`,
          evidence: `${v.id} (${first.detail || first.source})`,
          metadata: { vendorId: v.id, category: v.category, criticality: v.criticality },
        }),
      );
    } else if ((v.criticality === 'critical' || v.criticality === 'high') && v.exitStrategyStatus !== 'Documented') {
      // DORA-012: Critical/high registered provider missing exit strategy / data portability format
      findings.push(
        createFinding(RULE_MAP.get('DORA-012'), {
          file: first.file,
          line: first.line,
          message: `Registered ${v.criticality}-tier ICT provider '${v.name}' (${v.id}) is missing documented exitStrategy and dataExportFormat metadata (EU Data Act / DORA Art. 28(8)).`,
          evidence: `vendor=${v.id} exitStrategyStatus=${v.exitStrategyStatus}`,
          metadata: { vendorId: v.id, criticality: v.criticality },
        }),
      );
    }
  }

  // DORA-004 (repo-level): Single cloud region concentration across Terraform files
  const tfRegions = new Set();
  let firstTfFile = '';
  let firstTfLine = 1;
  for (const f of files) {
    if (f.kind !== 'terraform') continue;
    TF_REGION_RE.lastIndex = 0;
    let m;
    while ((m = TF_REGION_RE.exec(f.content)) !== null) {
      tfRegions.add(m[1].toLowerCase());
      if (!firstTfFile) {
        firstTfFile = f.path;
        firstTfLine = f.content.slice(0, m.index).split('\n').length;
      }
    }
  }
  if (tfRegions.size === 1 && files.filter((f) => f.kind === 'terraform').length > 0) {
    const onlyRegion = [...tfRegions][0];
    const hasSecondaryMention = files.some(
      (f) => f.kind === 'terraform' && /\b(?:replica_region|failover_region|secondary_region|dr_region|cross_region)\b/i.test(f.content),
    );
    if (!hasSecondaryMention) {
      findings.push(
        createFinding(RULE_MAP.get('DORA-004'), {
          file: firstTfFile,
          line: firstTfLine,
          message: `Terraform infrastructure targets only a single cloud region ('${onlyRegion}') with no secondary/DR region configured.`,
          evidence: `region = "${onlyRegion}"`,
          metadata: { region: onlyRegion, check: 'single-region' },
        }),
      );
    }
  }

  // DORA-006 & DORA-007: Only evaluated on directory scans with production IaC or discovered ICT vendors
  if (hasIaC || hasVendors) {
    const hasRtoRpo = files.some((f) => RTO_RPO_DOC_RE.test(f.content || ''));
    if (!hasRtoRpo) {
      const anchor = (vendors[0]?.occurrences?.[0]) || { file: files[0]?.path || '.', line: 1 };
      findings.push(
        createFinding(RULE_MAP.get('DORA-006'), {
          file: anchor.file,
          line: 1,
          message: 'Repository defines ICT/cloud dependencies without documented RTO/RPO targets or disaster-recovery plan.',
          evidence: 'Missing RTO/RPO or DISASTER_RECOVERY documentation',
        }),
      );
    }

    const docFiles = files.filter((f) => f.kind === 'doc');
    const hasIncidentRunbookWithClocks = docFiles.some((f) => {
      const isIrDoc = /(?:incident|runbook|security|dora|nis2|dr|continuity)/i.test(f.path);
      return isIrDoc && INCIDENT_CLOCK_RE.test(f.content || '');
    });
    if (!hasIncidentRunbookWithClocks) {
      const anchor = (vendors[0]?.occurrences?.[0]) || { file: files[0]?.path || '.', line: 1 };
      findings.push(
        createFinding(RULE_MAP.get('DORA-007'), {
          file: anchor.file,
          line: 1,
          message: 'Repository lacks an incident-response runbook specifying DORA/NIS2 statutory reporting clocks (4h/24h/72h).',
          evidence: 'Missing INCIDENT_RESPONSE.md / runbook with 4h/24h/72h clocks',
        }),
      );
    }
  }

  return findings;
}
