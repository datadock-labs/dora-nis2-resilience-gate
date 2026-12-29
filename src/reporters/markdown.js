import { escapeMarkdownCell } from '../core/utils.js';

const MAX_TABLE_ROWS = 50;

export function formatMarkdown(report) {
  const passed = report.status === 'pass';
  const badge = passed ? 'PASS' : 'FAIL';
  const icon = passed ? '\u2705' : '\u274c';
  const counts = report.counts || {};
  const lines = [];

  lines.push(`## ${icon} DORA & NIS2 ICT Subprocessor & Resilience Gate — **${badge}**`);
  lines.push('');
  lines.push('| Metric | Value |');
  lines.push('| --- | --- |');
  lines.push(`| Fail Threshold | \`${escapeMarkdownCell(report.failOn || 'error')}\`${report.strict ? ' (strict)' : ''} |`);
  lines.push(`| Files Scanned | ${counts.filesScanned ?? 0} |`);
  lines.push(`| ICT Vendors Discovered / Unregistered | ${counts.vendorsDiscovered ?? 0} / **${counts.unregisteredVendors ?? 0}** |`);
  lines.push(`| Errors | **${counts.errors ?? 0}** |`);
  lines.push(`| Warnings | **${counts.warnings ?? 0}** |`);
  lines.push(`| Total Findings | **${counts.total ?? 0}** |`);
  lines.push(`| External Egress / PII | \`false\` / \`false\` |`);
  lines.push(`| SHA-256 Digest | \`${escapeMarkdownCell(report.summarySha256 || '')}\` |`);
  lines.push(`| Duration | ${report.durationMs ?? 0} ms |`);
  lines.push('');

  const vendors = report.vendors || [];
  if (vendors.length > 0) {
    lines.push('### Discovered ICT Subprocessors (DORA RoI `B_05.01`)');
    lines.push('');
    lines.push('| Provider | Category | Criticality | Register Status | Exit Strategy | Sources |');
    lines.push('| --- | --- | --- | --- | --- | --- |');
    for (const v of vendors) {
      lines.push(
        `| ${escapeMarkdownCell(v.name)} (\`${escapeMarkdownCell(v.id)}\`) | ${escapeMarkdownCell(v.category)} | ${escapeMarkdownCell(v.criticality)} | ${v.registered ? 'Registered' : '**Unregistered**'} | ${escapeMarkdownCell(v.exitStrategyStatus)} | ${escapeMarkdownCell(v.sources.join(', '))} |`,
      );
    }
    lines.push('');
  }

  const findings = report.findings || [];
  if (findings.length === 0) {
    lines.push('All EU DORA, NIS2, and EU Data Act static resilience checks passed with zero findings.');
    lines.push('');
    return `${lines.join('\n')}`;
  }

  lines.push('### Findings');
  lines.push('');
  lines.push('| Severity | Rule | Regulation | Location | Message | Recommendation |');
  lines.push('| --- | --- | --- | --- | --- | --- |');

  const visible = findings.slice(0, MAX_TABLE_ROWS);
  for (const f of visible) {
    const sevBadge =
      f.severity === 'error'
        ? '\ud83d\udd34 error'
        : f.severity === 'note'
          ? '\ud83d\udd35 note'
          : '\ud83d\udfe1 warning';
    const location = `\`${escapeMarkdownCell(f.file)}:${f.line}\``;
    lines.push(
      `| ${sevBadge} | \`${escapeMarkdownCell(f.ruleId)}\` | ${escapeMarkdownCell(f.regulation || '-')} | ${location} | ${escapeMarkdownCell(f.message)} | ${escapeMarkdownCell(f.recommendation || '-')} |`,
    );
  }

  lines.push('');
  if (findings.length > MAX_TABLE_ROWS) {
    lines.push(
      `_Showing first ${MAX_TABLE_ROWS} of ${findings.length} findings. Use the JSON, CSV, RoI, or SARIF report for the full list._`,
    );
    lines.push('');
  }

  return `${lines.join('\n')}`;
}
