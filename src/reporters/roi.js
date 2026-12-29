import { TOOL_NAME, TOOL_VERSION } from '../core/engine.js';
import { escapeCsvCell, sha256Hex } from '../core/utils.js';

const ROI_B0501_HEADERS = [
  'B_05.01.0010_ProviderCode',
  'B_05.01.0020_ProviderName',
  'B_05.01.0030_Category',
  'B_05.01.0040_CriticalityTier',
  'B_05.01.0050_RegistrationStatus',
  'B_05.01.0060_ExitStrategyStatus',
  'B_05.01.0070_DataExportFormat',
  'B_05.01.0080_DetectionSources',
  'B_05.01.0090_EvidenceLocations',
];

export function formatDoraRoi(report, { format = 'csv' } = {}) {
  const mode = String(format || 'csv').trim().toLowerCase();
  const vendors = report.vendors || [];

  const records = vendors.map((v) => ({
    'B_05.01.0010_ProviderCode': v.id,
    'B_05.01.0020_ProviderName': v.name,
    'B_05.01.0030_Category': v.category,
    'B_05.01.0040_CriticalityTier': v.criticality,
    'B_05.01.0050_RegistrationStatus': v.registered ? 'REGISTERED' : 'UNREGISTERED',
    'B_05.01.0060_ExitStrategyStatus': v.exitStrategyStatus,
    'B_05.01.0070_DataExportFormat': v.dataExportFormat || 'UNSPECIFIED',
    'B_05.01.0080_DetectionSources': (v.sources || []).join(';'),
    'B_05.01.0090_EvidenceLocations': (v.occurrences || [])
      .slice(0, 10)
      .map((o) => `${o.file}:${o.line}`)
      .join(';'),
  }));

  if (mode === 'json') {
    const payload = {
      template: 'DORA_RoI_B_05.01',
      regulation: 'Regulation (EU) 2022/2554 Art. 28-30',
      tool: report.tool?.name || TOOL_NAME,
      version: report.tool?.version || TOOL_VERSION,
      externalEgress: false,
      piiCollected: false,
      summarySha256: report.summarySha256 || '',
      totalProviders: records.length,
      unregisteredProviders: vendors.filter((v) => !v.registered).length,
      providers: records,
    };
    const sha256 = sha256Hex(JSON.stringify(payload));
    return `${JSON.stringify({ ...payload, integrity: { algorithm: 'SHA-256', sha256 } }, null, 2)}\n`;
  }

  const rows = [ROI_B0501_HEADERS.map(escapeCsvCell).join(',')];
  for (const rec of records) {
    rows.push(ROI_B0501_HEADERS.map((h) => escapeCsvCell(rec[h] ?? '')).join(','));
  }
  return `${rows.join('\r\n')}\r\n`;
}
