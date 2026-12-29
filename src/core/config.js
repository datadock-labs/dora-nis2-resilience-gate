import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_CONFIG_FILENAME = '.datadock-policy.json';
export const DEFAULT_VENDOR_REGISTER_FILES = Object.freeze([
  'dora-vendors.json',
  'vendor-register.json',
  'compliance/dora-vendors.json',
  'docs/vendor-register.json',
]);

export const DEFAULT_IGNORE_PATHS = Object.freeze([
  '.git',
  'node_modules',
  'vendor',
  'dist',
  'build',
  'coverage',
  'target',
  '__pycache__',
  '.venv',
  'venv',
]);

const VALID_FAIL_ON = new Set(['error', 'warning', 'none']);
const VALID_SEVERITIES = new Set(['error', 'warning', 'note', 'off']);

export class ConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ConfigError';
  }
}

export function createDefaultConfig() {
  return {
    failOn: 'error',
    strict: false,
    vendorRegisterPath: '',
    approvedVendors: [],
    vendorMetadata: {},
    minAuditLogRetentionDays: 90,
    ignorePaths: [...DEFAULT_IGNORE_PATHS],
    disableRules: [],
    ruleSeverities: {},
  };
}

function normalizeStringList(value, fieldName) {
  if (value === undefined || value === null || value === '') return undefined;
  if (Array.isArray(value)) {
    return value.map((item) => String(item).trim()).filter(Boolean);
  }
  if (typeof value === 'string') {
    return value.split(',').map((item) => item.trim()).filter(Boolean);
  }
  throw new ConfigError(`Invalid '${fieldName}' value: expected array or comma-separated string.`);
}

export function loadVendorRegister(registerPath) {
  if (!registerPath) return { approvedVendors: [], vendorMetadata: {}, sourceFile: '' };
  if (!fs.existsSync(registerPath)) {
    throw new ConfigError(`Vendor register file not found: '${registerPath}'.`);
  }
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(registerPath, 'utf8'));
  } catch (err) {
    throw new ConfigError(`Invalid JSON in vendor register '${registerPath}': ${err.message}`);
  }

  const approved = [];
  const metadata = {};
  const entries = Array.isArray(parsed)
    ? parsed
    : Array.isArray(parsed?.vendors)
      ? parsed.vendors
      : Array.isArray(parsed?.providers)
        ? parsed.providers
        : [];

  for (const item of entries) {
    if (typeof item === 'string') {
      const id = item.trim().toLowerCase();
      if (id) {
        approved.push(id);
        metadata[id] = { id };
      }
    } else if (item && typeof item === 'object') {
      const id = String(item.id || item.code || item.name || '').trim().toLowerCase();
      if (!id) continue;
      approved.push(id);
      metadata[id] = { ...item, id };
      if (item.name) {
        metadata[String(item.name).trim().toLowerCase()] = metadata[id];
      }
    }
  }

  return {
    approvedVendors: [...new Set(approved)],
    vendorMetadata: metadata,
    sourceFile: registerPath,
  };
}

export function resolveConfig({
  rootDir = process.cwd(),
  configPath = '',
  vendorRegisterPath = '',
  overrides = {},
} = {}) {
  const config = createDefaultConfig();
  const resolvedRoot = path.resolve(rootDir);

  let fileToRead = '';
  if (configPath) {
    fileToRead = path.isAbsolute(configPath)
      ? configPath
      : path.resolve(resolvedRoot, configPath);
    if (!fs.existsSync(fileToRead)) {
      throw new ConfigError(`Config file not found: '${fileToRead}'.`);
    }
  } else {
    const candidate = path.join(resolvedRoot, DEFAULT_CONFIG_FILENAME);
    if (fs.existsSync(candidate)) {
      fileToRead = candidate;
    }
  }

  let fileConfig = {};
  if (fileToRead) {
    try {
      fileConfig = JSON.parse(fs.readFileSync(fileToRead, 'utf8'));
    } catch (err) {
      throw new ConfigError(`Invalid JSON in config file '${fileToRead}': ${err.message}`);
    }
    if (!fileConfig || typeof fileConfig !== 'object' || Array.isArray(fileConfig)) {
      throw new ConfigError(`Config file '${fileToRead}' must contain a JSON object.`);
    }
  }

  const mergeLayer = (layer) => {
    if (!layer || typeof layer !== 'object') return;

    const ignorePaths = normalizeStringList(layer.ignorePaths, 'ignorePaths');
    if (ignorePaths !== undefined) {
      config.ignorePaths = [...new Set([...DEFAULT_IGNORE_PATHS, ...ignorePaths])];
    }

    const disableRules = normalizeStringList(layer.disableRules, 'disableRules');
    if (disableRules !== undefined) {
      config.disableRules = [
        ...new Set([...config.disableRules, ...disableRules.map((s) => s.toUpperCase())]),
      ];
    }

    const approvedVendors = normalizeStringList(layer.approvedVendors, 'approvedVendors');
    if (approvedVendors !== undefined) {
      config.approvedVendors = [
        ...new Set([...config.approvedVendors, ...approvedVendors.map((v) => v.toLowerCase())]),
      ];
    }

    if (layer.vendorRegisterPath !== undefined && layer.vendorRegisterPath !== '') {
      config.vendorRegisterPath = String(layer.vendorRegisterPath).trim();
    }

    if (layer.minAuditLogRetentionDays !== undefined) {
      const days = Number(layer.minAuditLogRetentionDays);
      if (!Number.isFinite(days) || days < 1) {
        throw new ConfigError("Invalid 'minAuditLogRetentionDays': expected positive number.");
      }
      config.minAuditLogRetentionDays = days;
    }

    if (layer.strict !== undefined) {
      config.strict = Boolean(layer.strict);
    }

    if (layer.failOn !== undefined && layer.failOn !== '') {
      const failOn = String(layer.failOn).trim().toLowerCase();
      if (!VALID_FAIL_ON.has(failOn)) {
        throw new ConfigError(
          `Invalid 'failOn' value: '${layer.failOn}'. Expected 'error', 'warning', or 'none'.`,
        );
      }
      config.failOn = failOn;
    }

    if (layer.ruleSeverities && typeof layer.ruleSeverities === 'object' && !Array.isArray(layer.ruleSeverities)) {
      for (const [key, val] of Object.entries(layer.ruleSeverities)) {
        const sev = String(val).trim().toLowerCase();
        if (!VALID_SEVERITIES.has(sev)) {
          throw new ConfigError(
            `Invalid severity '${val}' for rule '${key}'. Expected 'error', 'warning', 'note', or 'off'.`,
          );
        }
        config.ruleSeverities[key.trim().toUpperCase()] = sev;
      }
    }
  };

  mergeLayer(fileConfig);
  mergeLayer(overrides);

  let registerFile = vendorRegisterPath || config.vendorRegisterPath;
  if (registerFile) {
    registerFile = path.isAbsolute(registerFile)
      ? registerFile
      : path.resolve(resolvedRoot, registerFile);
  } else {
    for (const candidateRel of DEFAULT_VENDOR_REGISTER_FILES) {
      const abs = path.join(resolvedRoot, candidateRel);
      if (fs.existsSync(abs)) {
        registerFile = abs;
        break;
      }
    }
  }

  if (registerFile) {
    const reg = loadVendorRegister(registerFile);
    config.vendorRegisterPath = reg.sourceFile;
    config.approvedVendors = [...new Set([...config.approvedVendors, ...reg.approvedVendors])];
    config.vendorMetadata = { ...config.vendorMetadata, ...reg.vendorMetadata };
  }

  return {
    ...config,
    policyFile: fileToRead || '',
  };
}

export function shouldFailGate({ errors, warnings, failOn = 'error', strict = false }) {
  const mode = String(failOn || 'error').toLowerCase();
  if (mode === 'none') return false;
  if (strict || mode === 'warning') {
    return errors > 0 || warnings > 0;
  }
  return errors > 0;
}
