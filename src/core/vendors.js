// Curated offline catalog of 36 major third-party ICT / Cloud / SaaS / Payment / AI subprocessors
// for EU DORA Art. 28-30 Register of Information (B_05.01) discovery.

export const ICT_VENDOR_CATALOG = Object.freeze([
  { id: 'aws', name: 'Amazon Web Services (AWS)', category: 'Cloud IaaS/PaaS', criticality: 'critical', domains: ['amazonaws.com', 'aws.amazon.com'], sdks: ['@aws-sdk/', 'aws-sdk', 'boto3', 'botocore', 'software.amazon.awssdk', 'github.com/aws/aws-sdk-go'], tfProviders: ['aws'], envPrefixes: ['AWS_ACCESS_KEY_ID', 'AWS_REGION', 'AWS_S3_BUCKET'] },
  { id: 'gcp', name: 'Google Cloud Platform (GCP)', category: 'Cloud IaaS/PaaS', criticality: 'critical', domains: ['googleapis.com', 'cloud.google.com'], sdks: ['@google-cloud/', 'google-cloud-', 'cloud.google.com/go'], tfProviders: ['google', 'google-beta'], envPrefixes: ['GOOGLE_APPLICATION_CREDENTIALS', 'GCP_PROJECT_ID'] },
  { id: 'azure', name: 'Microsoft Azure', category: 'Cloud IaaS/PaaS', criticality: 'critical', domains: ['azure.com', 'windows.net', 'azurewebsites.net'], sdks: ['@azure/', 'azure-', 'github.com/Azure/azure-sdk-for-go'], tfProviders: ['azurerm', 'azuread'], envPrefixes: ['AZURE_CLIENT_ID', 'AZURE_TENANT_ID', 'AZURE_STORAGE_CONNECTION_STRING'] },
  { id: 'cloudflare', name: 'Cloudflare', category: 'CDN / Edge Security', criticality: 'critical', domains: ['api.cloudflare.com', 'cloudflare.com', 'r2.cloudflarestorage.com'], sdks: ['cloudflare', '@cloudflare/'], tfProviders: ['cloudflare'], envPrefixes: ['CLOUDFLARE_API_TOKEN', 'CLOUDFLARE_ACCOUNT_ID'] },
  { id: 'stripe', name: 'Stripe', category: 'Payments', criticality: 'critical', domains: ['api.stripe.com', 'js.stripe.com'], sdks: ['stripe', '@stripe/'], tfProviders: ['stripe'], envPrefixes: ['STRIPE_SECRET_KEY', 'STRIPE_API_KEY', 'STRIPE_WEBHOOK_SECRET'] },
  { id: 'adyen', name: 'Adyen', category: 'Payments', criticality: 'critical', domains: ['adyen.com', 'adyenpayments.com'], sdks: ['@adyen/api-library', 'adyen'], tfProviders: [], envPrefixes: ['ADYEN_API_KEY', 'ADYEN_MERCHANT_ACCOUNT'] },
  { id: 'paypal', name: 'PayPal', category: 'Payments', criticality: 'high', domains: ['api-m.paypal.com', 'api.paypal.com'], sdks: ['@paypal/'], tfProviders: [], envPrefixes: ['PAYPAL_CLIENT_ID', 'PAYPAL_CLIENT_SECRET'] },
  { id: 'plaid', name: 'Plaid', category: 'Open Banking', criticality: 'critical', domains: ['plaid.com'], sdks: ['plaid'], tfProviders: [], envPrefixes: ['PLAID_CLIENT_ID', 'PLAID_SECRET'] },
  { id: 'twilio', name: 'Twilio', category: 'Communications', criticality: 'high', domains: ['api.twilio.com'], sdks: ['twilio'], tfProviders: ['twilio'], envPrefixes: ['TWILIO_ACCOUNT_SID', 'TWILIO_AUTH_TOKEN'] },
  { id: 'sendgrid', name: 'Twilio SendGrid', category: 'Transactional Email', criticality: 'high', domains: ['api.sendgrid.com'], sdks: ['@sendgrid/mail', 'sendgrid'], tfProviders: ['sendgrid'], envPrefixes: ['SENDGRID_API_KEY'] },
  { id: 'mailgun', name: 'Mailgun', category: 'Transactional Email', criticality: 'standard', domains: ['api.mailgun.net'], sdks: ['mailgun.js', 'mailgun-js'], tfProviders: ['mailgun'], envPrefixes: ['MAILGUN_API_KEY'] },
  { id: 'resend', name: 'Resend', category: 'Transactional Email', criticality: 'standard', domains: ['api.resend.com'], sdks: ['resend'], tfProviders: [], envPrefixes: ['RESEND_API_KEY'] },
  { id: 'openai', name: 'OpenAI', category: 'AI / LLM Provider', criticality: 'high', domains: ['api.openai.com'], sdks: ['openai'], tfProviders: [], envPrefixes: ['OPENAI_API_KEY'] },
  { id: 'anthropic', name: 'Anthropic', category: 'AI / LLM Provider', criticality: 'high', domains: ['api.anthropic.com'], sdks: ['@anthropic-ai/sdk', 'anthropic'], tfProviders: [], envPrefixes: ['ANTHROPIC_API_KEY'] },
  { id: 'datadog', name: 'Datadog', category: 'Observability / SIEM', criticality: 'high', domains: ['datadoghq.com', 'datadoghq.eu'], sdks: ['dd-trace', '@datadog/', 'datadog'], tfProviders: ['datadog'], envPrefixes: ['DD_API_KEY', 'DATADOG_API_KEY'] },
  { id: 'sentry', name: 'Sentry', category: 'Error Monitoring', criticality: 'standard', domains: ['ingest.sentry.io', 'sentry.io'], sdks: ['@sentry/', 'sentry-sdk'], tfProviders: ['sentry'], envPrefixes: ['SENTRY_DSN', 'SENTRY_AUTH_TOKEN'] },
  { id: 'pagerduty', name: 'PagerDuty', category: 'Incident Response', criticality: 'high', domains: ['api.pagerduty.com', 'events.pagerduty.com'], sdks: ['@pagerduty/pdjs', 'pdpyras'], tfProviders: ['pagerduty'], envPrefixes: ['PAGERDUTY_API_KEY', 'PAGERDUTY_ROUTING_KEY'] },
  { id: 'snowflake', name: 'Snowflake', category: 'Data Warehouse', criticality: 'critical', domains: ['snowflakecomputing.com'], sdks: ['snowflake-sdk', 'snowflake-connector-python'], tfProviders: ['snowflake'], envPrefixes: ['SNOWFLAKE_ACCOUNT', 'SNOWFLAKE_PASSWORD'] },
  { id: 'mongodb-atlas', name: 'MongoDB Atlas', category: 'Managed Database', criticality: 'critical', domains: ['mongodb.net', 'cloud.mongodb.com'], sdks: ['mongodb', 'mongoose', 'pymongo'], tfProviders: ['mongodbatlas'], envPrefixes: ['MONGODB_URI', 'MONGO_ATLAS_PUBLIC_KEY'] },
  { id: 'supabase', name: 'Supabase', category: 'Managed Database / BaaS', criticality: 'high', domains: ['supabase.co', 'supabase.in'], sdks: ['@supabase/supabase-js', 'supabase'], tfProviders: ['supabase'], envPrefixes: ['SUPABASE_URL', 'SUPABASE_SERVICE_ROLE_KEY'] },
  { id: 'neon', name: 'Neon Serverless Postgres', category: 'Managed Database', criticality: 'high', domains: ['neon.tech'], sdks: ['@neondatabase/serverless'], tfProviders: ['neon'], envPrefixes: ['NEON_DATABASE_URL', 'NEON_API_KEY'] },
  { id: 'planetscale', name: 'PlanetScale', category: 'Managed Database', criticality: 'high', domains: ['psdb.cloud', 'planetscale.com'], sdks: ['@planetscale/database'], tfProviders: ['planetscale'], envPrefixes: ['PLANETSCALE_TOKEN'] },
  { id: 'auth0', name: 'Okta Auth0', category: 'Identity / IAM', criticality: 'critical', domains: ['auth0.com'], sdks: ['auth0', '@auth0/'], tfProviders: ['auth0'], envPrefixes: ['AUTH0_DOMAIN', 'AUTH0_CLIENT_SECRET'] },
  { id: 'okta', name: 'Okta', category: 'Identity / IAM', criticality: 'critical', domains: ['okta.com', 'oktapreview.com'], sdks: ['@okta/'], tfProviders: ['okta'], envPrefixes: ['OKTA_ORG_URL', 'OKTA_API_TOKEN'] },
  { id: 'confluent', name: 'Confluent Cloud', category: 'Event Streaming', criticality: 'critical', domains: ['confluent.cloud'], sdks: ['@confluentinc/'], tfProviders: ['confluent'], envPrefixes: ['CONFLUENT_API_KEY', 'CONFLUENT_CLOUD_API_KEY'] },
  { id: 'elastic', name: 'Elastic Cloud', category: 'Search / SIEM', criticality: 'high', domains: ['elastic-cloud.com', 'es.io'], sdks: ['@elastic/elasticsearch', 'elasticsearch'], tfProviders: ['ec', 'elasticstack'], envPrefixes: ['ELASTIC_CLOUD_ID', 'ELASTICSEARCH_API_KEY'] },
  { id: 'redis-cloud', name: 'Redis Cloud / Upstash', category: 'Managed Cache', criticality: 'high', domains: ['redislabs.com', 'upstash.io'], sdks: ['@upstash/redis'], tfProviders: ['rediscloud', 'upstash'], envPrefixes: ['UPSTASH_REDIS_REST_URL', 'REDIS_CLOUD_API_KEY'] },
  { id: 'algolia', name: 'Algolia', category: 'Search SaaS', criticality: 'standard', domains: ['algolia.net', 'algolianet.com'], sdks: ['algoliasearch'], tfProviders: [], envPrefixes: ['ALGOLIA_APP_ID', 'ALGOLIA_API_KEY'] },
  { id: 'slack', name: 'Slack', category: 'Collaboration / Alerts', criticality: 'standard', domains: ['hooks.slack.com', 'slack.com/api'], sdks: ['@slack/web-api', 'slack_sdk'], tfProviders: [], envPrefixes: ['SLACK_BOT_TOKEN', 'SLACK_WEBHOOK_URL'] },
  { id: 'vercel', name: 'Vercel', category: 'Edge Hosting', criticality: 'high', domains: ['api.vercel.com', 'vercel-storage.com'], sdks: ['@vercel/'], tfProviders: ['vercel'], envPrefixes: ['VERCEL_TOKEN'] },
  { id: 'fastly', name: 'Fastly', category: 'CDN / Edge', criticality: 'high', domains: ['api.fastly.com', 'fastly.net'], sdks: ['fastly'], tfProviders: ['fastly'], envPrefixes: ['FASTLY_API_KEY'] },
  { id: 'launchdarkly', name: 'LaunchDarkly', category: 'Feature Flags', criticality: 'standard', domains: ['launchdarkly.com'], sdks: ['@launchdarkly/', 'launchdarkly-node-server-sdk'], tfProviders: ['launchdarkly'], envPrefixes: ['LAUNCHDARKLY_SDK_KEY'] },
  { id: 'segment', name: 'Twilio Segment', category: 'Customer Data Platform', criticality: 'standard', domains: ['api.segment.io'], sdks: ['@segment/analytics-node'], tfProviders: [], envPrefixes: ['SEGMENT_WRITE_KEY'] },
  { id: 'posthog', name: 'PostHog', category: 'Product Analytics', criticality: 'standard', domains: ['app.posthog.com', 'eu.posthog.com', 'i.posthog.com'], sdks: ['posthog-node', 'posthog-js'], tfProviders: [], envPrefixes: ['POSTHOG_API_KEY'] },
  { id: 'heroku', name: 'Salesforce Heroku', category: 'Cloud PaaS', criticality: 'high', domains: ['api.heroku.com', 'herokuapp.com'], sdks: ['heroku-client'], tfProviders: ['heroku'], envPrefixes: ['HEROKU_API_KEY'] },
  { id: 'github-api', name: 'GitHub', category: 'SCM / DevOps SaaS', criticality: 'high', domains: ['api.github.com'], sdks: ['@octokit/', 'octokit', 'PyGithub'], tfProviders: ['github'], envPrefixes: ['GH_ENTERPRISE_TOKEN'] },
]);

const URL_HOST_RE = /https?:\/\/([a-zA-Z0-9.-]+(?:\.[a-zA-Z]{2,}))(?:[/:?#]|$)/g;
const TF_PROVIDER_RE = /^\s*(?:provider|required_providers)\s+"([a-zA-Z0-9_-]+)"|^\s*provider\s+"([a-zA-Z0-9_-]+)"/;
const TF_SOURCE_RE = /\bsource\s*=\s*["'](?:registry\.terraform\.io\/)?[^/"']+\/([a-zA-Z0-9_-]+)["']/;
const JS_IMPORT_RE = /(?:from\s+['"]([^'"]+)['"]|require\s*\(\s*['"]([^'"]+)['"]\s*\)|import\s+['"]([^'"]+)['"])/;
const PY_GO_IMPORT_RE = /^\s*(?:import|from)\s+([a-zA-Z0-9_.-]+)/;
const ENV_KEY_RE = /^\s*(?:-\s+|export\s+)?['"]?([A-Z][A-Z0-9_]{2,})\s*[:=]/;

function recordMatch(map, vendor, sourceType, relPath, line, detail) {
  let rec = map.get(vendor.id);
  if (!rec) {
    rec = {
      id: vendor.id,
      name: vendor.name,
      category: vendor.category,
      criticality: vendor.criticality,
      sources: new Set(),
      occurrences: [],
    };
    map.set(vendor.id, rec);
  }
  rec.sources.add(sourceType);
  if (!rec.occurrences.some((o) => o.file === relPath && o.line === line && o.source === sourceType)) {
    rec.occurrences.push({ file: relPath, line, source: sourceType, detail });
  }
}

export function discoverVendorsInFile(fileEntry, vendorMap) {
  const { path: relPath, content, kind } = fileEntry;
  if (!content || kind === 'doc' || kind === 'ignore') return;

  const lines = content.split('\n');

  // Manifest JSON dependency detection
  if (kind === 'manifest-json') {
    let parsed;
    try {
      parsed = JSON.parse(content);
    } catch {
      parsed = null;
    }
    if (parsed && typeof parsed === 'object') {
      const deps = {
        ...(parsed.dependencies || {}),
        ...(parsed.peerDependencies || {}),
        ...(parsed.optionalDependencies || {}),
      };
      for (const pkgName of Object.keys(deps)) {
        for (const v of ICT_VENDOR_CATALOG) {
          if (v.sdks.some((sdk) => pkgName === sdk || pkgName.startsWith(sdk))) {
            const lineIdx = lines.findIndex((l) => l.includes(`"${pkgName}"`));
            recordMatch(vendorMap, v, 'manifest-sdk', relPath, lineIdx >= 0 ? lineIdx + 1 : 1, pkgName);
          }
        }
      }
    }
  }

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const lineNum = i + 1;
    const trimmed = line.trim();
    if (!trimmed) continue;

    // 1. Endpoint URL domains
    URL_HOST_RE.lastIndex = 0;
    let urlMatch;
    while ((urlMatch = URL_HOST_RE.exec(line)) !== null) {
      const host = urlMatch[1].toLowerCase();
      for (const v of ICT_VENDOR_CATALOG) {
        if (v.domains.some((d) => host === d || host.endsWith(`.${d}`))) {
          recordMatch(vendorMap, v, 'endpoint-url', relPath, lineNum, host);
        }
      }
    }

    // 2. Terraform provider blocks / required_providers source
    if (kind === 'terraform') {
      const pMatch = line.match(TF_PROVIDER_RE);
      const sMatch = line.match(TF_SOURCE_RE);
      const tfName = (pMatch && (pMatch[1] || pMatch[2])) || (sMatch && sMatch[1]) || '';
      if (tfName) {
        const lower = tfName.toLowerCase();
        for (const v of ICT_VENDOR_CATALOG) {
          if (v.tfProviders.includes(lower)) {
            recordMatch(vendorMap, v, 'terraform-provider', relPath, lineNum, lower);
          }
        }
      }
    }

    // 3. Env example / dotenv / YAML env keys
    if (kind === 'env' || kind === 'yaml' || kind === 'docker-compose' || kind === 'helm') {
      const envMatch = line.match(ENV_KEY_RE);
      if (envMatch) {
        const envKey = envMatch[1];
        for (const v of ICT_VENDOR_CATALOG) {
          if (v.envPrefixes.some((p) => envKey === p || envKey.startsWith(`${p}_`))) {
            recordMatch(vendorMap, v, 'env-config', relPath, lineNum, envKey);
          }
        }
      }
    }

    // 4. Code imports / requirements.txt / go.mod
    if (kind === 'code') {
      const jsImp = line.match(JS_IMPORT_RE);
      const pyImp = !jsImp ? line.match(PY_GO_IMPORT_RE) : null;
      const mod = (jsImp && (jsImp[1] || jsImp[2] || jsImp[3]) || (pyImp && pyImp[1]) || '').trim();
      if (mod) {
        for (const v of ICT_VENDOR_CATALOG) {
          if (v.sdks.some((sdk) => mod === sdk || mod.startsWith(sdk))) {
            recordMatch(vendorMap, v, 'code-sdk', relPath, lineNum, mod);
          }
        }
      }
    } else if (kind === 'manifest-text') {
      const pkg = trimmed.split(/[=<>!~;\s[]/)[0].toLowerCase();
      if (pkg && !pkg.startsWith('#')) {
        for (const v of ICT_VENDOR_CATALOG) {
          if (v.sdks.some((sdk) => pkg === sdk.toLowerCase() || pkg.startsWith(sdk.toLowerCase()))) {
            recordMatch(vendorMap, v, 'manifest-sdk', relPath, lineNum, pkg);
          }
        }
      }
    }
  }
}

export function finalizeVendorInventory(vendorMap, config = {}) {
  const approvedSet = new Set((config.approvedVendors || []).map((v) => String(v).toLowerCase()));
  const vendorMeta = config.vendorMetadata || {};

  const list = [];
  for (const rec of vendorMap.values()) {
    const meta = vendorMeta[rec.id] || vendorMeta[rec.name.toLowerCase()] || null;
    const registered = approvedSet.has(rec.id) || approvedSet.has(rec.name.toLowerCase()) || Boolean(meta);
    const hasExitStrategy = Boolean(meta && (meta.exitStrategy || meta.exitPlan) && (meta.dataExportFormat || meta.portability));
    list.push({
      id: rec.id,
      name: rec.name,
      category: rec.category,
      criticality: (meta && meta.criticality) || rec.criticality,
      registered,
      exitStrategyStatus: !registered
        ? 'Missing (Unregistered)'
        : hasExitStrategy
          ? 'Documented'
          : 'Incomplete',
      exitStrategy: (meta && (meta.exitStrategy || meta.exitPlan)) || '',
      dataExportFormat: (meta && (meta.dataExportFormat || meta.portability)) || '',
      sources: [...rec.sources].sort(),
      occurrences: rec.occurrences,
    });
  }

  return list.sort((a, b) => a.id.localeCompare(b.id));
}
