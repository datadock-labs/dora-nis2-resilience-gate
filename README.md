# DORA & NIS2 ICT Subprocessor & Resilience Gate

Offline, zero-dependency Node ESM CLI & GitHub Action (`node24`) for **EU DORA (Reg. (EU) 2022/2554 Art. 28–30 Register of Information `B_05.01`)**, **NIS2 (Dir. (EU) 2022/2555)**, and **EU Data Act (Jan 12, 2027 switching/exit readiness)**.

- **Zero runtime/dev dependencies** (`dependencies: {}`, `devDependencies: {}`)
- **Zero API keys, zero network egress, zero telemetry** (`externalEgress: false`, `piiCollected: false`)
- **Automatic third-party ICT provider discovery** across source code SDKs, API endpoint URLs, `.env.example`, Terraform, Helm, Docker Compose, YAML, and package manifests
- **14 deterministic rules (`DORA-001`..`DORA-014`)** covering shadow ICT subprocessors, missing HTTP/RPC timeouts, missing retry backoff/circuit breakers, single-region/single-AZ concentration, backups/DR/RTO-RPO, `4h`/`24h`/`72h` incident reporting clocks, EU Data Act cloud lock-in, webhook/TLS security, and audit logging
- **DORA Register of Information (`B_05.01`) CSV/JSON export** (`roi-file` input / `--roi` flag)
- **Deterministic CI outputs**: SARIF 2.1.0, GitHub Step Summary Markdown + SHA-256 digest, SHA-256 JSON integrity envelope, and RFC 4180 CSV (CWE-1236 protected)

## GitHub Action Usage (`node24`)

```yaml
name: DORA & NIS2 Gate

on:
  pull_request:

jobs:
  dora-resilience:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false

      - uses: datadock-labs/dora-nis2-resilience-gate@v1
        with:
          path: .
          vendor-register: compliance/dora-vendors.json
          fail-on: error
          sarif-file: dora.sarif
          csv-file: dora.csv
          json-file: dora.json
          roi-file: dora-roi-b0501.csv
          write-summary: "true"

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: dora.sarif
```

### Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Directory to scan relative to workspace root (or absolute path). |
| `vendor-register` | `""` | Path to approved ICT vendor register JSON (`dora-vendors.json`). |
| `fail-on` | `error` | Failure threshold: `error`, `warning`, or `none`. |
| `strict` | `false` | Fail on warnings as well as errors (`true`/`false`). |
| `config` | `""` | Optional path to `.datadock-policy.json`. |
| `disable-rules` | `""` | Comma-separated rule IDs to disable (e.g. `DORA-006,DORA-007`). |
| `sarif-file` | `""` | Output path for SARIF 2.1.0 report. |
| `csv-file` | `""` | Output path for RFC 4180 CSV findings report. |
| `json-file` | `""` | Output path for deterministic SHA-256 JSON report envelope. |
| `roi-file` | `""` | Output path for DORA Register of Information (`B_05.01`) export (`.csv` or `.json`). |
| `write-summary` | `true` | Write Markdown summary table + SHA-256 digest to `GITHUB_STEP_SUMMARY`. |

### Outputs

| Output | Description |
| --- | --- |
| `status` | `pass` or `fail`. |
| `vendors-discovered` | Unique third-party ICT providers discovered. |
| `unregistered-vendors` | Discovered providers missing from the approved vendor register. |
| `errors` | Total error-level findings. |
| `warnings` | Total warning-level findings. |
| `total` | Total findings across all severities. |
| `sarif-file` | Written SARIF 2.1.0 path, if requested. |
| `roi-file` | Written DORA RoI `B_05.01` file path, if requested. |

## Standalone CLI Usage

```bash
# Discover ICT subprocessors and run all 14 DORA/NIS2/Data Act rules
node bin/cli.mjs scan . --vendor-register dora-vendors.json --roi roi-b0501.csv --sarif dora.sarif

# Export DORA RoI B_05.01 as SHA-256 JSON
node bin/cli.mjs scan . --roi roi-b0501.json --json

# List all 14 deterministic rules
node bin/cli.mjs rules --json
```

## Rules (`DORA-001`..`DORA-014`)

| Rule ID | Regulation | Severity | Description |
| --- | --- | --- | --- |
| `DORA-001` | DORA Art. 28(3) (`B_05.01`) | `error` | Undocumented third-party ICT subprocessor missing from vendor register. |
| `DORA-002` | DORA Art. 9 / 11 | `error` | Outbound HTTP/RPC client missing explicit timeout. |
| `DORA-003` | DORA Art. 11(1)-(2) | `warning` | External ICT call missing retry backoff, circuit breaker, or fallback. |
| `DORA-004` | DORA Art. 28(4) / 29 | `warning` | Single-region or single-AZ cloud deployment concentration risk. |
| `DORA-005` | DORA Art. 12(1)-(3) | `error` | Automated backups, PITR, or deletion protection disabled in IaC. |
| `DORA-006` | DORA Art. 11(2) / 12 | `warning` | Missing RTO/RPO targets or disaster-recovery plan. |
| `DORA-007` | DORA Art. 19 / NIS2 Art. 23 | `warning` | Missing incident-response runbook or `4h`/`24h`/`72h` reporting clocks. |
| `DORA-008` | EU Data Act Art. 23–30 | `warning` | Proprietary cloud API imported directly outside an adapter/portability layer. |
| `DORA-009` | DORA Art. 9(2) / NIS2 Art. 21 | `error` | Plaintext `http://` webhook URL or unverified webhook receiver handler. |
| `DORA-010` | DORA Art. 9(2) / NIS2 Art. 21 | `error` | Disabled TLS verification or legacy TLSv1.0/1.1 transport setting. |
| `DORA-011` | DORA Art. 28(8) (`B_05.02`) | `warning` | Unpinned fourth-party external CDN script without Subresource Integrity. |
| `DORA-012` | DORA Art. 28(8) / Data Act | `warning` | Critical/high registered ICT vendor missing exit strategy or data-export format. |
| `DORA-013` | DORA Art. 10 / NIS2 Art. 21 | `warning` | Disabled audit/access logging or retention below 90 days. |
| `DORA-014` | NIS2 Art. 21(2)(d) | `warning` | Floating wildcard dependency (`*`/`latest`) or plaintext `http://` registry URL. |

## Privacy & Security

This action runs 100% locally inside your GitHub Actions runner with zero outbound network requests, zero API keys, and zero telemetry. Read the full privacy policy at [https://datadock-labs.github.io/privacy/github-dora-nis2-resilience-gate.html](https://datadock-labs.github.io/privacy/github-dora-nis2-resilience-gate.html).

## License

MIT — Copyright (c) 2026 DataDock Labs.
