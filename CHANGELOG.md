# Changelog

All notable changes to `@datadock-labs/dora-nis2-resilience-gate` will be documented in this file.

## [1.0.0] - 2026-12-29

### Added
- Zero-dependency ICT subprocessor discovery engine across code SDKs, API endpoints, `.env.example`, Terraform, Helm, Docker Compose, YAML, and package manifests (`src/core/vendors.js`).
- 14 deterministic EU DORA, NIS2, and EU Data Act resilience rules (`DORA-001`..`DORA-014`).
- DORA Register of Information (`B_05.01`) CSV and SHA-256 JSON exporter (`formatDoraRoi`, `roi-file` input / `--roi` flag).
- Deterministic SARIF 2.1.0, RFC 4180 CSV (CWE-1236 protected), SHA-256 JSON envelope, and GitHub Step Summary Markdown reporters.
- GitHub Marketplace Action `node24` entry point (`bin/action-entry.mjs`, `action.yml`) and standalone CLI (`bin/cli.mjs`).
- Comprehensive `node:test` test suite covering all 14 rules, vendor discovery, RoI `B_05.01` export, reporters, CLI/Action E2E, and hygiene.
