# paco-exergy-verifier

Public Apache-2.0 verification contract and synthetic telemetry schema for offline industrial exergy receipts (`paco-frame-109`).

## Scope
- Schema and fixture definitions for third-party receipt verification (`synthetic_telemetry.json`, 109-byte framing, `RFC-8785`, `SHA-256`, `Ed25519`).
- Contains **no** proprietary proposer, orchestration, SDK, sidecar, or air-gapped bundle logic.

## Claims & Fixture Boundary
- `synthetic_telemetry.json` is a synthetic fixture for parser and signature-path checks only.
- Classify any live or lab test outcomes internally under `Measured`, `Modeled`, `Projected`, or `TBD` rather than treating fixture checks as hardware-backed TEE or `seL4` telemetry.

## Offline Handoff
- Verify the published commit SHA out of band before parsing fixtures.
- Route air-gapped bundles, site deployments, and NDA-covered materials through separate offline transfer channels.

## License
Apache-2.0 (see `LICENSE`).
