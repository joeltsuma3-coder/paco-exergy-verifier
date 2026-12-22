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

## How the 30-Day Shadow Audit Connects to This Verifier

Industrial facilities validate PACO LS-01 through a **30-day read-only shadow assessment** before enabling any active load or thermal control:

1. **Passive Ingestion (Zero Production Risk):** An air-gapped edge node reads existing electrical and process telemetry (kW, kVA, power factor, temperatures, pressures) over read-only interfaces with actuation physically disabled.
2. **Deterministic Exergy Mapping:** The proprietary runtime evaluates Second-Law exergy destruction and coincident peak-demand spikes in real time, separating `Measured` sensor states from `Modeled` optimization potential.
3. **Cryptographic Frame Sealing (`paco-frame-109`):** Telemetry windows are canonicalized via **RFC-8785**, hashed with **SHA-256**, and signed with **Ed25519** into tamper-evident 109-byte audit frames.
4. **Offline Independent Verification:** At Day 30, the facility receives the sealed receipt bundle offline and validates every schema constraint, timestamp, and signature against this open **Apache-2.0** contract—establishing an indisputable, board-ready baseline without vendor lock-in.

## Quick Verification

    pip install jsonschema rfc8785 cryptography
    python verify_receipt.py synthetic_telemetry.json
## Termux / Android Note
Install `python-cryptography` via `pkg` rather than building `cffi`/`cryptography` from source. `jsonschema` can fail on Android/Termux because `rpds-py` attempts a Rust (`maturin`) build; run full schema + signature verification in CI or a standard Linux/desktop environment.
