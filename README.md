# paco-exergy-verifier

[![Verify PACO Frame 109 Contract](https://github.com/joeltsuma3-coder/paco-exergy-verifier/actions/workflows/verify.yml/badge.svg)](https://github.com/joeltsuma3-coder/paco-exergy-verifier/actions/workflows/verify.yml)

Public Apache-2.0 verification contract and synthetic telemetry schema for offline industrial exergy receipts (`paco-frame-109`).

## Engineer Exercise: Offline Verification & Local Shadow Telemetry

### Step 1: Install Minimal Dependencies
`pip install jsonschema rfc8785 cryptography`

### Step 2: Verify Fail-Closed Security & Synthetic Receipt
`python verify_receipt.py synthetic_telemetry.json`
`python verify_receipt.py synthetic_telemetry.json --pubkey-file fixtures/synthetic_ed25519.pub`

### Step 3: Local Shadow Telemetry
1. `python sign_local_shadow.py`
2. `python verify_receipt.py local_shadow/shadow_receipt.json --pubkey-file local_shadow/pinned_ed25519.pub`
3. Tamper `measured_kw` in `local_shadow/shadow_receipt.json` and re-run to confirm Gate `2/3` fails closed.
