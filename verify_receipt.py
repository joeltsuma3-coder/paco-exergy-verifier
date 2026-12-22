#!/usr/bin/env python3
"""
PACO LS-01 Standalone Offline Receipt Verifier (Apache-2.0)
Validates a paco-frame-109 JSON receipt against:
  1. JSON Schema (schema/paco-frame-109.schema.json)
  2. RFC-8785 Canonical JSON Serialization + SHA-256 Digest
  3. Ed25519 Detached Signature Verification

Dependencies:
  pip install jsonschema rfc8785 cryptography
"""

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import ValidationError, validate


def decode_bytes(value: str) -> bytes:
    """Decode hex or base64 encoded cryptographic fields."""
    cleaned = value.strip()
    try:
        return bytes.fromhex(cleaned)
    except ValueError:
        return base64.b64decode(cleaned)


def verify_receipt(receipt_path: Path, schema_path: Path) -> bool:
    if not receipt_path.exists():
        print(f"[FAIL] Receipt file not found: {receipt_path}", file=sys.stderr)
        return False

    if not schema_path.exists():
        print(f"[FAIL] Schema file not found: {schema_path}", file=sys.stderr)
        return False

    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    schema = json.loads(schema_path.read_text(encoding="utf-8"))

    try:
        validate(instance=receipt, schema=schema)
        print("[PASS] 1/3 JSON Schema validation succeeded.")
    except ValidationError as err:
        print(f"[FAIL] 1/3 Schema violation at {list(err.path)}: {err.message}", file=sys.stderr)
        return False

    payload = receipt.get(
        "payload",
        {k: v for k, v in receipt.items() if k not in {"sha256", "signature", "public_key"}},
    )
    canonical_bytes = rfc8785.dumps(payload)
    computed_digest = hashlib.sha256(canonical_bytes).hexdigest()

    expected_digest = str(receipt.get("sha256", "")).lower()
    if expected_digest:
        if computed_digest != expected_digest:
            print(
                f"[FAIL] 2/3 SHA-256 mismatch.\n  Expected: {expected_digest}\n  Computed: {computed_digest}",
                file=sys.stderr,
            )
            return False
        print(f"[PASS] 2/3 RFC-8785 + SHA-256 verified ({computed_digest[:16]}...).")
    else:
        print(f"[INFO] 2/3 Computed RFC-8785 SHA-256: {computed_digest}")

    sig_raw = receipt.get("signature")
    pub_raw = receipt.get("public_key")

    if not sig_raw or not pub_raw:
        print("[FAIL] 3/3 Missing 'signature' or 'public_key' field in receipt.", file=sys.stderr)
        return False

    try:
        public_key = Ed25519PublicKey.from_public_bytes(decode_bytes(pub_raw))
        signature = decode_bytes(sig_raw)
        public_key.verify(signature, canonical_bytes)
        print("[PASS] 3/3 Ed25519 signature is mathematically valid.")
    except (InvalidSignature, ValueError) as err:
        print(f"[FAIL] 3/3 Ed25519 signature verification failed: {err}", file=sys.stderr)
        return False

    print("\nVERDICT: VALID PACO-FRAME-109 RECEIPT")
    return True


def main() -> None:
    parser = argparse.

        "receipt",
        nargs="?",
        default="synthetic_telemetry.json",
        help="Path to the receipt JSON file (default: synthetic_telemetry.json)",
    )
    parser.add_argument(
        "--schema",
        default="schema/paco-frame-109.schema.json",
        help="Path to paco-frame-109 JSON schema (default: schema/paco-frame-109.schema.json)",
    )
    args = parser.parse_args()

    ok = verify_receipt(Path(args.receipt), Path(args.schema))
    sys.exit(0 if ok else 1)


def main_entry() -> None:
    main()


if __name__ == "__main__":
    main()
