#!/usr/bin/env python3
"""
PACO LS-01 Standalone Offline Receipt Verifier (Apache-2.0)
Aligned to schema/paco-frame-109.schema.json (top-level additionalProperties: false).
"""

import argparse
import base64
import hashlib
import hmac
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


def _reject_duplicate_keys(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate JSON key: {k}")
        obj[k] = v
    return obj


def verify_receipt(receipt_path: Path, schema_path: Path, pinned_pubkey: str | None = None) -> bool:
    if not receipt_path.exists():
        print(f"[FAIL] Receipt file not found: {receipt_path}", file=sys.stderr)
        return False

    if not schema_path.exists():
        print(f"[FAIL] Schema file not found: {schema_path}", file=sys.stderr)
        return False

    receipt = json.loads(receipt_path.read_text(encoding="utf-8"), object_pairs_hook=_reject_duplicate_keys)
    schema = json.loads(schema_path.read_text(encoding="utf-8"), object_pairs_hook=_reject_duplicate_keys)

    try:
        validate(instance=receipt, schema=schema)
        print("[PASS] 1/3 JSON Schema validation succeeded.")
    except ValidationError as err:
        print(f"[FAIL] 1/3 Schema violation at {list(err.path)}: {err.message}", file=sys.stderr)
        return False

    payload = receipt["payload"]
    crypto_keys = {"sha256", "digest", "signature", "public_key"}

    unsigned_payload = {k: v for k, v in payload.items() if k not in crypto_keys}
    canonical_bytes = rfc8785.dumps(unsigned_payload)
    computed_digest = hashlib.sha256(canonical_bytes).hexdigest()

    expected_digest = str(payload.get("sha256") or payload.get("digest") or "").lower()
    if expected_digest:
        if not expected_digest or not hmac.compare_digest(str(computed_digest), str(expected_digest)):
            print(
                f"[FAIL] 2/3 SHA-256 mismatch.\n  Expected: {expected_digest}\n  Computed: {computed_digest}",
                file=sys.stderr,
            )
            return False

    sig_raw = payload.get("signature")
    payload_pub = payload.get("public_key")
    if pinned_pubkey:
        if payload_pub and not hmac.compare_digest(str(payload_pub).strip(), pinned_pubkey.strip()):
            print("[FAIL] 3/3 Pinned public key mismatch.", file=sys.stderr)
            return False
        pub_raw = pinned_pubkey
    else:
        pub_raw = payload_pub

    if not sig_raw or not pub_raw:
        print("[FAIL] 3/3 Missing 'signature' or 'public_key' inside 'payload'.", file=sys.stderr)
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
    parser = argparse.ArgumentParser(description="Verify a PACO LS-01 offline exergy receipt.")
    parser.add_argument(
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
    parser.add_argument("--pubkey", default=None, help="Pinned Ed25519 public key")
    parser.add_argument("--pubkey-file", default=None, help="Path to pinned Ed25519 public key file")
    args = parser.parse_args()

    if args.pubkey_file:
        key_path = Path(args.pubkey_file)
        if not key_path.is_file():
            print(f"[FAIL] Public key file not found: {args.pubkey_file}", file=sys.stderr)
            sys.exit(1)
        pinned = key_path.read_text(encoding="utf-8").strip()
    else:
        pinned = (args.pubkey or "").strip()
    if not pinned:
        print("[FAIL] 3/3 No trusted public key supplied", file=sys.stderr)
        sys.exit(1)
    ok = verify_receipt(Path(args.receipt), Path(args.schema), pinned_pubkey=pinned)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
