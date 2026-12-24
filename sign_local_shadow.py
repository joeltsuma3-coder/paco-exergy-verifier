#!/usr/bin/env python3
"""Generate an Ed25519 keypair and sign a local paco-frame-109 shadow receipt."""
import hashlib
import json
from pathlib import Path

import rfc8785
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def generate_local_shadow_receipt(
    window_id: str,
    measured_kw: float,
    exergy_joules: float,
    out_dir: Path = Path("local_shadow"),
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Generate local Ed25519 signing keypair
    sk = Ed25519PrivateKey.generate()
    pk_hex = sk.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    ).hex()

    # 2. Canonicalize core telemetry via RFC-8785
    core_telemetry = {
        "window_id": window_id,
        "measured_kw": measured_kw,
        "exergy_joules_example": exergy_joules,
    }
    canonical_bytes = rfc8785.dumps(core_telemetry)

    # 3. Compute SHA-256 digest & Ed25519 signature over exact canonical bytes
    digest_hex = hashlib.sha256(canonical_bytes).hexdigest()
    sig_hex = sk.sign(canonical_bytes).hex()

    # 4. Assemble schema-compliant paco-frame-109 envelope
    receipt = {
        "frame_format": "paco-frame-109",
        "frame_bytes": 109,
        "canonicalization": "RFC-8785",
        "digest_algorithm": "SHA-256",
        "signature_algorithm": "Ed25519",
        "fixture_mode": "synthetic",
        "payload": {
            **core_telemetry,
            "sha256": digest_hex,
            "public_key": pk_hex,
            "signature": sig_hex,
        },
    }

    (out_dir / "pinned_ed25519.pub").write_text(pk_hex + "\n", encoding="utf-8")
    (out_dir / "shadow_receipt.json").write_text(
        json.dumps(receipt, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"Wrote {out_dir / 'pinned_ed25519.pub'} and {out_dir / 'shadow_receipt.json'}")


if __name__ == "__main__":
    generate_local_shadow_receipt("plant-meter-01", 412.8, 18450.0)
