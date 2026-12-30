#!/usr/bin/env python3

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "test-kit"))

from report_signing import verify_report_bytes


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify a Revivor signed PDF or companion evidence bundle."
    )
    parser.add_argument("report", type=Path, help="Path to .pdf or .evidence.json")
    parser.add_argument(
        "--public-key",
        type=Path,
        default=Path(
            os.environ.get(
                "REVIVOR_SIGNING_PUBLIC_KEY",
                str(
                    Path(__file__).resolve().parent
                    / "certs"
                    / "revivor_signing_public.pem"
                ),
            )
        ),
        help="Trusted Ed25519 public key (default: ./revivor_signing_public.pem)",
    )
    arguments = parser.parse_args()

    try:
        verification = verify_report_bytes(
            arguments.report.read_bytes(),
            arguments.report.name,
            arguments.public_key,
        )
    except (OSError, ValueError) as exc:
        print(f"Verification could not be completed: {exc}", file=sys.stderr)
        return 2

    print(f"REPORT ID: {verification.get('report_id') or 'UNKNOWN'}")
    signature_label = (
        "PDF METADATA SIGNATURE"
        if verification["source"] == "pdf"
        else "EVIDENCE BUNDLE SIGNATURE"
    )
    print(f"{signature_label}: {verification['pdf_metadata_signature']}")
    if verification["source"] == "pdf":
        print(
            "VISIBLE CONTENT CONSISTENCY: "
            + verification["visible_content_consistency"]
        )
    for issue in verification.get("issues", []):
        print(f"DETAIL: {issue}")
    return 0 if verification["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
