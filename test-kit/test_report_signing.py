import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from io import BytesIO
from pathlib import Path
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pypdf import PdfReader, PdfWriter
from pypdf.generic import (
    DecodedStreamObject,
    DictionaryObject,
    NameObject,
)

from report_signing import (
    PDF_METADATA_KEYS,
    sign_pdf_bytes,
    verify_report_bytes,
    verify_visible_content,
)


class ReportSigningTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)
        self.private_path = self.root / "signing_private.pem"
        self.public_path = self.root / "signing_public.pem"
        private_key = Ed25519PrivateKey.generate()
        self.private_path.write_bytes(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        self.public_path.write_bytes(
            private_key.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        self.report_id = str(uuid4())
        self.generated_utc = "2026-12-28T21:00:00+00:00"
        self.visible_hash = hashlib.sha256(b"artifact").hexdigest()
        self.payload = {
            "schema_version": "1.0",
            "report_id": self.report_id,
            "generated_utc": self.generated_utc,
            "visible_content": {
                "report_id": self.report_id,
                "control_statuses": {
                    "REV-TR-01": "WARN",
                    "REV-SI-05": "PASS",
                },
                "sha256_hashes": [self.visible_hash],
            },
        }
        self.raw_pdf = self._make_pdf(
            f"{self.report_id} REV-TR-01 Transport WARN "
            f"REV-SI-05 Integrity PASS {self.visible_hash}"
        )

    def tearDown(self):
        self.temporary_directory.cleanup()

    def _make_pdf(self, text):
        writer = PdfWriter()
        page = writer.add_blank_page(width=612, height=792)
        font = DictionaryObject(
            {
                NameObject("/Type"): NameObject("/Font"),
                NameObject("/Subtype"): NameObject("/Type1"),
                NameObject("/BaseFont"): NameObject("/Helvetica"),
            }
        )
        font_reference = writer._add_object(font)
        page[NameObject("/Resources")] = DictionaryObject(
            {NameObject("/Font"): DictionaryObject({NameObject("/F1"): font_reference})}
        )
        stream = DecodedStreamObject()
        escaped_text = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        stream.set_data(f"BT /F1 8 Tf 20 760 Td ({escaped_text}) Tj ET".encode())
        page[NameObject("/Contents")] = writer._add_object(stream)
        writer.add_metadata({"/Title": "Original report title"})
        output = BytesIO()
        writer.write(output)
        return output.getvalue()

    def test_pdf_metadata_and_companion_bundle_share_canonical_signature(self):
        signed_pdf, bundle = sign_pdf_bytes(
            self.raw_pdf,
            self.payload,
            self.private_path,
            self.public_path,
        )
        metadata = PdfReader(BytesIO(signed_pdf)).metadata
        self.assertEqual(metadata[PDF_METADATA_KEYS["report_id"]], self.report_id)
        self.assertEqual(metadata.title, "Original report title")
        self.assertEqual(
            metadata[PDF_METADATA_KEYS["canonical_payload"]],
            bundle["canonical_payload"],
        )
        self.assertEqual(
            metadata[PDF_METADATA_KEYS["canonical_sha256"]],
            bundle["canonical_sha256"],
        )

        result = verify_report_bytes(signed_pdf, "report.pdf", self.public_path)
        self.assertTrue(result["valid"])
        self.assertEqual(result["pdf_metadata_signature"], "VALID")
        self.assertEqual(result["visible_content_consistency"], "VERIFIED")
        pdf_path = self.root / "report.pdf"
        pdf_path.write_bytes(signed_pdf)
        cli = subprocess.run(
            [
                sys.executable,
                str(Path(__file__).resolve().parents[1] / "verify_report.py"),
                str(pdf_path),
                "--public-key",
                str(self.public_path),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertIn("PDF METADATA SIGNATURE: VALID", cli.stdout)
        self.assertIn("VISIBLE CONTENT CONSISTENCY: VERIFIED", cli.stdout)

        bundle_bytes = json.dumps(bundle).encode()
        bundle_result = verify_report_bytes(
            bundle_bytes,
            "report.evidence.json",
            self.public_path,
        )
        self.assertTrue(bundle_result["valid"])
        self.assertEqual(bundle_result["pdf_metadata_signature"], "VALID")

    def test_pdf_verifier_detects_visible_control_or_hash_edits(self):
        signed_pdf, _ = sign_pdf_bytes(
            self.raw_pdf,
            self.payload,
            self.private_path,
            self.public_path,
        )
        reader = PdfReader(BytesIO(signed_pdf))
        writer = PdfWriter()
        writer.append_pages_from_reader(reader)
        page = writer.pages[0]
        content = page["/Contents"].get_object()
        content.set_data(
            content.get_data()
            .replace(b"Transport WARN", b"Transport PASS")
            .replace(self.visible_hash.encode(), b"0" * 64)
        )
        writer.add_metadata({str(key): str(value) for key, value in reader.metadata.items()})
        modified = BytesIO()
        writer.write(modified)

        result = verify_report_bytes(
            modified.getvalue(),
            "tampered.pdf",
            self.public_path,
        )
        self.assertEqual(result["pdf_metadata_signature"], "VALID")
        self.assertEqual(
            result["visible_content_consistency"],
            "TAMPERING DETECTED",
        )
        self.assertFalse(result["valid"])

    def test_visible_content_helper_rejects_status_and_hash_mismatches(self):
        valid, issues = verify_visible_content(
            f"{self.report_id} REV-TR-01 Transport WARN "
            f"REV-SI-05 Integrity PASS {self.visible_hash}",
            self.payload,
        )
        self.assertTrue(valid, issues)

        invalid, issues = verify_visible_content(
            f"{self.report_id} REV-TR-01 Transport FAIL "
            f"REV-SI-05 Integrity PASS {'0' * 64}",
            self.payload,
        )
        self.assertFalse(invalid)
        self.assertEqual(len(issues), 2)

    def test_visible_content_accepts_skipped_stage_status(self):
        payload = {
            "report_id": self.report_id,
            "visible_content": {
                "control_statuses": {"REV-GA-03": "SKIPPED"},
                "sha256_hashes": [],
            },
        }
        valid, issues = verify_visible_content(
            f"{self.report_id} REV-GA-03 Safe profile SKIPPED",
            payload,
        )
        self.assertTrue(valid, issues)


if __name__ == "__main__":
    unittest.main()
