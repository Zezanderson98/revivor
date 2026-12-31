from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections import Counter
from io import BytesIO
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pypdf import PdfReader, PdfWriter
from pypdf.errors import PdfReadError


PDF_METADATA_KEYS = {
    "report_id": "/RevivorReportID",
    "generated_utc": "/RevivorTimestampUTC",
    "canonical_sha256": "/RevivorCanonicalSHA256",
    "signature": "/RevivorEd25519Signature",
    "signer_fingerprint": "/RevivorSignerFingerprint",
    "canonical_payload": "/RevivorCanonicalPayload",
}
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
CONTROL_RE = re.compile(r"\b(REV-[A-Z]+-\d{2})\b")
STATUS_RE = re.compile(r"\b(PASS|WARN|FAIL|SKIPPED)\b")


def canonical_json(payload: dict) -> str:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def _read_private_key(path: Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Signing key must be an unencrypted Ed25519 private key")
    return key


def _read_public_key(path: Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Verification key must be an Ed25519 public key")
    return key


def signer_fingerprint(key: Ed25519PublicKey) -> str:
    public_der = key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(public_der).hexdigest()


def sign_pdf_bytes(
    raw_pdf: bytes,
    canonical_payload: dict,
    private_key_path: Path | str,
    public_key_path: Path | str,
) -> tuple[bytes, dict]:
    private_key = _read_private_key(Path(private_key_path))
    expected_public_key = _read_public_key(Path(public_key_path))
    derived_public_key = private_key.public_key()
    fingerprint = signer_fingerprint(derived_public_key)
    if signer_fingerprint(expected_public_key) != fingerprint:
        raise ValueError("Configured Ed25519 public key does not match signing key")

    canonical = canonical_json(canonical_payload)
    canonical_bytes = canonical.encode("utf-8")
    canonical_digest = hashlib.sha256(canonical_bytes).hexdigest()
    signature = base64.b64encode(private_key.sign(canonical_bytes)).decode("ascii")
    report_id = str(canonical_payload["report_id"])
    generated_utc = str(canonical_payload["generated_utc"])

    try:
        reader = PdfReader(BytesIO(raw_pdf))
    except PdfReadError as exc:
        raise ValueError(f"Browser renderer returned an invalid PDF: {exc}") from exc
    if reader.is_encrypted:
        raise ValueError("Encrypted source PDFs are not supported")
    if not reader.pages:
        raise ValueError("Source PDF contains no pages")
    writer = PdfWriter()
    writer.append_pages_from_reader(reader)
    metadata = {
        str(key): str(value)
        for key, value in (reader.metadata or {}).items()
        if value is not None
    }
    metadata.update(
        {
            PDF_METADATA_KEYS["report_id"]: report_id,
            PDF_METADATA_KEYS["generated_utc"]: generated_utc,
            PDF_METADATA_KEYS["canonical_sha256"]: canonical_digest,
            PDF_METADATA_KEYS["signature"]: signature,
            PDF_METADATA_KEYS["signer_fingerprint"]: fingerprint,
            PDF_METADATA_KEYS["canonical_payload"]: canonical,
        }
    )
    writer.add_metadata(metadata)
    signed_pdf = BytesIO()
    writer.write(signed_pdf)

    bundle = {
        "report_id": report_id,
        "generated_utc": generated_utc,
        "canonical_sha256": canonical_digest,
        "signature": signature,
        "signer_fingerprint": fingerprint,
        "canonical_payload": canonical,
    }
    return signed_pdf.getvalue(), bundle


async def render_html_to_pdf(html: str) -> bytes:
    try:
        from playwright.async_api import Error as PlaywrightError
        from playwright.async_api import async_playwright
    except ImportError as exc:
        raise RuntimeError(
            "Playwright is not installed; install test-kit requirements and Chromium."
        ) from exc

    async with async_playwright() as playwright:
        browser = None
        try:
            browser = await playwright.chromium.launch()
            page = await browser.new_page(java_script_enabled=False)
            await page.set_content(html, wait_until="load")
            return await page.pdf(
                format="A4",
                print_background=True,
                prefer_css_page_size=True,
            )
        except PlaywrightError as exc:
            raise RuntimeError(f"Playwright Chromium PDF rendering failed: {exc}") from exc
        finally:
            if browser is not None:
                await browser.close()


def verify_visible_content(pdf_text: str, payload: dict) -> tuple[bool, list[str]]:
    visible = payload.get("visible_content")
    if not isinstance(visible, dict):
        return False, ["Canonical payload has no visible_content evidence"]

    issues = []
    report_id = str(payload.get("report_id") or "")
    if not report_id or report_id not in pdf_text:
        issues.append("Visible Report ID does not match the signed payload")

    normalized_text = re.sub(r"\s+", " ", pdf_text)
    control_statuses = visible.get("control_statuses")
    if not isinstance(control_statuses, dict):
        return False, issues + ["Signed control statuses are malformed"]

    matches = list(CONTROL_RE.finditer(normalized_text))
    observed_controls = {}
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(normalized_text)
        segment = normalized_text[match.end():end]
        statuses = STATUS_RE.findall(segment)
        if statuses:
            observed_controls[match.group(1)] = statuses[-1]
    if observed_controls != control_statuses:
        issues.append("Visible control IDs/statuses do not match the signed payload")

    signed_hashes = visible.get("sha256_hashes")
    if not isinstance(signed_hashes, list) or not all(
        isinstance(value, str) and SHA256_RE.fullmatch(value)
        for value in signed_hashes
    ):
        return False, issues + ["Signed SHA-256 evidence is malformed"]
    compact_text = re.sub(r"\s+", "", pdf_text).lower()
    visible_hashes = Counter(value.lower() for value in SHA256_RE.findall(pdf_text))
    expected_hashes = Counter(value.lower() for value in signed_hashes)
    expected_present = all(
        compact_text.count(digest) >= count
        for digest, count in expected_hashes.items()
    )
    unexpected_visible = any(
        count > expected_hashes.get(digest, 0)
        for digest, count in visible_hashes.items()
    )
    if not expected_present or unexpected_visible:
        issues.append("Visible SHA-256 hashes do not match the signed payload")
    return not issues, issues


def verify_report_bytes(
    data: bytes,
    filename: str,
    public_key_path: Path | str,
) -> dict:
    source_name = filename.lower()
    is_pdf = source_name.endswith(".pdf")
    is_bundle = source_name.endswith(".evidence.json")
    if not is_pdf and not is_bundle:
        raise ValueError("Input must be a .pdf or .evidence.json file")

    try:
        reader = PdfReader(BytesIO(data)) if is_pdf else None
    except PdfReadError as exc:
        raise ValueError(f"PDF input is malformed: {exc}") from exc
    if reader is not None:
        if reader.is_encrypted:
            raise ValueError("Encrypted PDFs cannot be verified")
        metadata = reader.metadata or {}
        values = {
            name: str(metadata.get(key) or "")
            for name, key in PDF_METADATA_KEYS.items()
        }
        source = "pdf"
    else:
        try:
            bundle = json.loads(data)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Evidence bundle is not valid UTF-8 JSON") from exc
        if not isinstance(bundle, dict):
            raise ValueError("Evidence bundle must be a JSON object")
        values = {
            key: str(bundle.get(key) or "")
            for key in PDF_METADATA_KEYS
        }
        source = "evidence_bundle"

    result = {
        "source": source,
        "report_id": values["report_id"],
        "pdf_metadata_signature": "INVALID",
        "visible_content_consistency": "NOT_APPLICABLE",
        "valid": False,
        "issues": [],
    }
    try:
        canonical_text = values["canonical_payload"]
        canonical_bytes = canonical_text.encode("utf-8")
        payload = json.loads(canonical_text)
        if not isinstance(payload, dict) or canonical_json(payload) != canonical_text:
            raise ValueError("Canonical payload is not minified canonical JSON")
        if payload.get("report_id") != values["report_id"]:
            raise ValueError("Report ID does not match canonical payload")
        if payload.get("generated_utc") != values["generated_utc"]:
            raise ValueError("Timestamp does not match canonical payload")
        computed_digest = hashlib.sha256(canonical_bytes).hexdigest()
        if computed_digest != values["canonical_sha256"]:
            raise ValueError("Canonical SHA-256 digest mismatch")

        public_key = _read_public_key(Path(public_key_path))
        if signer_fingerprint(public_key) != values["signer_fingerprint"]:
            raise ValueError("Signer fingerprint does not match trusted public key")
        signature_bytes = base64.b64decode(values["signature"], validate=True)
        public_key.verify(signature_bytes, canonical_bytes)
        result["pdf_metadata_signature"] = "VALID"
        result["issues"] = []

        if reader is not None:
            try:
                page_text = "\n".join(
                    page.extract_text() or "" for page in reader.pages
                )
            except PdfReadError as exc:
                raise ValueError(f"PDF page text could not be extracted: {exc}") from exc
            content_valid, content_issues = verify_visible_content(page_text, payload)
            result["visible_content_consistency"] = (
                "VERIFIED" if content_valid else "TAMPERING DETECTED"
            )
            result["issues"] = content_issues
            result["valid"] = content_valid
        else:
            result["valid"] = True
    except (
        InvalidSignature,
        ValueError,
        KeyError,
        TypeError,
        json.JSONDecodeError,
        binascii.Error,
    ) as exc:
        result["issues"] = [str(exc) or "Signature verification failed"]
        if is_pdf:
            result["visible_content_consistency"] = "TAMPERING DETECTED"
    return result
