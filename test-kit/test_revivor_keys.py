import os
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
KEY_HELPER = ROOT / "scripts" / "ensure_signing_keys.sh"
REVIVOR_CLI = ROOT / "revivor"


class RevivorSigningKeyTests(unittest.TestCase):
    def test_cli_version_and_help_flags(self):
        version = subprocess.run(
            [str(REVIVOR_CLI), "--version"],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(version.returncode, 0)
        self.assertEqual(
            version.stdout.strip(),
            "Revivor Runtime Security Framework v0.1.0 (Working Prototype)",
        )

        short_version = subprocess.run(
            [str(REVIVOR_CLI), "-v"],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(short_version.returncode, 0)
        self.assertEqual(short_version.stdout, version.stdout)

        for flag in ("--help", "-h"):
            help_result = subprocess.run(
                [str(REVIVOR_CLI), flag],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(help_result.returncode, 0)
            self.assertIn("./revivor [start]", help_result.stdout)
            self.assertIn("local loopback verification stack", help_result.stdout)

    def run_key_helper(self, key_dir: Path) -> subprocess.CompletedProcess:
        environment = os.environ.copy()
        environment.pop("REVIVOR_SIGNING_PRIVATE_KEY", None)
        environment.pop("REVIVOR_SIGNING_PUBLIC_KEY", None)
        environment["REVIVOR_SIGNING_KEY_DIR"] = str(key_dir)
        command = (
            f"ROOT_DIR={str(ROOT)!r}; "
            f"source {str(KEY_HELPER)!r} || exit $?; "
            'test -n "$REVIVOR_SIGNING_PRIVATE_KEY" && '
            'test -n "$REVIVOR_SIGNING_PUBLIC_KEY"'
        )
        return subprocess.run(
            ["bash", "-c", command],
            check=False,
            capture_output=True,
            text=True,
            env=environment,
        )

    def test_helper_creates_and_reuses_local_private_key_and_public_pair(self):
        with tempfile.TemporaryDirectory() as directory:
            key_dir = Path(directory) / "certs"
            first = self.run_key_helper(key_dir)
            self.assertEqual(first.returncode, 0, first.stderr)

            private_key = key_dir / "revivor_signing_private.pem"
            public_key = key_dir / "revivor_signing_public.pem"
            self.assertEqual(private_key.stat().st_mode & 0o777, 0o600)
            first_private = private_key.read_bytes()
            first_public = public_key.read_bytes()

            second = self.run_key_helper(key_dir)
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertEqual(private_key.read_bytes(), first_private)
            self.assertEqual(public_key.read_bytes(), first_public)

    def test_helper_refuses_to_replace_or_pair_a_mismatched_signing_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            key_dir = Path(directory) / "certs"
            created = self.run_key_helper(key_dir)
            self.assertEqual(created.returncode, 0, created.stderr)
            private_key = key_dir / "revivor_signing_private.pem"
            public_key = key_dir / "revivor_signing_public.pem"
            private_before = private_key.read_bytes()

            other_private = Path(directory) / "other-private.pem"
            other_public = Path(directory) / "other-public.pem"
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "Ed25519", "-out", other_private],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    "openssl",
                    "pkey",
                    "-in",
                    str(other_private),
                    "-pubout",
                    "-out",
                    str(other_public),
                ],
                check=True,
                capture_output=True,
            )
            public_key.write_bytes(other_public.read_bytes())

            mismatch = self.run_key_helper(key_dir)
            self.assertNotEqual(mismatch.returncode, 0)
            self.assertIn("do not match", mismatch.stderr)
            self.assertEqual(private_key.read_bytes(), private_before)


if __name__ == "__main__":
    unittest.main()
