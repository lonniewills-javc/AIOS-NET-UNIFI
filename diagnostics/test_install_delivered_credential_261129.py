"""Synthetic validation only: never invokes installation or reads real keys."""

import base64
import hashlib
import io
import json
import unittest
from unittest.mock import patch

import install_delivered_credential_261129 as installer


SYNTHETIC_KEY = "synthetic-key-for-local-tests-only"


def delivery_request():
    ciphertext = b"synthetic-ciphertext-for-input-validation-only"
    return {
        "ciphertextBase64": base64.b64encode(ciphertext).decode("ascii"),
        "expectedciphertextSHA256": hashlib.sha256(ciphertext).hexdigest(),
    }


class PreparedInstallerTests(unittest.TestCase):
    def test_normalizes_raw_and_supported_json_without_output(self):
        samples = [SYNTHETIC_KEY + "\n", json.dumps(SYNTHETIC_KEY)]
        samples.extend(json.dumps({field: SYNTHETIC_KEY})
                       for field in installer.KEY_FIELDS)
        samples.append(json.dumps({"key": SYNTHETIC_KEY,
                                   "apiKey": SYNTHETIC_KEY + "\n"}))
        output = io.StringIO()
        with patch("sys.stdout", output), patch("sys.stderr", output):
            for sample in samples:
                with self.subTest(sample_type=sample[:1]):
                    self.assertEqual(
                        installer.normalize_secret(sample.encode("utf-8")),
                        (SYNTHETIC_KEY + "\n").encode("ascii"),
                    )
        self.assertEqual(output.getvalue(), "")

    def test_rejects_ambiguous_or_unsupported_json(self):
        samples = [
            '{"key":"first","apiKey":"different"}',
            '{"key":"first","key":"second"}',
            '{"key":42}', '{"key":null}', '{"key":""}',
            '{"key":"valid","token":null}', '{"unexpected":"value"}',
            '["not-an-envelope"]', '42', 'true', 'null', '{"key":',
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                with self.assertRaises(installer.GuardError):
                    installer.normalize_secret(sample.encode("utf-8"))

    def test_rejects_empty_non_ascii_control_or_oversized_credentials(self):
        samples = [
            b"", b" \n\t", b"key with spaces", b"header\r\ninjection",
            b"nul\x00value", b"\xff", "unicode-\u2603".encode("utf-8"),
            b"x" * 32769, b"x" * (installer.MAX_PLAINTEXT_BYTES + 1),
        ]
        for sample in samples:
            with self.subTest(length=len(sample)):
                with self.assertRaises(installer.GuardError):
                    installer.normalize_secret(sample)

    def test_ciphertext_transport_requires_matching_digest(self):
        request = delivery_request()
        self.assertEqual(
            installer.decode_delivery_request(json.dumps(request)),
            b"synthetic-ciphertext-for-input-validation-only",
        )
        request["expectedciphertextSHA256"] = "0" * 64
        with self.assertRaises(installer.GuardError):
            installer.decode_delivery_request(json.dumps(request))

    def test_ciphertext_transport_rejects_extra_plaintext_or_malformed_fields(self):
        valid = delivery_request()
        samples = [
            json.dumps({**valid, "plaintext": SYNTHETIC_KEY}),
            json.dumps({**valid, "ciphertextBase64": "not base64"}),
            json.dumps({**valid, "ciphertextBase64": ""}),
            json.dumps({**valid, "expectedciphertextSHA256": "z" * 64}),
            json.dumps({**valid, "expectedciphertextSHA256": None}),
            json.dumps({"ciphertextBase64": valid["ciphertextBase64"]}),
            "[]", "invalid-json", "x" * (installer.MAX_REQUEST_CHARS + 1),
            '{"ciphertextBase64":"one","ciphertextBase64":"two",'
            '"expectedciphertextSHA256":"' + "0" * 64 + '"}',
        ]
        for sample in samples:
            with self.subTest(length=len(sample)):
                with self.assertRaises(installer.GuardError):
                    installer.decode_delivery_request(sample)

    def test_plaintext_argument_and_invalid_stdin_never_reach_installation(self):
        for arguments, stdin in (
            ([SYNTHETIC_KEY], json.dumps(delivery_request())),
            ([], json.dumps({"plaintext": SYNTHETIC_KEY})),
        ):
            output = io.StringIO()
            with patch.object(installer, "install_credential") as install:
                self.assertEqual(installer.main(
                    argv=arguments, stdin=io.StringIO(stdin), stdout=output,
                ), 1)
                install.assert_not_called()
            self.assertNotIn(SYNTHETIC_KEY, output.getvalue())
            self.assertEqual(json.loads(output.getvalue()), {
                "credentialInstalled": False,
                "status": "guarded-install-failed",
                "stage": "input",
            })

    def test_exception_details_cannot_escape_status_output(self):
        output = io.StringIO()
        with patch.object(installer, "install_credential",
                          side_effect=RuntimeError(SYNTHETIC_KEY)):
            self.assertEqual(installer.main(
                argv=[], stdin=io.StringIO(json.dumps(delivery_request())),
                stdout=output,
            ), 1)
        self.assertNotIn(SYNTHETIC_KEY, output.getvalue())
        self.assertEqual(json.loads(output.getvalue())["status"],
                         "guarded-install-failed")


if __name__ == "__main__":
    unittest.main()
