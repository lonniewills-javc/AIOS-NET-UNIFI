#!/usr/bin/env python3
"""Prepared-only installer for the 2026-11-29 RFID01 encrypted delivery.

This source does not mean that a credential has been delivered or installed.
Run only after the authorized delivery workflow has produced ciphertext and
its digest. The only supported input is a stdin JSON object with exactly:
``ciphertextBase64`` and ``expectedciphertextSHA256``. No credential plaintext
is accepted through command arguments, environment variables, or JSON fields.

The recipient certificate is pinned and expires 2026-12-01 08:09:06 UTC.
Paths, controller trust, and configuration are pinned to the verified RFID01
setup. Existing key files are never replaced. Decrypted content stays inside
the Pi process and a protected, atomically installed file. Status output is
limited to constants and file metadata; exception messages are never printed.

Successful installation is not proof of authenticated UniFi inventory access.
The separate authorized `javc-unifi sites` and snapshot checks establish that.
"""

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile


ROOT = Path("/etc/javc/unifi-diagnostics")
CONFIG = ROOT / "config.json"
KEY = ROOT / "api-key"
CA = ROOT / "controller-observed.pem"
CERT = ROOT / "delivery-cert.pem"
PRIVATE = ROOT / "delivery-private.pem"
API_BASE = "https://unifi.local/proxy/network/integration/v1"

RECIPIENT_SHA256 = (
    "0dc24614d89971a9454997d6998c32d50673e18a752244e87357fa80a201df13"
)
CONTROLLER_SHA256 = (
    "81c1e7b4210f6f25ed34de89feb16d4f39687571a1b159d97acc90228dc88e9e"
)
KEY_FIELDS = ("UNIFI_API_KEY", "apiKey", "api_key", "key", "token")
MAX_REQUEST_CHARS = 262144
MAX_PLAINTEXT_BYTES = 65536


class GuardError(Exception):
    """A rejected input or setup; intentionally contains no input details."""


def require(condition):
    if not condition:
        raise GuardError("Guard failed")


def unique_object(pairs):
    """Reject duplicate JSON keys rather than choosing a credential silently."""
    result = {}
    for name, value in pairs:
        require(name not in result)
        result[name] = value
    return result


def decode_delivery_request(text):
    """Validate the ciphertext-only transport without reading any local files."""
    require(isinstance(text, str) and len(text) <= MAX_REQUEST_CHARS)
    try:
        request = json.loads(text, object_pairs_hook=unique_object)
    except (ValueError, TypeError):
        raise GuardError("Guard failed") from None
    require(isinstance(request, dict))
    require(set(request) == {"ciphertextBase64", "expectedciphertextSHA256"})
    encoded = request["ciphertextBase64"]
    expected = request["expectedciphertextSHA256"]
    require(isinstance(encoded, str) and len(encoded) <= 200000)
    require(isinstance(expected, str) and len(expected) == 64)
    expected = expected.lower()
    require(all(character in "0123456789abcdef" for character in expected))
    try:
        encrypted = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError):
        raise GuardError("Guard failed") from None
    require(0 < len(encrypted) <= 150000)
    require(hmac.compare_digest(hashlib.sha256(encrypted).hexdigest(), expected))
    return encrypted


def normalize_secret(plaintext):
    """Normalize a decrypted text/JSON credential, with no I/O or logging.

    The returned bytes are private credential material. Callers must never
    print, serialize, hash for reporting, or include them in exception text.
    """
    require(isinstance(plaintext, bytes))
    require(0 < len(plaintext) <= MAX_PLAINTEXT_BYTES)
    try:
        text = plaintext.decode("utf-8").strip()
    except UnicodeError:
        raise GuardError("Guard failed") from None
    require(bool(text))
    try:
        decoded = json.loads(text, object_pairs_hook=unique_object)
    except json.JSONDecodeError:
        # A malformed JSON envelope must not become an apparent raw API key.
        require(text[0] not in '{["')
        decoded = text

    if isinstance(decoded, dict):
        candidates = [decoded[name] for name in KEY_FIELDS if name in decoded]
        require(bool(candidates))
        require(all(isinstance(value, str) and value.strip()
                    for value in candidates))
        candidates = [value.strip() for value in candidates]
        require(len(set(candidates)) == 1)
        key = candidates[0]
    else:
        require(isinstance(decoded, str))
        key = decoded.strip()

    require(0 < len(key) <= 32768)
    require(all(33 <= ord(character) <= 126 for character in key))
    return key.encode("ascii") + b"\n"


def regular_file(path, expected_mode):
    metadata = path.lstat()
    require(stat.S_ISREG(metadata.st_mode))
    require(metadata.st_uid == 0 and metadata.st_gid == 0)
    require(stat.S_IMODE(metadata.st_mode) == expected_mode)
    require(0 < metadata.st_size <= 131072)
    return metadata


def openssl(arguments, payload=None):
    result = subprocess.run(
        ["openssl", *arguments],
        input=payload,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        # Do not forward ambient environment variables to the crypto process.
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        timeout=15,
        check=False,
    )
    require(result.returncode == 0)
    return result.stdout


def certificate_digest(path):
    der = openssl(["x509", "-in", str(path), "-outform", "DER"])
    return hashlib.sha256(der).hexdigest()


def install_credential(encrypted, state):
    """Perform the pinned local install. Never call during synthetic tests."""
    state["stage"] = "protected-directory"
    require(os.geteuid() == 0)
    for directory in (Path("/"), Path("/etc"), Path("/etc/javc"), ROOT):
        metadata = directory.lstat()
        require(stat.S_ISDIR(metadata.st_mode))
        require(metadata.st_uid == 0)
        require((stat.S_IMODE(metadata.st_mode) & 0o022) == 0)
    metadata = ROOT.lstat()
    require(metadata.st_gid == 0 and stat.S_IMODE(metadata.st_mode) == 0o700)
    require(not os.path.lexists(KEY))

    state["stage"] = "configuration"
    regular_file(CONFIG, 0o600)
    config = json.loads(CONFIG.read_text(encoding="utf-8"),
                        object_pairs_hook=unique_object)
    require(isinstance(config, dict))
    require(config.get("apiBase") == API_BASE)
    require(config.get("keyFile") == str(KEY))
    require(config.get("caFile") == str(CA))
    require(config.get("privateCaCompatibility") is True)

    state["stage"] = "public-certificates"
    regular_file(CERT, 0o600)
    regular_file(PRIVATE, 0o600)
    regular_file(CA, 0o644)
    require(certificate_digest(CERT) == RECIPIENT_SHA256)
    require(certificate_digest(CA) == CONTROLLER_SHA256)
    openssl(["x509", "-in", str(CERT), "-noout", "-checkend", "300"])

    state["stage"] = "decrypt"
    plaintext = openssl(
        ["cms", "-decrypt", "-binary", "-inform", "DER",
         "-recip", str(CERT), "-inkey", str(PRIVATE), "-passin", "pass:"],
        encrypted,
    )
    state["stage"] = "normalize"
    key_bytes = normalize_secret(plaintext)

    state["stage"] = "atomic-install"
    require(not os.path.lexists(KEY))
    temporary = None
    previous_umask = os.umask(0o077)
    try:
        descriptor, temporary = tempfile.mkstemp(
            prefix=".api-key-delivery-", dir=str(ROOT)
        )
        with os.fdopen(descriptor, "wb") as output:
            os.fchmod(output.fileno(), 0o600)
            os.fchown(output.fileno(), 0, 0)
            output.write(key_bytes)
            output.flush()
            os.fsync(output.fileno())

        # Atomic creation also protects against a destination appearing after
        # the checks. It cannot replace an existing regular file or symlink.
        os.link(temporary, KEY, follow_symlinks=False)
        state["credentialInstalled"] = True
        os.unlink(temporary)
        temporary = None

        directory_descriptor = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
    finally:
        os.umask(previous_umask)
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                state["temporaryCleanupPending"] = True

    state["stage"] = "installed-metadata"
    metadata = regular_file(KEY, 0o600)
    require(metadata.st_size == len(key_bytes))
    return {
        "credentialInstalled": True,
        "path": str(KEY),
        "uid": metadata.st_uid,
        "gid": metadata.st_gid,
        "mode": "0600",
        "bytes": metadata.st_size,
    }


def main(argv=None, stdin=None, stdout=None):
    argv = sys.argv[1:] if argv is None else argv
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    state = {"stage": "input", "credentialInstalled": False}
    try:
        require(not argv)
        encrypted = decode_delivery_request(stdin.read(MAX_REQUEST_CHARS + 1))
        result = install_credential(encrypted, state)
    except Exception:
        result = {
            "credentialInstalled": state["credentialInstalled"],
            "status": "guarded-install-failed",
            "stage": state["stage"],
        }
        if state.get("temporaryCleanupPending"):
            result["temporaryCleanupPending"] = True
        print(json.dumps(result), file=stdout)
        return 1
    print(json.dumps(result), file=stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
