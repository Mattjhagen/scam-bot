"""SHA-256 hashing helpers for evidence integrity."""

import hashlib
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_file(path: str, expected_sha256: str) -> bool:
    if not path or not Path(path).is_file() or not expected_sha256:
        return False
    return sha256_file(path) == expected_sha256
