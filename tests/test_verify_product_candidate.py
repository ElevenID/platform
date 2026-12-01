"""Installed candidate payloads must fail closed on tampering and unsafe paths."""

import hashlib
import io
import json
import runpy
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
from candidate_fixture import write_candidate
VERIFIER = runpy.run_path(str(ROOT / "scripts/verify_product_candidate.py"))


def candidate(tmp_path: Path, product: str) -> tuple[Path, Path]:
    archive, checksum, _ = write_candidate(tmp_path, product)
    return archive, checksum


@pytest.mark.parametrize("product", ["marty-server", "marty-console"])
def test_portable_candidate_archive_is_exact(tmp_path, product):
    archive, checksum = candidate(tmp_path, product)
    result = VERIFIER["verify"](archive, checksum, product, "123", "2", "a" * 40)
    assert result["result"] == "pass"
    assert result["producer_run_attempt"] == "2"
    assert len(result["images"]) == (4 if product == "marty-server" else 1)


@pytest.mark.parametrize("product", ["marty-server", "marty-console"])
def test_producer_repository_matches_package_and_plan(tmp_path, product):
    legacy = "ElevenID/marty-ui"
    application = "ElevenID/application"
    verify = VERIFIER["verify"]

    archive, checksum = candidate(tmp_path, product)
    inputs = (archive, checksum, product, "123", "2", "a" * 40)
    assert verify(*inputs) == verify(*inputs, producer_repository=legacy)
    with pytest.raises(ValueError, match="source or producer"):
        verify(*inputs, producer_repository=application)

    write_candidate(tmp_path, product, repository=application)
    with pytest.raises(ValueError, match="source or producer"):
        verify(*inputs)
    assert verify(*inputs, producer_repository=application)["result"] == "pass"
    with pytest.raises(ValueError, match="unknown product producer repository"):
        verify(*inputs, producer_repository="ElevenID/platform")

    write_candidate(tmp_path, product, repository=application, plan_repository=legacy)
    with pytest.raises(ValueError, match="build plan differs from package identity"):
        verify(*inputs, producer_repository=application)


def test_changed_checksum_or_source_blocks_verification(tmp_path):
    archive, checksum = candidate(tmp_path, "marty-console")
    with pytest.raises(ValueError, match="source or producer"):
        VERIFIER["verify"](archive, checksum, "marty-console", "124", "2", "a" * 40)
    checksum.write_text("0" * 64 + "  product-package.tar.gz\n", encoding="utf-8")
    with pytest.raises(ValueError, match="adjacent archive checksum"):
        VERIFIER["verify"](archive, checksum, "marty-console", "123", "2", "a" * 40)


def test_server_candidate_accepts_the_current_login_layout(tmp_path):
    archive, checksum, _ = write_candidate(tmp_path, "marty-server", runtime_count=38)
    result = VERIFIER["verify"](archive, checksum, "marty-server", "123", "2", "a" * 40)
    assert result["runtime_file_count"] == 38


def test_path_traversal_is_rejected_before_extraction(tmp_path):
    archive = tmp_path / "product-package.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        payload = b"outside"
        item = tarfile.TarInfo("../outside.txt")
        item.size = len(payload)
        item.mode = 0o644
        bundle.addfile(item, io.BytesIO(payload))
    checksum = tmp_path / "product-package.tar.gz.sha256"
    checksum.write_text(hashlib.sha256(archive.read_bytes()).hexdigest()
                        + "  product-package.tar.gz\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unsafe archive path"):
        VERIFIER["verify"](archive, checksum, "marty-console", "123", "2", "a" * 40)
