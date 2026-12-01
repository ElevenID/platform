"""Keep public operator builds independent of private signing dependencies."""
from pathlib import Path
import tomllib


OPERATOR = Path(__file__).resolve().parents[1] / "rust/crates/deployment-catalog"


def test_operator_uses_only_public_git_sources_and_public_key_conversion():
    manifest = tomllib.loads((OPERATOR / "Cargo.toml").read_text(encoding="utf-8"))
    crypto = manifest["workspace"]["dependencies"]["marty-crypto"]
    assert crypto["default-features"] is False
    assert set(crypto["features"]) == {"jwk", "kms-only"}

    lock = tomllib.loads((OPERATOR / "Cargo.lock").read_text(encoding="utf-8"))
    sources = {
        source.removeprefix("git+").split("?", 1)[0]
        for package in lock["package"]
        if (source := package.get("source", "")).startswith("git+")
    }
    assert sources == {
        "https://github.com/ElevenID/marty-core",
        "https://github.com/ElevenID/marty-microservices-framework",
    }
    assert not any(package["name"] == "ecdsa" for package in lock["package"])
