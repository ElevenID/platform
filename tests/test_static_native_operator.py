"""The Platform release gate checks both architecture and runtime linking."""
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import verify_platform_operator as qualification


@pytest.mark.parametrize("architecture, machine, linking, error", [
    ({}, "Advanced Micro Devices X86-64", "", None),
    ({}, "AArch64", "", "amd64 ELF"),
    ({"architecture": "arm64"}, "AArch64", "", None),
    ({"architecture": "arm64"}, "Advanced Micro Devices X86-64", "", "arm64 ELF"),
    ({"architecture": "arm64"}, "AArch64", "  INTERP 0x318 0x318", "dynamic loader"),
    ({}, "Advanced Micro Devices X86-64", "  INTERP 0x318 0x318", "dynamic loader"),
    ({}, "Advanced Micro Devices X86-64", " 0x0001 (NEEDED) Shared library: [libc.so.6]", "shared library"),
])
def test_release_checks_elf_architecture_and_static_linkage(monkeypatch, architecture, machine, linking, error):
    executable = Path("/fixtures/marty-deploy")
    def readelf(args, *, env, text):
        assert args == ["readelf", "-h", "-l", "-d", str(executable)]
        assert env["LC_ALL"] == "C"
        return f"  Machine: {machine}\n{linking}\n"
    monkeypatch.setattr(qualification.subprocess, "check_output", readelf)
    if error is None:
        qualification.require_static_operator(executable, **architecture)
    else:
        with pytest.raises(ValueError, match=error):
            qualification.require_static_operator(executable, **architecture)
