"""Assemble the two unsigned inventory entries before the candidate is signed."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil

from stage_operator_product_inputs import RECEIPT
from verify_installer_provenance import local_file
from verify_platform_operator import (
    INVENTORY, MAX_INVENTORY, MAX_OPERATOR, MAX_SIDECAR, OPERATORS, expected_dual_inventory,
)
from verify_product_candidate import require


ARM = OPERATORS["arm64"]
ARM_ASSETS = {ARM: MAX_OPERATOR, ARM + ".sigstore.json": MAX_SIDECAR,
              ARM + ".provenance.jsonl": MAX_SIDECAR}


def assemble(arm: Path, directory: Path, *, source_sha: str, tag: str, run_id: int,
             run_attempt: int, product_inputs_sha256: str) -> None:
    require({path.name for path in arm.iterdir()} == {RECEIPT, *ARM_ASSETS},
            "arm64 build artifact roster differs")
    local_file(directory / INVENTORY, private=True, maximum=MAX_INVENTORY)
    for path in (directory / RECEIPT, arm / RECEIPT):
        local_file(path, private=True, maximum=65536)
    receipt = (directory / RECEIPT).read_bytes()
    require(receipt == (arm / RECEIPT).read_bytes()
            and hashlib.sha256(receipt).hexdigest() == product_inputs_sha256,
            "operator architectures do not share the independently selected product inputs")
    for name, maximum in ARM_ASSETS.items():
        local_file(arm / name, private=True, maximum=maximum)
        require(not (directory / name).exists() and not (directory / name).is_symlink(),
                "arm64 output already exists")
    for name in ARM_ASSETS:
        with (arm / name).open("rb") as source, (directory / name).open("xb") as target:
            shutil.copyfileobj(source, target)
    inventory = expected_dual_inventory(
        directory, source_sha=source_sha, tag=tag, run_id=run_id,
        run_attempt=run_attempt, product_inputs_sha256=product_inputs_sha256,
    )
    with (directory / INVENTORY).open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(inventory, sort_keys=True) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arm", type=Path)
    parser.add_argument("directory", type=Path)
    for name in ("source-sha", "tag", "product-inputs-sha256"):
        parser.add_argument(f"--{name}", required=True)
    for name in ("run-id", "run-attempt"):
        parser.add_argument(f"--{name}", type=int, required=True)
    try:
        assemble(**vars(parser.parse_args()))
    except (OSError, ValueError) as error:
        parser.exit(1, f"Platform candidate assembly failed: {error}\n")


if __name__ == "__main__":
    main()
