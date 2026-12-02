"""Exercise canonical routing separately from the pinned product signer."""
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "product_package_identity.py"
LEGACY = "ElevenID/marty-ui"
APPLICATION = "ElevenID/application"


@pytest.mark.parametrize("signer, name, repo_id, node, accepted", [
    (LEGACY, LEGACY, 1140864197, "R_kgDORAA0xQ", True),
    (LEGACY, APPLICATION, 1140864197, "R_kgDORAA0xQ", True),
    (APPLICATION, APPLICATION, 1140864197, "R_kgDORAA0xQ", True),
    (APPLICATION, LEGACY, 1140864197, "R_kgDORAA0xQ", False),
    (LEGACY, APPLICATION, 42, "R_kgDORAA0xQ", False),
    (LEGACY, APPLICATION, 1140864197, "another-node", False),
    (LEGACY, "other/application", 1140864197, "R_kgDORAA0xQ", False),
])
def test_product_repository_route(signer, name, repo_id, node, accepted):
    result = subprocess.run([sys.executable, str(SCRIPT), "--producer-repository", signer],
                            input=json.dumps(dict(full_name=name, id=repo_id, node_id=node)),
                            capture_output=True, text=True, check=False)
    if accepted:
        assert result.returncode == 0
        assert result.stdout == name + "\n"
    else:
        assert result.returncode != 0
        assert not result.stdout
