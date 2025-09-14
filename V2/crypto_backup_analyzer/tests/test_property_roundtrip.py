import os
import tempfile
from pathlib import Path
import shutil
import sys

# Add the package directory to sys.path
PKG_ROOT = Path(__file__).resolve().parents[1]
if str(PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(PKG_ROOT))

import pytest
from hypothesis import given, settings, strategies as st, HealthCheck

from backup.create import create_backup  # type: ignore
from backup.restore import restore_backup  # type: ignore


def setup_module(module):
    # ensure backups root is clean
    root = Path("backups")
    if root.exists():
        shutil.rmtree(root)

def teardown_module(module):
    # cleanup
    root = Path("backups")
    if root.exists():
        shutil.rmtree(root)


# Hypothesis: generate random byte strings of various sizes
@given(data=st.binary(min_size=0, max_size=200_000))
@settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_roundtrip_random_bytes(tmp_path: Path, data: bytes):
    """
    Property test: for many random byte arrays, write to a temp file,
    perform create->restore roundtrip and assert equality.
    Uses a small chunk size to exercise chunking code paths.
    """
    # Create a unique temp directory for this test run
    import tempfile
    with tempfile.TemporaryDirectory() as temp_dir:
        temp_path = Path(temp_dir)
        src = temp_path / "random.bin"
        src.write_bytes(data)

        # use a small chunk size to force many chunks for larger data
        res = create_backup([str(src)], backup_id="prop1", chunk_size=4096, passphrase="testpwd", passphrase_kdf="pbkdf2", parallel_workers=1)
        assert "backup_id" in res

        outdir = temp_path / "out"
        outdir.mkdir()
        rpt = restore_backup("prop1", dest_dir=str(outdir), passphrase="testpwd")
        out_bytes = (outdir / "random.bin").read_bytes()
        assert out_bytes == data