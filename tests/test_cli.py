
import pytest

from agenticsbom.cli import run_scan


def test_run_scan_rejects_python_version_with_all_variants(tmp_path):
    with pytest.raises(
        ValueError,
        match="--python-version ne peut pas être utilisé",
    ):
        run_scan(
            tmp_path,
            settings=None,
            resolution_mode="all_variants",
            python_version="3.11",
        )
