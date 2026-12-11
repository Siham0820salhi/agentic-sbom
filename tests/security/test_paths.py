"""Path gate tests (task E0-05).

Written for Windows, which is the environment of this project: UNC paths, reserved
device names, trailing dots, case-insensitive comparison, junctions. The link and
junction tests skip themselves when the system refuses to create one, instead of
pretending to have checked something.
"""
import os
import subprocess
import sys

import pytest

from agenticsbom.config import PREFIX, Settings
from agenticsbom.security.paths import (
    MAX_PATH_LENGTH, PathNotAllowed, check_shape, describe_rejection, is_reserved_name,
    is_within, normalize, resolve_scan_target, resolve_under_roots, safe_join,
)

WINDOWS = sys.platform == "win32"


def make_junction(link, target) -> bool:
    """Windows junctions need no administrator rights, unlike symbolic links."""
    if not WINDOWS:
        return False
    result = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(target)],
        capture_output=True, text=True,
    )
    return result.returncode == 0


# ====================================================================== shape
class TestShape:
    @pytest.mark.parametrize("raw", ["", "   ", "\t"])
    def test_empty_path_rejected(self, raw):
        with pytest.raises(PathNotAllowed, match="the path is empty"):
            check_shape(raw)

    def test_nul_character_rejected(self):
        with pytest.raises(PathNotAllowed, match="NUL character"):
            check_shape("C:/projects/demo\x00.txt")

    @pytest.mark.parametrize("raw", [
        r"\\server\share\project",
        "//server/share/project",
        r"\\?\C:\projects",
        r"\\.\COM1",
    ])
    def test_network_and_device_paths_rejected(self, raw):
        with pytest.raises(PathNotAllowed, match="network and device paths"):
            check_shape(raw)

    @pytest.mark.parametrize("name", ["CON", "con", "NUL", "com1", "LPT9", "AUX", "PRN"])
    def test_reserved_names_detected(self, name):
        assert is_reserved_name(name) and is_reserved_name(f"{name}.txt")

    @pytest.mark.parametrize("name", ["control", "console.txt", "nulls", "comment", "com10"])
    def test_ordinary_names_are_not_reserved(self, name):
        assert not is_reserved_name(name)

    def test_reserved_name_in_the_path_rejected(self):
        with pytest.raises(PathNotAllowed, match="reserved by Windows"):
            check_shape(r"C:\projects\NUL\code")

    def test_reserved_name_with_extension_rejected(self):
        with pytest.raises(PathNotAllowed, match="reserved by Windows"):
            check_shape(r"C:\projects\con.txt")

    @pytest.mark.parametrize("raw", [r"C:\projects\demo.", r"C:\projects\demo \sub"])
    def test_trailing_dot_or_space_rejected(self, raw):
        """Windows removes them silently, so two different names become one file."""
        with pytest.raises(PathNotAllowed, match="dot or a space"):
            check_shape(raw)

    def test_too_long_path_rejected(self):
        with pytest.raises(PathNotAllowed, match="too long"):
            check_shape("C:/p/" + "x" * (MAX_PATH_LENGTH + 10))

    def test_ordinary_path_accepted(self, tmp_path):
        assert check_shape(tmp_path) == normalize(tmp_path)


# ================================================================== is_within
class TestIsWithin:
    def test_same_path(self):
        assert is_within(r"C:\projects", r"C:\projects")

    def test_child(self):
        assert is_within(r"C:\projects\demo\src", r"C:\projects")

    def test_sibling_sharing_a_prefix_is_outside(self):
        """The classic trap: 'projects-evil' starts with 'projects'."""
        assert not is_within(r"C:\projects-evil", r"C:\projects")

    def test_parent_is_outside(self):
        assert not is_within(r"C:\projects", r"C:\projects\demo")

    @pytest.mark.skipif(not WINDOWS, reason="case-insensitive file system")
    def test_case_does_not_matter_on_windows(self):
        assert is_within(r"c:\PROJECTS\Demo", r"C:\projects")


# ================================================================ allow-list
class TestRoots:
    def test_path_inside_a_root_accepted(self, tmp_path):
        target = tmp_path / "demo"
        target.mkdir()
        assert resolve_under_roots(target, [tmp_path]) == normalize(target)

    def test_root_itself_accepted(self, tmp_path):
        assert resolve_under_roots(tmp_path, [tmp_path]) == normalize(tmp_path)

    def test_path_outside_every_root_rejected(self, tmp_path):
        outside = tmp_path.parent / "elsewhere"
        root = tmp_path / "allowed"
        root.mkdir()
        with pytest.raises(PathNotAllowed, match="outside the allowed directories"):
            resolve_under_roots(outside, [root])

    def test_no_root_configured_rejects_everything(self, tmp_path):
        with pytest.raises(PathNotAllowed, match="no scan root is configured"):
            resolve_under_roots(tmp_path, [])

    def test_traversal_out_of_a_root_rejected(self, tmp_path):
        root = tmp_path / "allowed"
        root.mkdir()
        with pytest.raises(PathNotAllowed, match="outside the allowed"):
            resolve_under_roots(root / ".." / ".." / "windows", [root])

    def test_several_roots_any_match_is_enough(self, tmp_path):
        first, second = tmp_path / "a", tmp_path / "b"
        first.mkdir()
        second.mkdir()
        assert resolve_under_roots(second / "x", [first, second]).name == "x"

    def test_relative_path_is_resolved_against_the_current_directory(self, tmp_path, monkeypatch):
        (tmp_path / "demo").mkdir()
        monkeypatch.chdir(tmp_path)
        assert resolve_under_roots("demo", [tmp_path]).name == "demo"


# ===================================================== links and junctions
class TestLinks:
    def test_junction_pointing_outside_is_rejected(self, tmp_path):
        """A junction inside an allowed root must not become a way out of it."""
        root = tmp_path / "allowed"
        outside = tmp_path / "secrets"
        root.mkdir()
        outside.mkdir()
        link = root / "shortcut"
        if not make_junction(link, outside):
            pytest.skip("this system did not let the test create a junction")
        with pytest.raises(PathNotAllowed, match="outside the allowed"):
            resolve_under_roots(link, [root])

    def test_junction_staying_inside_is_accepted(self, tmp_path):
        root = tmp_path / "allowed"
        inner = root / "real"
        inner.mkdir(parents=True)
        link = root / "shortcut"
        if not make_junction(link, inner):
            pytest.skip("this system did not let the test create a junction")
        assert resolve_under_roots(link, [root]) == normalize(inner)

    def test_symlink_pointing_outside_is_rejected(self, tmp_path):
        root = tmp_path / "allowed"
        outside = tmp_path / "secrets"
        root.mkdir()
        outside.mkdir()
        link = root / "shortcut"
        try:
            os.symlink(outside, link, target_is_directory=True)
        except OSError:
            pytest.skip("creating a symbolic link requires developer mode or admin rights")
        with pytest.raises(PathNotAllowed, match="outside the allowed"):
            resolve_under_roots(link, [root])


# ================================================================= safe_join
class TestSafeJoin:
    def test_relative_part_is_joined(self, tmp_path):
        assert safe_join(tmp_path, "scans/s-1").name == "s-1"

    def test_traversal_rejected(self, tmp_path):
        with pytest.raises(PathNotAllowed, match="escapes outside"):
            safe_join(tmp_path, "../../windows/system32")

    def test_absolute_part_rejected(self, tmp_path):
        with pytest.raises(PathNotAllowed, match="must be a relative path"):
            safe_join(tmp_path, r"C:\windows")

    def test_unc_part_rejected(self, tmp_path):
        with pytest.raises(PathNotAllowed, match="must be a relative path"):
            safe_join(tmp_path, r"\\server\share")

    def test_drive_relative_part_rejected(self, tmp_path):
        """'C:file' is relative to the current directory of drive C:, not to the root."""
        with pytest.raises(PathNotAllowed, match="must not name a drive"):
            safe_join(tmp_path, "C:file.txt")

    def test_nul_part_rejected(self, tmp_path):
        with pytest.raises(PathNotAllowed, match="NUL character"):
            safe_join(tmp_path, "scan\x00.json")

    def test_reserved_name_part_rejected(self, tmp_path):
        with pytest.raises(PathNotAllowed, match="reserved by Windows"):
            safe_join(tmp_path, "NUL")

    def test_empty_part_rejected(self, tmp_path):
        with pytest.raises(PathNotAllowed, match="relative path is empty"):
            safe_join(tmp_path, "  ")


# ============================================================ with settings
class TestWithSettings:
    def settings(self, root):
        return Settings.from_env({PREFIX + "ALLOWED_SCAN_ROOTS": str(root)})

    def test_target_inside_the_configured_root(self, tmp_path):
        (tmp_path / "demo").mkdir()
        assert resolve_scan_target(tmp_path / "demo", self.settings(tmp_path)).name == "demo"

    def test_target_outside_is_refused(self, tmp_path):
        root = tmp_path / "allowed"
        root.mkdir()
        with pytest.raises(PathNotAllowed):
            resolve_scan_target(tmp_path, self.settings(root))

    def test_default_configuration_allows_nothing(self, tmp_path):
        with pytest.raises(PathNotAllowed, match="no scan root is configured"):
            resolve_scan_target(tmp_path, Settings.from_env({}))

    def test_describe_rejection_returns_none_when_accepted(self, tmp_path):
        assert describe_rejection(tmp_path, [tmp_path]) is None

    def test_describe_rejection_returns_a_sentence(self, tmp_path):
        message = describe_rejection(r"\\server\share", [tmp_path])
        assert message and "network and device paths" in message
