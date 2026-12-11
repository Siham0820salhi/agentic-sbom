"""Upload gate tests (task E0-05)."""
import json

import pytest

from agenticsbom.security.paths import PathNotAllowed
from agenticsbom.security.uploads import (
    ALLOWED_UPLOADS, CheckedUpload, ContentKind, UploadRejected, allowed_names,
    canonical_name_of, check_upload, store_upload,
)

VALID = {
    ContentKind.TEXT: b"requests==2.31.0\n",
    ContentKind.JSON: b'{"name": "demo"}',
    ContentKind.TOML: b'[project]\nname = "demo"\n',
}


def content_for(name: str) -> bytes:
    return VALID[ALLOWED_UPLOADS[name]]


# ======================================================================= name
class TestName:
    @pytest.mark.parametrize("name", sorted(ALLOWED_UPLOADS))
    def test_every_allowed_file_is_accepted(self, name):
        assert check_upload(name, content_for(name)).canonical_name == name

    def test_nine_files_are_allowed(self):
        assert len(allowed_names()) == 9

    @pytest.mark.parametrize("name", [
        "setup.py", "malware.exe", "project.zip", "requirements.txt.exe", "", "readme.md",
    ])
    def test_unknown_name_rejected(self, name):
        with pytest.raises(UploadRejected, match="is not a dependency file"):
            check_upload(name, b"content")

    def test_rejection_lists_what_is_accepted(self):
        with pytest.raises(UploadRejected, match="requirements.txt"):
            check_upload("setup.py", b"x")

    def test_case_is_ignored_and_the_name_is_canonical(self):
        assert check_upload("REQUIREMENTS.TXT", b"x\n").canonical_name == "requirements.txt"

    @pytest.mark.parametrize("name", [
        "../requirements.txt", r"..\requirements.txt", "sub/requirements.txt",
        r"C:\windows\requirements.txt",
    ])
    def test_a_path_is_not_a_name(self, name):
        """The match is exact, so no traversal can hide inside the file name."""
        with pytest.raises(UploadRejected, match="is not a dependency file"):
            check_upload(name, b"x\n")

    def test_canonical_lookup(self):
        assert canonical_name_of(" Uv.Lock ") == "uv.lock"
        assert canonical_name_of("nothing") is None


# ======================================================================= size
class TestSize:
    def test_empty_file_rejected(self):
        with pytest.raises(UploadRejected, match="is empty"):
            check_upload("requirements.txt", b"")

    def test_too_large_rejected_before_parsing(self):
        with pytest.raises(UploadRejected, match="too large"):
            check_upload("package.json", b"{}" + b" " * 100, max_bytes=10)

    def test_size_is_reported(self):
        assert check_upload("requirements.txt", b"abc\n").size_bytes == 4

    def test_non_bytes_rejected(self):
        with pytest.raises(UploadRejected, match="must be given as bytes"):
            check_upload("requirements.txt", "a string")


# ==================================================================== content
class TestContent:
    def test_nul_byte_rejected(self):
        with pytest.raises(UploadRejected, match="NUL byte"):
            check_upload("requirements.txt", b"requests\x00==2.31.0")

    def test_invalid_utf8_rejected(self):
        """Latin-1 bytes, a common case for a file saved by an older editor."""
        with pytest.raises(UploadRejected, match="not valid UTF-8"):
            check_upload("requirements.txt", b"d\xe9mo==1.0\n")

    def test_bom_is_tolerated(self):
        """PowerShell writes UTF-8 with a BOM, as the OSV fixtures showed."""
        assert check_upload("package.json", "\ufeff{}".encode("utf-8")).kind is ContentKind.JSON

    def test_accented_text_accepted(self):
        assert check_upload("requirements.txt", "démo==1.0\n".encode("utf-8")).size_bytes > 0


# ================================================================== structure
class TestStructure:
    def test_valid_json_accepted(self):
        assert check_upload("package.json", b'{"name": "demo"}').kind is ContentKind.JSON

    def test_invalid_json_rejected(self):
        with pytest.raises(UploadRejected, match="not valid JSON"):
            check_upload("package.json", b"{name: demo}")

    def test_a_lockfile_that_is_not_json_is_caught_here(self):
        with pytest.raises(UploadRejected, match="not valid JSON"):
            check_upload("package-lock.json", b"[project]\nname = 1\n")

    def test_valid_toml_accepted(self):
        assert check_upload("uv.lock", b'version = 1\n').kind is ContentKind.TOML

    def test_invalid_toml_rejected(self):
        with pytest.raises(UploadRejected, match="not valid TOML"):
            check_upload("pyproject.toml", b'{"name": "demo"}')

    def test_parser_message_is_bounded(self):
        with pytest.raises(UploadRejected) as info:
            check_upload("package.json", b"x" * 5000)
        assert len(str(info.value)) < 250

    def test_text_files_are_not_parsed(self):
        """yarn.lock has its own format: it is accepted as text and read later."""
        assert check_upload("yarn.lock", b"# yarn lockfile v1\nabc@^1:\n").kind is ContentKind.TEXT

    def test_yaml_is_only_checked_as_text(self):
        assert check_upload("pnpm-lock.yaml", b"lockfileVersion: '9.0'\n").size_bytes > 0


# ===================================================================== stored
class TestStored:
    def test_stored_name_is_generated_not_given(self, tmp_path):
        checked = check_upload("REQUIREMENTS.TXT", b"requests==2.31.0\n")
        path = store_upload(checked, b"requests==2.31.0\n", tmp_path)
        assert path.name == checked.stored_name
        assert path.name.endswith("_requirements.txt")
        assert "REQUIREMENTS.TXT" not in path.name

    def test_same_content_gives_the_same_stored_name(self):
        data = b"requests==2.31.0\n"
        assert check_upload("requirements.txt", data).stored_name == \
               check_upload("requirements.txt", data).stored_name

    def test_different_content_gives_a_different_name(self):
        first = check_upload("requirements.txt", b"a==1\n").stored_name
        second = check_upload("requirements.txt", b"b==2\n").stored_name
        assert first != second

    def test_file_is_written_with_its_bytes(self, tmp_path):
        data = json.dumps({"name": "demo"}).encode("utf-8")
        path = store_upload(check_upload("package.json", data), data, tmp_path)
        assert path.read_bytes() == data

    def test_missing_directory_is_created(self, tmp_path):
        data = b"a==1\n"
        path = store_upload(check_upload("requirements.txt", data), data, tmp_path / "new" / "deep")
        assert path.is_file()

    def test_network_destination_rejected(self, tmp_path):
        """The destination directory comes from a setting, so its shape is checked too."""
        checked = check_upload("requirements.txt", b"a==1\n")
        with pytest.raises(PathNotAllowed, match="network and device paths"):
            store_upload(checked, b"a==1\n", r"\\server\share")

    def test_a_crafted_name_cannot_escape_the_directory(self, tmp_path):
        """Defence in depth: even a CheckedUpload built by hand goes through safe_join.

        Note that the hash prefix already absorbs one level, since `<hash>_..` is an
        ordinary directory name and not a traversal. safe_join catches the rest.
        """
        crafted = CheckedUpload(canonical_name="x/../../../evil.txt",
                                kind=ContentKind.TEXT, size_bytes=1, sha256="0" * 64)
        with pytest.raises(PathNotAllowed, match="escapes outside"):
            store_upload(crafted, b"x", tmp_path)

    def test_a_name_mangled_by_windows_is_refused(self, tmp_path):
        """`<hash>_..` is not a traversal, but Windows strips the trailing dots and
        writes to `<hash>_` instead. The file would land somewhere the path did not
        say, so the name is refused rather than silently rewritten."""
        crafted = CheckedUpload(canonical_name="../evil.txt", kind=ContentKind.TEXT,
                                size_bytes=1, sha256="0" * 64)
        with pytest.raises(PathNotAllowed, match="dot or a space"):
            store_upload(crafted, b"x", tmp_path)
