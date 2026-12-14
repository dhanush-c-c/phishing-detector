"""Tests for scripts/setup.py - the clone pre-flight check.

Hermetic: no network, no browser, no real model, no reference screenshots.
Everything is exercised against files written to ``tmp_path``.
"""

from __future__ import annotations

import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts import setup  # noqa: E402


LFS_POINTER = (
    "version https://git-lfs.github.com/spec/v1\n"
    "oid sha256:0bce8a6eb66197f2619377ce8ea373a0ce6aa07588c7a8180da12b1b65d785c1\n"
    "size 101892713\n"
)


def _write(path, data: bytes) -> str:
    path.write_bytes(data)
    return str(path)


class TestLfsPointer:
    def test_detects_pointer(self, tmp_path):
        path = _write(tmp_path / "rf_model.pkl", LFS_POINTER.encode())
        assert setup.is_lfs_pointer(path) is True

    def test_detects_pointer_with_leading_blank_line(self, tmp_path):
        path = _write(tmp_path / "rf_model.pkl", b"\n" + LFS_POINTER.encode())
        assert setup.is_lfs_pointer(path) is True

    def test_real_binary_is_not_a_pointer(self, tmp_path):
        path = _write(tmp_path / "rf_model.pkl", b"\x80\x04\x95\x00\x00\x00\x00")
        assert setup.is_lfs_pointer(path) is False

    def test_missing_file_is_not_a_pointer(self, tmp_path):
        assert setup.is_lfs_pointer(str(tmp_path / "nope.pkl")) is False


class TestCheckModel:
    def test_missing_model_fails(self, tmp_path):
        status, detail = setup.check_model(str(tmp_path / "rf_model.pkl"))
        assert status == "fail"
        assert "missing" in detail

    def test_pointer_fails_with_lfs_hint(self, tmp_path):
        path = _write(tmp_path / "rf_model.pkl", LFS_POINTER.encode())
        status, detail = setup.check_model(path)
        assert status == "fail"
        assert "git lfs pull" in detail

    def test_truncated_model_fails(self, tmp_path):
        path = _write(tmp_path / "rf_model.pkl", b"\x80\x04" + b"\x00" * 100)
        status, detail = setup.check_model(path)
        assert status == "fail"
        assert "small" in detail

    def test_realistic_model_passes(self, tmp_path, monkeypatch):
        path = _write(tmp_path / "rf_model.pkl", b"\x80\x04" + b"\x00" * (2 * 1024 * 1024))
        status, detail = setup.check_model(path)
        assert status == "ok"
        assert "not an LFS pointer" in detail

    def test_non_pickle_warns(self, tmp_path):
        path = _write(tmp_path / "rf_model.pkl", b"not a pickle" + b"\x00" * (2 * 1024 * 1024))
        status, detail = setup.check_model(path)
        assert status == "warn"
        assert "pickle" in detail


class TestCheckReferences:
    def test_missing_directory_warns(self, tmp_path):
        status, detail = setup.check_references(str(tmp_path / "reference"))
        assert status == "warn"
        assert "--build-reference" in detail

    def test_empty_pngs_are_not_counted(self, tmp_path):
        (tmp_path / "github.png").write_bytes(b"")
        status, _ = setup.check_references(str(tmp_path))
        assert status == "warn"

    def test_fewer_than_expected_is_still_ok(self, tmp_path, monkeypatch):
        # Some brands are auth-walled and not capturable; a partial set is normal.
        monkeypatch.setattr(setup, "expected_brand_count", lambda: 30)
        for index in range(12):
            (tmp_path / f"brand{index}.png").write_bytes(b"\x89PNG")
        status, detail = setup.check_references(str(tmp_path))
        assert status == "ok"
        assert "12 screenshots" in detail

    def test_near_empty_database_warns(self, tmp_path, monkeypatch):
        monkeypatch.setattr(setup, "expected_brand_count", lambda: 30)
        (tmp_path / "github.png").write_bytes(b"\x89PNG")
        status, detail = setup.check_references(str(tmp_path))
        assert status == "warn"
        assert "weak" in detail

    def test_full_database_passes(self, tmp_path, monkeypatch):
        monkeypatch.setattr(setup, "expected_brand_count", lambda: 2)
        (tmp_path / "github.png").write_bytes(b"\x89PNG")
        (tmp_path / "apple.png").write_bytes(b"\x89PNG")
        (tmp_path / "notes.txt").write_text("ignored")
        status, detail = setup.check_references(str(tmp_path))
        assert status == "ok"
        assert "2 screenshots" in detail


class TestCheckPython:
    def test_current_interpreter_is_accepted(self):
        status, _ = setup.check_python()
        assert status == "ok"


class TestMain:
    def test_strict_fails_on_warnings(self, tmp_path, monkeypatch):
        monkeypatch.setattr(setup, "check_model", lambda: ("ok", "stub"))
        monkeypatch.setattr(setup, "check_feature_names", lambda: ("ok", "stub"))
        monkeypatch.setattr(setup, "git_lfs_version", lambda: "git-lfs/3.3.0")
        monkeypatch.setattr(setup, "find_chrome", lambda: "chrome")
        monkeypatch.setattr(setup, "check_references", lambda: ("warn", "stub"))
        monkeypatch.setattr(setup, "check_frontend", lambda: ("warn", "stub"))

        assert setup.main([]) == 0
        assert setup.main(["--strict"]) == 1

    def test_failure_exit_code(self, monkeypatch):
        monkeypatch.setattr(setup, "check_model", lambda: ("fail", "pointer"))
        monkeypatch.setattr(setup, "check_feature_names", lambda: ("ok", "stub"))
        monkeypatch.setattr(setup, "git_lfs_version", lambda: "git-lfs/3.3.0")
        monkeypatch.setattr(setup, "find_chrome", lambda: "chrome")
        monkeypatch.setattr(setup, "check_references", lambda: ("ok", "stub"))
        monkeypatch.setattr(setup, "check_frontend", lambda: ("ok", "stub"))

        assert setup.main([]) == 1
