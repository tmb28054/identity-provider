"""Tests for the deploy script's off-host audit chain key backup."""
from __future__ import annotations

import importlib.util
import stat
import subprocess
from pathlib import Path
from unittest import mock

import pytest

_SPEC = importlib.util.spec_from_file_location(
    "deploy_script", Path(__file__).parent.parent / "scripts" / "deploy.py"
)
deploy = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(deploy)


def _done(stdout: str = "", rc: int = 0) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=[], returncode=rc, stdout=stdout, stderr="")


@pytest.fixture
def local_key(tmp_path):
    return str(tmp_path / "dot-idp" / "audit_chain.key")


def test_saves_remote_key_locally_with_private_mode(local_key):
    with mock.patch.object(deploy, "run", return_value=_done("abc123\n")):
        assert deploy.sync_audit_chain_key(local_key) == "saved"
    assert Path(local_key).read_text().strip() == "abc123"
    assert stat.S_IMODE(Path(local_key).stat().st_mode) == 0o600
    assert stat.S_IMODE(Path(local_key).parent.stat().st_mode) == 0o700


def test_in_sync(local_key):
    deploy._write_local_key(local_key, "abc123")
    with mock.patch.object(deploy, "run", return_value=_done("abc123\n")):
        assert deploy.sync_audit_chain_key(local_key) == "in-sync"


def test_mismatch_changes_nothing(local_key):
    deploy._write_local_key(local_key, "abc123")
    with mock.patch.object(deploy, "run", return_value=_done("zzz\n")) as run, \
            mock.patch.object(deploy, "ssh") as ssh:
        assert deploy.sync_audit_chain_key(local_key) == "mismatch"
    assert run.call_count == 1
    ssh.assert_not_called()
    assert Path(local_key).read_text().strip() == "abc123"


def test_restores_missing_remote_key(local_key):
    deploy._write_local_key(local_key, "abc123")
    pushed = {}

    def fake_run(cmd, **_kw):
        if cmd[0] == "scp":
            pushed["text"] = Path(cmd[2]).read_text()
            pushed["dest"] = cmd[3]
        return _done("")

    with mock.patch.object(deploy, "run", side_effect=fake_run), \
            mock.patch.object(deploy, "ssh") as ssh:
        assert deploy.sync_audit_chain_key(local_key) == "restored"
    assert pushed["text"].strip() == "abc123"
    assert pushed["dest"].endswith(":" + deploy.REMOTE_CHAIN_KEY)
    assert "chmod 600" in ssh.call_args[0][0]


def test_none_and_error(local_key):
    with mock.patch.object(deploy, "run", return_value=_done("")):
        assert deploy.sync_audit_chain_key(local_key) == "none"
    with mock.patch.object(deploy, "run", return_value=_done("", rc=255)):
        assert deploy.sync_audit_chain_key(local_key) == "error"
