"""The native server-key check's own logic (#787): it parses the listener's key and names every disagreement."""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "server_key_notice_check_under_test", ROOT / "tests/virtualmin_lab/native/server_key_notice_check.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


check = _load()


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> dict[str, tuple[str, str]]:
    """Two ed25519 keys and an RSA key, each with ssh-keygen's own fingerprint."""
    if shutil.which("ssh-keygen") is None:
        pytest.fail("ssh-keygen is required to check the fingerprints against OpenSSH's own")
    found = {}
    for name, kind in (("a", "ed25519"), ("b", "ed25519"), ("rsa", "rsa")):
        path = tmp_path_factory.mktemp(name) / "key"
        subprocess.run(  # noqa: S603 -- fixed argv
            ["ssh-keygen", "-q", "-t", kind, "-N", "", "-f", str(path)],  # noqa: S607
            check=True,
            capture_output=True,
        )
        public = (path.with_suffix(".pub")).read_text().split()
        listed = subprocess.run(  # noqa: S603 -- fixed argv
            ["ssh-keygen", "-lf", str(path.with_suffix(".pub"))],  # noqa: S607
            check=True,
            capture_output=True,
            text=True,
        ).stdout.split()[1]
        found[name] = (f"{public[0]} {public[1]}", listed)
    return found


def test_the_listener_key_is_read_as_openssh_prints_it(keys: dict[str, tuple[str, str]]) -> None:
    (ed25519, expected), (rsa, _rsa_print) = keys["a"], keys["rsa"]
    output = f"# web1.example.test:2222 SSH-2.0-OpenSSH_9.6\n[web1.example.test]:2222 {rsa}\n[web1.example.test]:2222 {ed25519}\n"
    assert check.keyscan_fingerprint(output) == expected
    assert check.keyscan_fingerprint(f"[web1.example.test]:2222 {rsa}\n") == ""
    assert check.keyscan_fingerprint("") == ""
    with pytest.raises(ValueError, match="more than one"):
        check.keyscan_fingerprint(f"h {ed25519}\nh {keys['b'][0]}\n")


def test_it_passes_only_when_the_section_the_notice_its_email_and_the_listener_agree(
    keys: dict[str, tuple[str, str]],
) -> None:
    key, other = keys["a"][1], keys["b"][1]
    body = f"Your SFTP app shows {key}."
    assert check.judge(file_access=key, notice=key, email_body=body, listener=key) == []
    cases = {
        "notice": {"notice": other},
        "listener": {"listener": other},
        "email": {"email_body": "no fingerprint here"},
        "no enrolled key": {"file_access": ""},
        "no listener key": {"listener": ""},
    }
    for name, change in cases.items():
        facts = {"file_access": key, "notice": key, "email_body": body, "listener": key, **change}
        assert check.judge(**facts), name


def test_it_never_starts_django_before_the_run_is_bound(tmp_path: Path) -> None:
    manifest = tmp_path / "run.json"
    with pytest.raises(ValueError, match="does not exist yet"):
        check.require_existing_binding(manifest, "r1", "praho_native_x")
    marker = tmp_path / "r1.native-crypto.json"
    marker.write_text('{"database": "praho_native_other"}', encoding="utf-8")
    with pytest.raises(ValueError, match="not DB_NAME"):
        check.require_existing_binding(manifest, "r1", "praho_native_x")
    marker.write_text('{"database": "praho_native_x"}', encoding="utf-8")
    check.require_existing_binding(manifest, "r1", "praho_native_x")
    assert sorted(path.name for path in tmp_path.iterdir()) == ["r1.native-crypto.json"]  # nothing written


def test_the_command_refuses_an_unbound_run_before_writing_anything(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = tmp_path / "run.json"
    authority = type("Authority", (), {"path": manifest, "manifest": {"run": "r1"}})()
    locked = []
    fake_lab = type(sys)("apps.infrastructure.native_lab")
    fake_lab.native_authority = lambda path: authority
    fake_lab.native_run_lock = lambda value: locked.append(value) or (_ for _ in ()).throw(AssertionError("locked"))
    monkeypatch.setitem(sys.modules, "apps.infrastructure.native_lab", fake_lab)
    monkeypatch.setattr(sys, "argv", ["check", "check", "--manifest", str(manifest), "--domain", "example.test"])
    monkeypatch.setenv("DB_NAME", "praho_native_x")
    monkeypatch.delenv("NATIVE_VM_MANIFEST", raising=False)
    with pytest.raises(SystemExit) as stopped:
        check.main()
    assert stopped.value.code == 1
    assert locked == []  # the lock, which creates its file, was never taken
    assert list(tmp_path.iterdir()) == []
