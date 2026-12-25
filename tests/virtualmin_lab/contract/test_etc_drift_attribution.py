"""/etc drift attribution end to end on a lab node: the real playbooks, the shipped explainer, Platform's parser (#777).

Lab nodes never run common_base.yml, so they keep no etckeeper history. The fixture gives the node a plain git history
of /etc for the test, and removes only what it created: the explainer reads any git history the same way. The real
etckeeper package and the PRAHO run brackets are covered by tests/deploy/test_etckeeper_role_docker.py.
"""

from __future__ import annotations

import shlex
from collections.abc import Iterator
from contextlib import contextmanager

from apps.infrastructure.ansible_service import AnsibleService
from apps.provisioning.virtualmin_security import connection_identity, selected_profile
from apps.provisioning.virtualmin_security_attribution import parse_attribution
from apps.provisioning.virtualmin_security_tasks import (
    ATTRIBUTION_TIMEOUT_SECONDS,
    INSPECTION_TIMEOUT_SECONDS,
    attribution_request,
    tenant_policy_sha256,
)
from tests.virtualmin_lab.contract.harness import Lab
from tests.virtualmin_lab.contract.test_tenant_baseline import harden_check_mode
from tests.virtualmin_lab.contract.test_web_only_security import harden_webmin

GUARD = "apache2/conf-available/praho-home-symlinks.conf"
GIT = "git -C /etc -c user.name=lab -c user.email=lab@praho.test"


@contextmanager
def etc_history(lab: Lab) -> Iterator[None]:
    """A git history of /etc for the test's duration. An existing one is never touched."""
    existing = lab.exec("sh", "-c", "test -e /etc/.git && echo present || true").strip()
    assert existing == "", "the lab node already has an /etc history; this test only runs on one it creates"
    lab.exec("sh", "-c", f"{GIT} init -q && {GIT} add -A && {GIT} commit -q -m 'Initial commit'")
    try:
        yield
    finally:
        lab.exec("rm", "-rf", "/etc/.git")


@contextmanager
def edited(lab: Lab, path: str) -> Iterator[None]:
    original = lab.exec("cat", f"/etc/{path}")
    lab.exec("sh", "-c", f"echo '# local edit' >> /etc/{path}")
    try:
        yield
    finally:
        lab.exec("sh", "-c", f"printf '%s' {shlex.quote(original)} > /etc/{path}")


def inspect(lab: Lab, since: str = "") -> dict[str, object]:
    """One security inspection asking for attribution, as an Inspect on the Security page does."""
    result = AnsibleService().run_server_playbook(
        lab.server,
        "virtualmin_security_read.yml",
        {
            "security_identity": connection_identity(lab.server),
            "security_policy_version": selected_profile(lab.server),
            "security_tenant_policy_sha256": tenant_policy_sha256(),
            "security_attribution": True,
            "security_attribution_since": since,
        },
        timeout_seconds=INSPECTION_TIMEOUT_SECONDS + ATTRIBUTION_TIMEOUT_SECONDS,
    )
    assert result.is_ok(), "inspection transport failed"
    assert result.unwrap().success, result.unwrap().stdout[-3000:]
    attribution = parse_attribution(result.unwrap().stdout)
    assert attribution, result.unwrap().stdout[-3000:]
    return attribution


def test_a_lab_node_is_managed_and_is_asked_for_attribution(lab: Lab) -> None:
    assert attribution_request(lab.server) is not None


def test_without_history_the_inspection_and_the_dry_run_say_absent_and_change_nothing(lab: Lab) -> None:
    harden_webmin(lab)
    assert inspect(lab) == {"schema": 1, "absent": True}
    success, stats, stdout = harden_check_mode(lab)
    assert success and stats.get("changed") == 0, stats
    line = next(line for line in stdout.splitlines() if "Drift attribution:" in line)
    assert "no /etc history on this host (absent)" in line, line


def test_the_inspection_names_the_commits_since_the_clean_head_and_a_hand_edit(lab: Lab) -> None:
    harden_webmin(lab)
    with etc_history(lab):
        first = inspect(lab)
        assert first["stable"] is True and first["boundary"] == {**first["boundary"], "kind": "none"}, first
        clean = first["head_start"]
        assert isinstance(clean, str)
        # Webmin's transient lock files may come and go; the guard is untouched so far.
        assert GUARD not in [file["path"] for file in inspect(lab, clean)["files"]]
        with edited(lab, GUARD):
            lab.exec("sh", "-c", f"{GIT} commit -q -a -m 'manual: lab edit of the home guard'")
            lab.exec("sh", "-c", "echo '# uncommitted' >> /etc/praho-lab-attribution.conf")
            try:
                later = inspect(lab, clean)
            finally:
                lab.exec("rm", "-f", "/etc/praho-lab-attribution.conf")
        assert later["stable"] is True and later["boundary"] == {**later["boundary"], "kind": "review", "head": clean}
        files = {file["path"]: file for file in later["files"]}
        assert [commit["subject"] for commit in files[GUARD]["commits"]] == ["manual: lab edit of the home guard"]
        assert files["praho-lab-attribution.conf"]["uncommitted"] is True


def test_the_dry_run_prints_the_files_changed_and_still_changes_nothing(lab: Lab) -> None:
    harden_webmin(lab)
    with etc_history(lab), edited(lab, GUARD):
        success, _stats, stdout = harden_check_mode(lab)
        assert success, stdout[-3000:]
        line = next(line for line in stdout.splitlines() if "Drift attribution:" in line)
        assert f"{GUARD} (uncommitted" in line, line
        assert "no clean boundary" in line, line
        assert "# local edit" in lab.exec("cat", f"/etc/{GUARD}")
    harden_webmin(lab)
