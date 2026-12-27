"""The etckeeper role with the real package on supported Ubuntu (#777, ADR-0077)."""

from __future__ import annotations

import json
from typing import Any

import pytest
import yaml
from test_ssh_hardening_docker import ROOT, docker, ssh_target

__all__ = ["ssh_target"]
pytestmark = pytest.mark.docker

COMMON_BASE = ROOT / "services/platform/infrastructure/ansible/playbooks/common_base.yml"
CHOOSE = "Choose this run's etckeeper id"
BEFORE = "Record configuration changes made before this run"
AFTER = "Record this run's configuration changes"
INCLUDE = "Keep /etc under version control"
PEM = "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n"
CERT = "-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----\n"
SECRETS = (
    "/etc/ssl/virtualmin/1/ssl.key",
    "/etc/ssl/virtualmin/1/ssl.everything",
    "/etc/webmin/miniserv.pem",
    "/etc/praho/keys/crowdsec",
)


def sh(container: str, script: str, *, check: bool = True) -> str:
    result = docker("exec", container, "sh", "-c", script, check=False)
    if check:
        assert result.returncode == 0, result.stdout[-3000:] + result.stderr[-3000:]
    return result.stdout


def common_base_task(name: str) -> dict[str, Any]:
    tasks = yaml.safe_load(COMMON_BASE.read_text())[0]["tasks"]
    matches = [task for task in tasks if task.get("name") == name]
    assert len(matches) == 1, name
    return matches[0]


def play(container: str, tasks: list[dict[str, Any]], run_id: str, *, check_mode: bool = False):
    playbook = [{"hosts": "localhost", "connection": "local", "gather_facts": False, "tasks": tasks}]
    docker("exec", "-i", container, "tee", "/work/etckeeper-test.yml", input_text=yaml.safe_dump(playbook))
    docker("exec", "-i", container, "tee", "/work/etckeeper-vars.json", input_text=json.dumps({"praho_run_id": run_id}))
    return docker(
        "exec",
        "-w",
        "/work",
        container,
        "/opt/controller/bin/ansible-playbook",
        "-i",
        "localhost,",
        "-e",
        "@/work/etckeeper-vars.json",
        *(["--check"] if check_mode else []),
        "etckeeper-test.yml",
        check=False,
    )


def prepare(container: str) -> None:
    sh(container, "apt-get update -qq")
    sh(
        container,
        "mkdir -p /etc/ssl/virtualmin/1 /etc/webmin /etc/praho/keys"
        f" && printf '%s' '{PEM}' | tee {' '.join(SECRETS)} >/dev/null"
        f" && printf '%s' '{CERT}' > /etc/ssl/virtualmin/1/ssl.combined",
    )


def role(bracket: str = "") -> list[dict[str, Any]]:
    task: dict[str, Any] = {"ansible.builtin.include_role": {"name": "etckeeper"}}
    if bracket:
        task["vars"] = {"etckeeper_bracket_playbook": bracket}
    return [task]


def history(container: str) -> list[str]:
    return sh(container, "git -C /etc log --all -m --name-only --format=").split()


def subjects(container: str) -> list[str]:
    return sh(container, "git -C /etc log --format=%s").splitlines()


def keys_stay_out_for_every_writer(container: str) -> None:
    # Any writer (here etckeeper itself, as the apt hook and the daily timer call it) keeps an unlisted key out and
    # commits the rest: failing the commit would fail apt and every PRAHO operation over one stray key.
    sh(container, f"printf '%s' '{PEM}' > /etc/unlisted.pem && echo kept > /etc/unlisted.conf")
    kept_out = docker("exec", container, "etckeeper", "commit", "unlisted", check=False)
    assert kept_out.returncode == 0, kept_out.stderr
    assert "kept unlisted.pem out of /etc history" in kept_out.stderr
    assert "unlisted.conf" in sh(container, "git -C /etc ls-files")
    assert "unlisted.pem" not in history(container)
    assert "unlisted.pem" not in sh(container, "git -C /etc status --porcelain")
    assert "/unlisted.pem" in sh(container, "cat /etc/.git/info/exclude").splitlines()
    assert "unlisted.pem" in sh(container, "cat /var/lib/praho-etckeeper/refused-keys")

    # A hand-run git commit goes through the repository's pre-commit hook, which runs the same guard.
    sh(container, f"printf '%s' '{PEM}' > /etc/direct.pem && git -C /etc add -f direct.pem")
    direct = docker(
        "exec", container, "git", "-C", "/etc", "-c", "user.name=root", "-c", "user.email=root@node.test",
        "commit", "-m", "direct", check=False,
    )
    assert "kept direct.pem out of /etc history" in direct.stderr
    assert "direct.pem" not in history(container)

    # apt's own pre/post commits keep a stray key out and apt succeeds.
    sh(container, f"printf '%s' '{PEM}' > /etc/stray.pem")
    apt = docker(
        "exec", "-e", "DEBIAN_FRONTEND=noninteractive", container, "apt-get", "install", "--reinstall", "-y", "-qq",
        "quota", check=False,
    )
    assert apt.returncode == 0, apt.stdout[-3000:] + apt.stderr[-3000:]
    assert "stray.pem" not in history(container)
    assert "stray.pem" in sh(container, "cat /var/lib/praho-etckeeper/refused-keys")

    # A tracked certificate bundle that gains a key leaves the index; its history keeps only the key-free version.
    sh(container, f"printf '%s' '{CERT}' > /etc/bundle.pem && etckeeper commit 'bundle' >/dev/null")
    assert "bundle.pem" in sh(container, "git -C /etc ls-files")
    sh(container, f"printf '%s' '{PEM}' >> /etc/bundle.pem")
    gained = docker("exec", container, "etckeeper", "commit", "bundle gains a key", check=False)
    assert gained.returncode == 0, gained.stderr
    assert "bundle.pem" not in sh(container, "git -C /etc ls-files")
    assert "bundle.pem" not in sh(container, "git -C /etc status --porcelain")
    assert "-----BEGIN PRIVATE KEY-----" not in sh(container, "git -C /etc log --all -p")


def test_the_role_keeps_every_private_key_out_and_converges(ssh_target: str) -> None:
    container = ssh_target
    prepare(container)
    first = play(container, role(), "r1")
    assert first.returncode == 0, first.stdout[-6000:]
    paths = history(container)
    for secret in (*SECRETS, "/etc/ssh/ssh_host_ed25519_key", "/etc/ssh/ssh_host_rsa_key"):
        assert secret.removeprefix("/etc/") not in paths, secret
    assert "ssl/virtualmin/1/ssl.combined" in paths
    assert "ssh/ssh_host_ed25519_key.pub" in paths
    assert sh(container, "find /etc/.git /etc/.etckeeper -perm /077") == ""
    assert sh(container, "git -C /etc status --porcelain") == ""
    assert subjects(container)[0] == "praho: etckeeper-role r1"
    assert sh(container, "systemctl is-enabled etckeeper.timer").strip() == "enabled"

    commits = len(subjects(container))
    second = play(container, role(), "r2")
    assert second.returncode == 0, second.stdout[-6000:]
    assert len(subjects(container)) == commits
    assert sh(container, "git -C /etc status --porcelain") == ""

    keys_stay_out_for_every_writer(container)
    commits = len(subjects(container))

    # A change to mode alone is recorded, and a run's boundaries reach the journal with the real package.
    sh(container, "chmod 600 /etc/hostname")
    before = sh(container, "/usr/local/sbin/praho-etckeeper-commit before virtualmin_quota.yml r3")
    assert before.startswith("praho-etckeeper: committed before")
    assert "refused-keys=" in before
    sh(container, "echo quota > /etc/praho-quota-test")
    after = sh(container, "/usr/local/sbin/praho-etckeeper-commit after virtualmin_quota.yml r3")
    assert after.startswith("praho-etckeeper: committed after")
    assert subjects(container)[:2] == ["praho: virtualmin_quota.yml r3", "praho: before virtualmin_quota.yml r3"]
    assert sh(container, "git -C /etc show --name-only --format= HEAD~1").split() == [".etckeeper"]
    assert sh(container, "find /etc/.git /etc/.etckeeper -perm /077") == ""
    journal = sh(container, "cat /var/lib/praho-etckeeper/journal").splitlines()
    assert [line.split()[1:4] for line in journal[-2:]] == [
        ["before", "virtualmin_quota.yml", "r3"],
        ["after", "virtualmin_quota.yml", "r3"],
    ]

    # Check mode (the #771 drift runs) never commits: neither the brackets nor the installed role.
    sh(container, "echo check-mode > /etc/praho-check-mode-test")
    commits = len(subjects(container))
    brackets = play(container, [common_base_task(CHOOSE), common_base_task(BEFORE), common_base_task(AFTER)], "r4", check_mode=True)
    assert brackets.returncode == 0, brackets.stdout[-6000:]
    installed = play(container, role(), "r5", check_mode=True)
    assert installed.returncode == 0, installed.stdout[-6000:]
    assert len(subjects(container)) == commits
    assert "praho-check-mode-test" in sh(container, "git -C /etc status --porcelain")


def test_the_first_deploy_closes_the_run_that_installs_etckeeper(ssh_target: str) -> None:
    container = ssh_target
    prepare(container)
    include = common_base_task(INCLUDE)
    tasks = [common_base_task(CHOOSE), common_base_task(BEFORE), include, common_base_task(AFTER)]
    assert include["ansible.builtin.include_role"]["name"] == "etckeeper"
    first = play(container, tasks, "first")
    assert first.returncode == 0, first.stdout[-6000:]
    assert subjects(container)[:2] == [
        "praho: common_base.yml first (before etckeeper existed)",
        "Initial commit",
    ]
    assert sh(container, "ls /var/lib/praho-etckeeper/runs") == ""
    assert sh(container, "git -C /etc status --porcelain") == ""

    commits = len(subjects(container))
    second = play(container, tasks, "second")
    assert second.returncode == 0, second.stdout[-6000:]
    assert len(subjects(container)) == commits


def test_an_existing_history_holding_a_key_is_refused(ssh_target: str) -> None:
    container = ssh_target
    prepare(container)
    sh(container, "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq git etckeeper >/dev/null")
    assert "ssl/virtualmin/1/ssl.key" in history(container)
    refused = play(container, role(), "r1")
    assert refused.returncode != 0
    assert "secret paths are in the /etc history or index" in refused.stdout


def test_check_mode_on_a_fresh_host_changes_nothing(ssh_target: str) -> None:
    container = ssh_target
    prepare(container)
    checked = play(container, role(), "r1", check_mode=True)
    assert checked.returncode == 0, checked.stdout[-6000:]
    assert sh(container, "test -e /etc/.git && echo present || echo absent").strip() == "absent"
    assert docker("exec", container, "dpkg", "-s", "etckeeper", check=False).returncode != 0


def test_adoption_untracks_webmin_churn_an_older_install_tracked(ssh_target: str) -> None:
    container = ssh_target
    sh(container, "apt-get update -qq")
    sh(container, "mkdir -p /etc/webmin/virtual-server/domains && echo 4242 > /etc/webmin/virtual-server/domains/1.lock")
    # An older install that kept the SSH host keys out but tracked Webmin's lock files.
    sh(container, "printf 'ssh/ssh_host_*_key\\n' > /etc/.gitignore")
    sh(container, "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq git etckeeper >/dev/null")
    assert "webmin/virtual-server/domains/1.lock" in history(container)
    adopted = play(container, role(), "r1")
    assert adopted.returncode == 0, adopted.stdout[-6000:]
    assert "webmin/virtual-server/domains/1.lock" not in sh(container, "git -C /etc ls-files")
    assert sh(container, "git -C /etc status --porcelain") == ""


def test_a_fresh_install_never_tracks_webmin_churn(ssh_target: str) -> None:
    container = ssh_target
    prepare(container)
    sh(container, "mkdir -p /etc/webmin/virtual-server/domains && echo 4242 > /etc/webmin/virtual-server/domains/1.lock")
    installed = play(container, role(), "r1")
    assert installed.returncode == 0, installed.stdout[-6000:]
    assert "webmin/virtual-server/domains/1.lock" not in history(container)


def test_the_fast_helper_tests_hold_on_ubuntu_with_the_real_tools_installed(ssh_target: str) -> None:
    """With a real etckeeper and systemctl on PATH, the fakes still win through the helper's test-only seam."""
    container = ssh_target
    prepare(container)
    assert play(container, role(), "r1").returncode == 0
    sh(container, "mkdir -p /work/repo/tests/deploy /work/repo/deploy")
    docker("cp", str(ROOT / "deploy/ansible"), f"{container}:/work/repo/deploy/ansible")
    for name in ("test_etckeeper_role.py", "etckeeper_1_18_23_gitignore_section.txt"):
        docker("cp", str(ROOT / "tests/deploy" / name), f"{container}:/work/repo/tests/deploy/{name}")
    playbooks = "services/platform/infrastructure/ansible/playbooks"
    sh(container, f"mkdir -p /work/repo/{playbooks}/files")
    for name in ("virtualmin_quota.yml", "files/praho-etckeeper-explain.py"):
        docker("cp", str(ROOT / playbooks / name), f"{container}:/work/repo/{playbooks}/{name}")
    sh(container, "/opt/controller/bin/pip install -q 'pytest==9.0.2'")
    result = docker(
        "exec", "-w", "/work/repo", container, "/opt/controller/bin/python", "-m", "pytest", "-q", "-p",
        "no:cacheprovider", "-c", "/dev/null", "tests/deploy/test_etckeeper_role.py", check=False,
    )
    assert result.returncode == 0, result.stdout[-6000:]
    assert " failed" not in result.stdout


def explain(container: str, *arguments: str) -> dict[str, Any]:
    """The shipped drift explainer (ADR-0077 §6), run against the real history with the controller's interpreter."""
    output = sh(container, "/opt/controller/bin/python /work/praho-etckeeper-explain.py explain " + " ".join(arguments))
    return json.loads(output)


def test_the_explainer_names_a_bracketed_runs_commits_and_its_journal_boundary(ssh_target: str) -> None:
    """A file edited outside a run and put back by the next run is listed under both of that run's commits."""
    container = ssh_target
    prepare(container)
    assert play(container, role(), "r1").returncode == 0
    explainer = ROOT / "services/platform/infrastructure/ansible/playbooks/files/praho-etckeeper-explain.py"
    docker("cp", str(explainer), f"{container}:/work/praho-etckeeper-explain.py")
    helper = "/usr/local/sbin/praho-etckeeper-commit --explicit"
    probe = "praho-explain-probe.conf"
    sh(container, f"echo guard > /etc/{probe}")
    sh(container, f"{helper} before virtualmin_harden.yml run1 && {helper} after virtualmin_harden.yml run1")
    clean = sh(container, "git -C /etc rev-parse HEAD").strip()
    # A hand edit, recorded by the next run's before-step, and put back by that run.
    sh(container, f"echo '# local edit' >> /etc/{probe}")
    sh(container, f"{helper} before virtualmin_harden.yml run2")
    sh(container, f"echo guard > /etc/{probe}")
    sh(container, f"{helper} after virtualmin_harden.yml run2")
    status = sh(container, "git -C /etc status --porcelain")

    since = explain(container, f"--since-head={clean}", f"--expect-head={sh(container, 'git -C /etc rev-parse HEAD').strip()}")
    assert since["stable"] is True and since["boundary"]["kind"] == "review", since
    entry = next(file for file in since["files"] if file["path"] == probe)
    assert [commit["subject"] for commit in entry["commits"]] == [
        "praho: virtualmin_harden.yml run2",
        "praho: before virtualmin_harden.yml run2",
    ], entry
    assert ".etckeeper" not in [file["path"] for file in since["files"]]
    # With the journal, run2's own commit is left out: only the before-step that captured the hand edit remains.
    measured = explain(container, f"--since-head={clean}", "--journal-playbook virtualmin_harden.yml")
    assert measured["boundary"]["kind"] == "review", measured
    entry = next(file for file in measured["files"] if file["path"] == probe)
    assert [commit["subject"] for commit in entry["commits"]] == ["praho: before virtualmin_harden.yml run2"], entry

    # The journal's last completed run is the boundary when no clean observation is known.
    run2 = sh(container, "git -C /etc rev-parse HEAD").strip()
    sh(container, f"echo '# after the run' >> /etc/{probe}")
    journal = explain(container, "--journal-playbook virtualmin_harden.yml")
    assert journal["boundary"] == {**journal["boundary"], "kind": "journal", "head": run2, "approximate": True}, journal
    assert [(file["path"], file["uncommitted"], file["commits"]) for file in journal["files"]] == [(probe, True, [])]
    # Read-only: the explainer changed neither the index nor the working tree's status.
    sh(container, f"echo guard > /etc/{probe}")
    assert sh(container, "git -C /etc status --porcelain") == status
    assert sh(container, "test -e /etc/.git/index.lock && echo held || true").strip() == ""


DISPATCHER = ROOT / "services/platform/infrastructure/ansible/playbooks/files/praho-usage-hook"


def hook(container: str, action: str, domain: str) -> None:
    """Virtualmin's post-change call: the shipped dispatcher with the hook's environment, as made_changes() runs it."""
    ran = docker(
        "exec", "-e", f"VIRTUALSERVER_ACTION={action}", "-e", f"VIRTUALSERVER_DOM={domain}", container,
        "/bin/sh", "-c", "(/usr/local/libexec/praho-usage-hook) 2>&1 </dev/null", check=False,
    )
    assert ran.returncode == 0, ran.stdout + ran.stderr


def settled(container: str, count: int) -> list[str]:
    """Waits until the unit has recorded `count` panel events and its queue is empty; returns their journal lines."""
    queue = "/var/lib/praho-etckeeper/panel"
    script = (
        "for i in $(seq 1 60); do"
        f" if [ \"$(grep -c ' panel virtualmin ' /var/lib/praho-etckeeper/panel-journal 2>/dev/null)\" -ge {count} ]"
        f" && [ -z \"$(find {queue}/pending {queue}/processing -mindepth 1)\" ]"
        " && [ \"$(systemctl is-active praho-etckeeper-panel.service)\" = inactive ]; then exit 0; fi; sleep 1; done;"
        f" echo unsettled; find {queue} -mindepth 1; cat /var/lib/praho-etckeeper/panel-journal;"
        " systemctl status praho-etckeeper-panel.service --no-pager; exit 1"
    )
    sh(container, script)
    return sh(container, "cat /var/lib/praho-etckeeper/panel-journal").splitlines()


def test_a_virtualmin_hook_becomes_one_commit_through_the_installed_units(ssh_target: str) -> None:
    container = ssh_target
    prepare(container)
    assert play(container, role(), "r1").returncode == 0
    for unit in ("praho-etckeeper-panel.path", "praho-etckeeper-panel.timer"):
        assert sh(container, f"systemctl is-enabled {unit}").strip() == "enabled", unit
        assert sh(container, f"systemctl is-active {unit}").strip() == "active", unit
    sh(container, "mkdir -p /usr/local/libexec")
    docker("cp", str(DISPATCHER), f"{container}:/usr/local/libexec/praho-usage-hook")
    sh(container, "chmod 0700 /usr/local/libexec/praho-usage-hook")

    # One change, one hook: the path unit wakes the runner, which records it under the hook's name.
    sh(container, "echo 'written by Virtualmin' > /etc/praho-panel-probe.conf")
    hook(container, "CREATE_DOMAIN", "example.com")
    [line] = settled(container, 1)
    assert line.endswith("result=committed"), line
    subject = subjects(container)[0]
    assert subject.startswith("virtualmin: after create-domain example.com (every /etc change since "), subject
    assert "praho-panel-probe.conf" in sh(container, "git -C /etc show --name-only --format= HEAD").split()
    assert sh(container, "git -C /etc status --porcelain") == ""

    # A PRAHO run in progress holds the recording back, so the run's half-applied changes are never labelled as
    # Virtualmin's. The deferred claim is recorded once the run has closed.
    sh(container, "/usr/local/sbin/praho-etckeeper-commit --explicit before virtualmin_harden.yml open1")
    sh(container, "echo 'run change' >> /etc/praho-panel-probe.conf")
    hook(container, "MODIFY_DOMAIN", "example.com")
    lines = settled(container, 2)
    assert lines[-1].endswith("result=deferred"), lines[-1]
    assert subjects(container)[0] == subject
    sh(container, "/usr/local/sbin/praho-etckeeper-commit --explicit after virtualmin_harden.yml open1")
    assert subjects(container)[0] == "praho: virtualmin_harden.yml open1"
    sh(container, "echo 'written by Virtualmin' > /etc/praho-panel-late.conf")
    # The timer queues a deferred claim again after five minutes: age the claim instead of waiting.
    sh(container, "touch -d '10 minutes ago' /var/lib/praho-etckeeper/panel/deferred/*")
    sh(container, "systemctl start praho-etckeeper-panel.service")
    lines = settled(container, 3)
    assert lines[-1].endswith("result=committed"), lines[-1]
    changed = sh(container, "git -C /etc show --name-only --format= HEAD").split()
    assert "praho-panel-late.conf" in changed and "praho-panel-probe.conf" not in changed, changed

    # A burst of separate hooks never trips a start limit: every one is recorded, oldest first, and the unit is not
    # left failed.
    for number in range(1, 9):
        sh(container, f"echo {number} > /etc/praho-burst-{number}.conf")
        hook(container, "CREATE_DOMAIN", f"burst{number}.example")
    lines = settled(container, 11)
    assert len(lines) == 11
    assert all(line.split("result=")[1] in {"committed", "clean"} for line in lines[-8:]), lines
    assert sh(container, "systemctl is-failed praho-etckeeper-panel.service", check=False).strip() != "failed"
    assert sh(container, "git -C /etc status --porcelain") == ""
    queue = "/var/lib/praho-etckeeper/panel"
    assert sh(container, f"find {queue}/pending {queue}/processing {queue}/deferred {queue}/failed -mindepth 1") == ""

    # The operator's previous hook runs before the change is queued: a hook that writes in two steps lands whole in
    # the panel commit, never split across two labels.
    sh(container, "mkdir -p /var/lib/praho/usage")
    sh(
        container,
        "printf '%s' 'echo one > /etc/praho-two-step.conf; sleep 3; echo two >> /etc/praho-two-step.conf'"
        " > /var/lib/praho/usage/previous-hook",
    )
    hook(container, "MODIFY_DOMAIN", "two-step.example")
    settled(container, 12)
    assert subjects(container)[0].startswith("virtualmin: after modify-domain two-step.example "), subjects(container)[:2]
    assert sh(container, "git -C /etc show HEAD:praho-two-step.conf") == "one\ntwo\n"
    assert sh(container, "git -C /etc status --porcelain") == ""
    assert sh(container, "find /var/lib/praho-etckeeper/panel -perm /077") == ""
