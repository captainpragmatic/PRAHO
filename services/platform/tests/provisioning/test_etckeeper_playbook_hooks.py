"""Every mutating node playbook brackets its run with etckeeper commits; read-only ones never commit (#777, ADR-0077).

The before-commit sits directly after the playbook's last preflight refusal, so a refused run records nothing; the
after-commit is the play's last task, or the last task of the playbook's existing always section.
"""

from __future__ import annotations

from typing import Any

from django.test import SimpleTestCase

from apps.infrastructure.ansible_service import AnsibleService
from tests.provisioning.test_virtualmin_transfer_playbooks import PLAYBOOKS, load

READ_ONLY = frozenset(
    {
        "virtualmin_usage_read.yml",
        "virtualmin_security_read.yml",
        "virtualmin_hosting_read.yml",
        # A component target's read-only tenant check: no converge, no lock, nothing under /etc (ADR-0078 section 5).
        "virtualmin_tenant_check.yml",
    }
)
BEFORE = "Record configuration changes made before this run"
CHOOSE = "Choose this run's etckeeper id"
RUN_ID = (
    "{{ praho_run_id | default('cli-' ~ lookup('ansible.builtin.password', "
    "'/dev/null length=16 chars=ascii_lowercase,digits')) }}"
)
AFTER = "Record this run's configuration changes"
HELPER = "/usr/local/sbin/praho-etckeeper-commit"
# The read-only drift explainer (#777) is shipped with the run; it never records and never runs from the node.
EXPLAINER = "files/praho-etckeeper-explain.py"
FIRST = "first task"
BLOCK = "first in the existing block, last in its always"
ROLES = "pre_tasks/post_tasks around the shared role"

# The task the before-commit follows: the playbook's last preflight refusal.
ANCHORS: dict[str, str] = {
    "virtualmin.yml": "Require the exact reviewed firewall purge before patching",
    "virtualmin_harden.yml": "Require an approved conversion or a newly generated node",
    "blesta.yml": "Require the reviewed ionCube loader checksum",
    "virtualmin_backup_fetch.yml": "Check archive and local spool budget",
    "virtualmin_migrate_fetch.yml": "Check archive and local spool budget",
    "virtualmin_remote_cleanup.yml": "Refuse while a backup writer may hold the archive",
    "virtualmin_account_name_link.yml": "Validate single-host link inputs",
    "virtualmin_account_name_neutral.yml": "Validate the single-host account-name policy request",
    "virtualmin_backup_push.yml": "Validate single-host backup inputs",
    "virtualmin_bridge.yml": "Validate single-host bridge inputs",
    "virtualmin_chain_backup.yml": "Validate chain step inputs",
    "virtualmin_hosting_policy.yml": "Validate fixed admitted hosting action",
    "virtualmin_hosting_prepare.yml": "Validate fixed preparation action",
    "virtualmin_migrate_push.yml": "Validate single-host migration inputs",
    "virtualmin_pair_restore.yml": "Validate pair restore inputs",
    "virtualmin_quota.yml": "Validate fixed quota action",
    "virtualmin_recovery.yml": "Require a single recovery target",
    "virtualmin_security_enroll.yml": "Require explicit reviewed enrollment inputs",
    "virtualmin_tenant_verify.yml": "Validate the fixed verify request",
    "virtualmin_write_barrier.yml": "Validate write barrier inputs",
    "common_base.yml": FIRST,
    "blesta_backup.yml": FIRST,
    "blesta_harden.yml": FIRST,
    "virtualmin_backup.yml": FIRST,
    "virtualmin_usage.yml": FIRST,
    "virtualmin_component.yml": BLOCK,
    "virtualmin_component_bridge.yml": BLOCK,
    "virtualmin_database_hold.yml": BLOCK,
    "virtualmin_install_account_cert.yml": BLOCK,
    "ssh-hardening.yml": ROLES,
    "virtualmin_firewall.yml": ROLES,
}


# The installed-panel playbook contract keeps the enrollment's fingerprint receipt as its last task; the after-commit
# goes right before it. Only that debug receipt may follow the after-commit.
RECEIPT_LAST = {"virtualmin_security_enroll.yml"}


def closing(playbook: str, tasks: list[dict[str, Any]]) -> str | None:
    if playbook in RECEIPT_LAST:
        assert set(tasks[-1]) <= {"name", "ansible.builtin.debug"}, playbook
        return tasks[-2].get("name")
    return tasks[-1].get("name")


def records_etc(text: str) -> bool:
    """Whether a playbook names a PRAHO etckeeper program other than the shipped read-only explainer."""
    return "praho-etckeeper" in text.replace(EXPLAINER, "")


def names(tasks: list[dict[str, Any]]) -> list[str | None]:
    return [task.get("name") for task in tasks]


def walk(tasks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    flat = []
    for task in tasks:
        flat.append(task)
        for section in ("block", "rescue", "always"):
            flat.extend(walk(task.get(section, [])))
    return flat


def every_task(playbook: str) -> list[dict[str, Any]]:
    play = load(playbook)[0]
    return walk([*play.get("pre_tasks", []), *play.get("tasks", []), *play.get("post_tasks", [])])


class PlaybookBracketTests(SimpleTestCase):
    def test_every_allowed_playbook_is_classified(self) -> None:
        mutating = AnsibleService.ALLOWED_PLAYBOOKS - READ_ONLY
        self.assertEqual(set(ANCHORS), mutating, "a new node playbook needs an etckeeper bracket (or to be read-only)")
        self.assertLessEqual(READ_ONLY, AnsibleService.ALLOWED_PLAYBOOKS)

    def test_the_before_commit_follows_the_preflight_and_the_after_commit_closes_the_play(self) -> None:
        for playbook, anchor in ANCHORS.items():
            with self.subTest(playbook=playbook):
                play = load(playbook)[0]
                tasks = play.get("tasks", [])
                if anchor == ROLES:
                    # A package-mutating play also pauses the apt timers after the before-commit and resumes them
                    # before the after-commit (ADR-0078).
                    self.assertEqual(names(play["pre_tasks"])[:2], [CHOOSE, BEFORE])
                    self.assertIn(names(play["pre_tasks"])[2:], ([], ["Pause the apt timers for this run"]))
                    self.assertEqual(names(play["post_tasks"])[-1], AFTER)
                    self.assertIn(names(play["post_tasks"])[:-1], ([], ["Resume the apt timers"]))
                    self.assertNotIn("tasks", play)
                elif anchor == BLOCK:
                    blocks = [task for task in tasks if "block" in task]
                    self.assertEqual(len(blocks), 1)
                    self.assertEqual(names(blocks[0]["block"][:2]), [CHOOSE, BEFORE])
                    self.assertEqual(blocks[0]["always"][-1]["name"], AFTER)
                    # Preflight validation stays outside, first.
                    self.assertIn("ansible.builtin.assert", tasks[0])
                elif anchor == FIRST:
                    self.assertEqual(names(tasks[:2]), [CHOOSE, BEFORE])
                    self.assertEqual(closing(playbook, tasks), AFTER)
                else:
                    position = names(tasks).index(anchor)
                    self.assertEqual(names(tasks[position + 1 : position + 3]), [CHOOSE, BEFORE])
                    self.assertEqual(closing(playbook, tasks), AFTER)
                hooks = [task for task in every_task(playbook) if task.get("name") in (BEFORE, AFTER)]
                self.assertEqual(names(hooks), [BEFORE, AFTER])

    def test_the_hooks_call_the_helper_by_argv_and_never_hide_a_failure(self) -> None:
        """No task-level failure suppression: the helper owns that decision. A before-step may fail the play (nothing
        has changed yet); an after-step never does, and journals, logs and prints its error instead (#777)."""
        for playbook in ANCHORS:
            for task in every_task(playbook):
                if task.get("name") not in (BEFORE, AFTER):
                    continue
                with self.subTest(playbook=playbook, task=task["name"]):
                    mode = "before" if task["name"] == BEFORE else "after"
                    command = task["ansible.builtin.command"]
                    # The id is a fact fixed once per run (a lazily evaluated generated id would differ between steps),
                    # with its provenance passed explicitly. A run resumed past the chooser has no fact: the argv
                    # still renders, and the helper handles the empty id.
                    self.assertEqual(
                        command["argv"],
                        [
                            HELPER,
                            "{{ '--generated' if praho_etckeeper_run_generated | default(false) | bool else '--explicit' }}",
                            mode,
                            playbook,
                            "{{ praho_etckeeper_run_id | default(praho_run_id | default('')) }}",
                        ],
                    )
                    # Absent until the etckeeper role installs it (first deploy, imported nodes): a no-op, not a failure.
                    self.assertEqual(command["removes"], HELPER)
                    self.assertEqual(task["register"], f"praho_etckeeper_{mode}")
                    self.assertIn("^praho-etckeeper: committed", task["changed_when"])
                    self.assertIn("| default('')", task["changed_when"])
                    for hidden in ("failed_when", "ignore_errors", "no_log", "when"):
                        self.assertNotIn(hidden, task)

    def test_the_run_id_is_chosen_once_per_run(self) -> None:
        for playbook in ANCHORS:
            with self.subTest(playbook=playbook):
                (choose,) = [task for task in every_task(playbook) if task.get("name") == CHOOSE]
                self.assertEqual(
                    choose["ansible.builtin.set_fact"],
                    {
                        "praho_etckeeper_run_id": RUN_ID,
                        "praho_etckeeper_run_generated": "{{ praho_run_id is not defined }}",
                    },
                )

    def test_read_only_playbooks_never_commit(self) -> None:
        for playbook in READ_ONLY:
            with self.subTest(playbook=playbook):
                self.assertFalse(records_etc((PLAYBOOKS / playbook).read_text()))
        # Only the security inspection reads the /etc history, and only through the shipped explainer.
        readers = {playbook for playbook in READ_ONLY if EXPLAINER in (PLAYBOOKS / playbook).read_text()}
        self.assertEqual(readers, {"virtualmin_security_read.yml"})

    def test_the_read_only_check_still_refuses_a_recorder_or_a_node_copy_beside_the_explainer(self) -> None:
        self.assertFalse(records_etc(f"cmd: {EXPLAINER} explain"))
        self.assertTrue(records_etc(f"cmd: {EXPLAINER} explain\nargv: [{HELPER}, after]"))
        self.assertTrue(records_etc("cmd: /usr/local/sbin/praho-etckeeper-explain explain"))

    def test_common_base_installs_etckeeper_inside_its_own_bracket(self) -> None:
        tasks = load("common_base.yml")[0]["tasks"]
        include = next(task for task in tasks if task.get("name") == "Keep /etc under version control")
        self.assertEqual(include["ansible.builtin.include_role"]["name"], "etckeeper")
        self.assertEqual(include["vars"]["etckeeper_bracket_playbook"], "common_base.yml")
        position = names(tasks).index("Keep /etc under version control")
        self.assertGreater(position, names(tasks).index("Install required packages"))
        self.assertLess(names(tasks).index(BEFORE), position)
        self.assertLess(position, names(tasks).index(AFTER))
