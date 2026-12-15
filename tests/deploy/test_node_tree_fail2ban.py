"""The Platform node tree carries no dead fail2ban configuration; Blesta keeps its inline jail (#767).

Virtualmin nodes use CrowdSec (deploy/ansible/roles/crowdsec). The node-tree jail.local.j2 template, its
fail2ban_* group variables and the geerlingguy.fail2ban role entry were read by nothing:
blesta_harden.yml writes jail.local from inline content, and `ansible-galaxy collection install`
ignores the roles list.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
NODE_TREE = ROOT / "services/platform/infrastructure"
DEAD = re.compile(r"jail\.local\.j2|fail2ban_(?:enabled|bantime|maxretry|ignoreip)|geerlingguy\.fail2ban")


def test_the_node_tree_names_no_dead_fail2ban_configuration() -> None:
    offenders = [
        f"{path.relative_to(ROOT)}:{number}"
        for path in sorted(NODE_TREE.rglob("*"))
        if path.is_file() and path.suffix in {".yml", ".yaml", ".j2", ".md", ".py", ".cfg", ".txt"}
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1)
        if DEAD.search(line)
    ]
    assert offenders == []
    assert not (NODE_TREE / "ansible/playbooks/templates/jail.local.j2").exists()


def test_blesta_hardening_keeps_its_inline_fail2ban_jail() -> None:
    plays = yaml.safe_load((NODE_TREE / "ansible/playbooks/blesta_harden.yml").read_text(encoding="utf-8"))
    tasks = [task for play in plays for task in play.get("tasks", [])]
    installed = [task for task in tasks if task.get("ansible.builtin.apt", {}).get("name") == "fail2ban"]
    configured = [
        task
        for task in tasks
        if task.get("ansible.builtin.copy", {}).get("dest") == "/etc/fail2ban/jail.local"
        and "[sshd]" in task["ansible.builtin.copy"].get("content", "")
    ]
    assert installed and configured
