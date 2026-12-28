#!/usr/bin/env bash
# Install the collections the node playbooks load: from Galaxy, or, when Galaxy is unavailable, from GitHub at the
# commit of each pinned release tag (requirements-github.yml). Either way the collections in the install path must
# carry requirements.yml's versions and every file their FILES.json lists, and every dependency their MANIFEST.json
# declares must be there in range (the GitHub install runs --no-deps), so a wrong commit, a killed install, a missing
# dependency or a copy elsewhere never passes.
#
# Usage: scripts/install-ansible-collections.sh <venv bin directory>
# The install path is Ansible's own first collection path, from the venv's ansible-config: ANSIBLE_COLLECTIONS_PATH,
# then collections_path in ansible.cfg, then ANSIBLE_HOME, then ~/.ansible/collections.
# Bash 3.2 compatible: macOS runs it with /bin/bash when that is first on PATH.
set -euo pipefail

bin_dir=${1:?usage: install-ansible-collections.sh <venv bin directory>}
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
ansible_dir="$root/services/platform/infrastructure/ansible"
destination=$("$bin_dir/python" - "$bin_dir/ansible-config" <<'PY'
import json
import subprocess
import sys

dump = subprocess.run([sys.argv[1], "dump", "--format", "json"], check=True, capture_output=True, text=True).stdout
(paths,) = [item["value"] for item in json.loads(dump) if item.get("name") == "COLLECTIONS_PATHS"]
print(paths[0])  # ansible-config has already expanded ~ and variables
PY
)
# ansible-galaxy -p, like the collection loader, adds ansible_collections only when the path does not end with it.
case $destination in
    */ansible_collections) collections_root=$destination ;;
    *) collections_root=$destination/ansible_collections ;;
esac
galaxy_seconds=${PRAHO_GALAXY_TIMEOUT:-300}
github_seconds=${PRAHO_GITHUB_TIMEOUT:-600}

# Bound each source, children included: GNU timeout signals the whole process group, so git clones stop too.
bounded() {
    local seconds=$1
    shift
    if command -v timeout >/dev/null 2>&1; then
        timeout -k 10 "$seconds" "$@"
    elif command -v gtimeout >/dev/null 2>&1; then
        gtimeout -k 10 "$seconds" "$@"
    else
        echo "⚠️ [Ansible] Neither timeout nor gtimeout is installed: running without a deadline" >&2
        "$@"
    fi
}

# Exit 0 when every requirements.yml pin is complete in the install path; otherwise name what differs, under the heading.
# ansible-galaxy writes MANIFEST.json before the payload, so a killed install shows as files missing from FILES.json.
pinned() {
    "$bin_dir/python" - "$ansible_dir/requirements.yml" "$collections_root" "$1" <<'PY'
import json
import sys
from pathlib import Path

import yaml
from ansible.galaxy.dependency_resolution.versioning import meets_requirements

requirements, root, heading = sys.argv[1:]
wrong = []


def installed_version(collection):
    try:
        return json.loads((Path(root, *collection.split(".")) / "MANIFEST.json").read_text())["collection_info"]["version"]
    except (OSError, ValueError, KeyError, TypeError):
        return None


for entry in yaml.safe_load(Path(requirements).read_text())["collections"]:
    namespace, name = entry["name"].split(".")
    folder = Path(root) / namespace / name
    try:
        info = json.loads((folder / "MANIFEST.json").read_text())["collection_info"]
        found = (info["namespace"], info["name"], info["version"])
        listed = [item["name"] for item in json.loads((folder / "FILES.json").read_text())["files"]]
        missing = [name for name in listed if not (folder / name).exists()]
        dependencies = dict(info.get("dependencies") or {})
    except (OSError, ValueError, KeyError, TypeError):
        wrong.append(f"{entry['name']}: no readable MANIFEST.json and FILES.json in {folder}")
        continue
    if found != (namespace, name, str(entry["version"])):
        wrong.append(f"{entry['name']}: {'.'.join(found[:2])} {found[2]} in {folder}, expected {entry['version']}")
    elif missing:
        wrong.append(f"{entry['name']}: {len(missing)} listed files missing in {folder}, first {missing[0]}")
    for dependency, wanted in dependencies.items():
        version = installed_version(dependency)
        if version is None or not meets_requirements(version, wanted):
            wrong.append(f"{entry['name']} needs {dependency} {wanted}, found {version or 'none'} in {root}")
if wrong:
    sys.exit(f"{heading}:\n  " + "\n  ".join(wrong))
print(f"✅ [Ansible] The pinned collections are complete in {root}")
PY
}

# Already pinned: nothing to fetch, so neither Galaxy nor GitHub has to be reachable, and nothing is rewritten under a
# concurrent job. Otherwise --force replaces whatever wrong version is there, from either source.
if pinned "📦 [Ansible] Installing, because the install path differs from requirements.yml"; then
    exit 0
fi
install=("$bin_dir/ansible-galaxy" collection install --force -p "$destination")
if ! bounded "$galaxy_seconds" "${install[@]}" --timeout 30 -r "$ansible_dir/requirements.yml"; then
    echo "⚠️ [Ansible] Galaxy unavailable, installing pinned commits from GitHub" >&2
    bounded "$github_seconds" "${install[@]}" --no-deps -r "$ansible_dir/requirements-github.yml"
fi
pinned "🔥 [Ansible] Installed collections differ from requirements.yml"
