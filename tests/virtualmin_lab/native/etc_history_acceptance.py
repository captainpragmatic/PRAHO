#!/usr/bin/env python3
"""/etc history acceptance 3 on a real Virtualmin node (#777, ADR-0077): a hand edit, then a direct hardening run.

Sent to the node on stdin and run there as root (`python3 - <command>`), so nothing is left on it and no two callers
share a copy, and imported by provider_vm.py for the checks around it. The node-side commands read the history with
GIT_OPTIONAL_LOCKS=0 and print one JSON object. Only commit subjects, file names, journal lines, blob ids, Webmin
login names with their allowed networks, and firewall networks leave the node, never a diff or a file's contents:
/etc holds secrets (ADR-0077).

  precheck           whether the node keeps PRAHO history, was hardened, and has every /etc change committed (but
                     Virtualmin's own periodic config write, see VIRTUALMIN_PERIODIC); and
                     the access policy its last hardening applied (each Webmin login's allowed networks, and the
                     networks the firewall lets reach Webmin)
  edit <run>         appends one comment line to the web root link guard, a tracked file that hardening owns
  chain <pre> <run>  the run's journal lines, the commits after <pre> by subject and file names, and the guard's blobs
  before-commits     every "praho: before ..." commit, newest first, by subject and every file name

PRAHO_ETC_HISTORY_ETC, _STATE and _HELPER exist for the tests; the Webmin and firewall files are read under ETC.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import secrets
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, NamedTuple

ETC = Path(os.environ.get("PRAHO_ETC_HISTORY_ETC", "/etc"))
STATE = Path(os.environ.get("PRAHO_ETC_HISTORY_STATE", "/var/lib/praho-etckeeper"))
HELPER = Path(os.environ.get("PRAHO_ETC_HISTORY_HELPER", "/usr/local/sbin/praho-etckeeper-commit"))
UFW = Path(os.environ.get("PRAHO_ETC_HISTORY_UFW", "/usr/sbin/ufw"))
UFW_DEFAULTS = re.compile(r"^Default: (\S+) \(incoming\), (\S+) \(outgoing\)", re.MULTILINE)
GIT = "/usr/bin/git"
PLAYBOOK = "virtualmin_harden.yml"
# Tracked in /etc, written by virtualmin_harden.yml from its own copy, and harmless to Apache with one more comment.
GUARD = "apache2/conf-available/praho-home-symlinks.conf"
HARDENED_MARKER = "praho-security-hardening"
RUN = re.compile(r"etchist-[0-9a-f]{32}")
SHA = re.compile(r"[0-9a-f]{40}")
# As the recording helper writes them (the drift explainer reads the same lines).
# A line may end with " refused-keys=N" while the private-key guard keeps keys out.
JOURNAL_LINE = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z) (before|bootstrap|after|closed|superseded) (\S+) (\S+)"
    r" head=([0-9a-f]{40}|none) result=(\S+)(?: refused-keys=[0-9]+)?"
)
COMPLETED = frozenset({"committed", "clean", "raced"})
MAX_JOURNAL_BYTES = 2 * 1024 * 1024
MAX_COMMITS = 50
MAX_NAMES = 40
# The read-only inventory goes to its own private file, read with a larger bound (provider_vm.INVENTORY_BYTES).
MAX_BEFORE_SCANNED = 2000
MAX_BEFORE_NAMES = 5000
MAX_PATH = 160
MAX_SUBJECT = 100
LOG_RECORD = re.compile(rb"(?:\A|(?<=\x00))\x00\x1e(?=[0-9a-f]{40}\x1f)")
# etckeeper's post-install subject quotes the command line the operator ran: arbitrary input, never shown (as in the
# drift explainer).
APT_COMMAND = re.compile(rb'^(committing changes in /etc made by )".*', re.DOTALL)
MAX_VARS_BYTES = 65536
API_USER = re.compile(r"[a-z][a-z0-9_-]{2,31}")
# The profiles virtualmin_harden.yml converges, kept equal to apps/provisioning/node_security_profiles.py by a test.
PROFILES = frozenset(
    {
        "virtualmin-web-only-v2",
        "virtualmin-web-only-v2+crowdsec-v1",
        "virtualmin-web-only-v3",
        "virtualmin-web-only-v3+crowdsec-v1",
        "virtualmin-web-only-v3+lab-v1",
        "virtualmin-web-only-v4",
        "virtualmin-web-only-v4+crowdsec-v1",
        "virtualmin-web-only-v4+lab-v1",
    }
)
CROWDSEC_PROFILES = frozenset(profile for profile in PROFILES if "+crowdsec-" in profile)
# The profiles whose firewall opens the customer SFTP listener to anyone (#787, ADR-0073).
SFTP_PROFILES = frozenset(profile for profile in PROFILES if profile.startswith("virtualmin-web-only-v4"))
SFTP_PORT = "2222"
ANYWHERE = frozenset({"0.0.0.0/0", "::/0", "any"})
# Only the node's own policy comes from the operator's file. Everything else (the run id, the recording id, the
# connection and its proof) is the harness's.
OPERATOR_VALUES = frozenset(
    {
        "praho_api_user",
        "security_policy_version",
        "node_admin_allowed_cidrs",
        "security_reviewed_firewall_hooks",
        "crowdsec_gateway_public_key",
        "security_configuration_digest",
    }
)
WEBMIN_PORT = "10000"
# ufw keeps each rule's tuple as a comment: "### tuple ### <action>[_<log>] <protocol> <ports> <destination>
# <source ports> <source> [<application> <source application>] in[_<interface>] [comment=<hex>]". Every incoming
# allow and limit rule is read, whatever its protocol (`ufw allow 22` keeps "any"), port list or range. An application
# rule (`ufw allow OpenSSH`) keeps its profile's ports.
UFW_TUPLE = re.compile(
    r"^### tuple ### ((?:allow|limit)\S*) (\S+) (\S+) (\S+) (\S+) (\S+)( \S+ \S+)? in(_\S+)?(?: comment=\S*)?$",
    re.MULTILINE,
)
MAX_WEBMIN_USERS = 64
# The one uncommitted /etc path the check accepts. Virtualmin 8.3.0 rewrites it every 5 minutes, whatever else runs:
# collectinfo.pl (webmincron) calls apply_letsencrypt_cert_renewals(), which ends with an unconditional save of
# last_letsencrypt_mass_renewal (feature-ssl.pl:3540). The dry run and the apt wait take longer than that, so a real
# node never stays fully committed across them. The file joins the before-commit beside the hand edit, and the verdict
# judges the guard alone. Every other uncommitted path still stops the check.
VIRTUALMIN_PERIODIC = frozenset({"webmin/virtual-server/config"})
# The firewall read after the real run, as the verdict's evidence keeps it: networks and port expressions, no rule text.
FIREWALL_EVIDENCE = ("firewall_state", "firewall_networks", "public_tcp_ports", "sftp_families")


# --- node side ------------------------------------------------------------------------------------------------------


def git(*arguments: str, check: bool = True) -> bytes:
    environment = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    environment.update({"GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"})
    completed = subprocess.run(  # noqa: S603 -- fixed git binary; revisions are validated before they get here
        [GIT, "-C", str(ETC), "-c", "core.quotepath=off", *arguments],
        capture_output=True,
        timeout=60,
        check=False,
        env=environment,
    )
    if check and completed.returncode != 0:
        raise RuntimeError(f"git {arguments[0]} failed: {completed.stderr.decode('utf-8', 'replace')[-300:]}")
    return completed.stdout if completed.returncode == 0 else b""


def printable(raw: bytes, limit: int) -> str | None:
    """A listable name or subject: printable ASCII and bounded. Anything else is counted, never shown."""
    if not raw or len(raw) > limit or any(byte < 32 or byte > 126 for byte in raw):
        return None
    return raw.decode("ascii")


def journal() -> list[dict[str, str]]:
    try:
        with (STATE / "journal").open("rb") as stream:
            stream.seek(0, os.SEEK_END)
            stream.seek(max(0, stream.tell() - MAX_JOURNAL_BYTES))
            lines = stream.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return []
    keys = ("at", "mode", "playbook", "run", "head", "result")
    return [dict(zip(keys, match.groups(), strict=True)) for line in lines if (match := JOURNAL_LINE.fullmatch(line))]


def commits(
    *revision: str, limit: int = MAX_COMMITS, grep: str | None = None, max_names: int = MAX_NAMES
) -> list[dict[str, Any]]:
    """Commits newest first: full id, subject and file names (bounded; unlistable names are only counted)."""
    output = git(
        "log",
        "--no-renames",
        f"-n{limit}",
        *([f"--grep={grep}"] if grep else []),
        "--format=%x00%x1e%H%x1f%ct%x1f%s",
        "--name-only",
        "-z",
        *revision,
    )
    leading, *records = LOG_RECORD.split(output)
    if leading:
        raise RuntimeError("the history could not be read")
    found = []
    for record in records:
        header, _, names = record.partition(b"\0")
        sha, at, subject = header.split(b"\x1f", 2)
        listed, unlisted = [], 0
        for name in names.removeprefix(b"\n").split(b"\0"):
            if not name or name == b".etckeeper":
                continue
            shown = printable(name, MAX_PATH)
            if shown is None or len(listed) >= max_names:
                unlisted += 1
            else:
                listed.append(shown)
        found.append(
            {
                "sha": sha.decode("ascii"),
                "at": int(at),
                "subject": printable(APT_COMMAND.sub(rb'\1"..."', subject)[:MAX_SUBJECT], MAX_SUBJECT)
                or "(unlistable subject)",
                "files": listed,
                "unlisted": unlisted,
            }
        )
    return found


def blob(revision: str) -> str | None:
    return git("rev-parse", "--verify", "-q", f"{revision}:{GUARD}", check=False).decode("ascii").strip() or None


def precheck() -> dict[str, Any]:
    lines = journal()
    # Every untracked file whatever the repository's own status settings, and a rename as its two paths: a rename
    # record's second path has no status prefix, and could otherwise read as the exempt path.
    status = git("status", "--porcelain", "-z", "--untracked-files=all", "--no-renames").split(b"\0")
    pending = [printable(entry[3:], MAX_PATH) or "(unlistable)" for entry in status if entry]
    runs = STATE / "runs"
    rules = ufw_tuples()
    return {
        "installed": (STATE / "installed").is_file(),
        "helper": os.access(HELPER, os.X_OK),
        "hardened": (ETC / HARDENED_MARKER).is_file()
        and any(line["mode"] == "after" and line["playbook"] == PLAYBOOK and line["result"] in COMPLETED for line in lines),
        "guard_tracked": bool(git("ls-files", "--", GUARD).strip()),
        "uncommitted": pending[:MAX_NAMES],
        "open_runs": sorted(entry.name for entry in runs.iterdir() if entry.is_file()) if runs.is_dir() else [],
        "head": git("rev-parse", "--verify", "HEAD").decode("ascii").strip(),
        "webmin_logins": webmin_logins(),
        "firewall_networks": firewall_networks(rules),
        "public_ports": public_ports(rules),
        "public_tcp_ports": public_ports(rules, full=True),
        "inexact_ports": inexact_ports(rules),
        "sftp_families": sftp_families(rules),
        "firewall_hooks": firewall_hooks(),
        "firewall_state": firewall_state(),
    }


def firewall_state() -> str:
    """The running firewall, read-only (`ufw status verbose`): "active" when it is enabled with hardening's defaults
    (incoming denied, outgoing allowed), otherwise what it is. The saved rules alone cannot tell: the real run enables
    the firewall and sets those defaults, which --check skips."""
    try:
        completed = subprocess.run(  # noqa: S603 -- the fixed ufw binary, a fixed read-only argument list
            [str(UFW), "status", "verbose"],
            capture_output=True,
            timeout=60,
            check=False,
            env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
        )
    except (OSError, subprocess.SubprocessError) as error:
        return f"unreadable ({type(error).__name__})"
    output = completed.stdout.decode("utf-8", "replace")
    first = output.splitlines()[:1]
    if completed.returncode != 0 or first not in (["Status: active"], ["Status: inactive"]):
        reason = (completed.stderr.decode("utf-8", "replace") or output).strip().splitlines()[:1]
        return f"unreadable ({(reason or ['exit ' + str(completed.returncode)])[0][:120]})"
    if first == ["Status: inactive"]:
        return "inactive"
    defaults = UFW_DEFAULTS.search(output)
    if defaults is None or defaults.groups() != ("deny", "allow"):
        return "active with other defaults (" + (" ".join(defaults.groups()) if defaults else "unreadable") + ")"
    return "active"


def networks_of(words: list[str]) -> list[str]:
    found = set()
    for word in words:
        try:
            found.add(str(ipaddress.ip_network(word, strict=False)))
        except ValueError:
            found.add("(unreadable)")
    return sorted(found)


def webmin_logins() -> dict[str, list[str]]:
    """Each Webmin login and the networks it may sign in from: the first field and the fifth ("allow <networks>",
    IPv6 colons written as ";"), as acl-lib.pl reads them. The second field holds the password hash: never read out.
    A login that cannot be listed, or more than the bound, is reported as "(unlisted)", never left out."""
    try:
        lines = (ETC / "webmin/miniserv.users").read_text(errors="replace").splitlines()
    except OSError:
        return {"(unlisted)": []}
    logins: dict[str, list[str]] = {}
    for line in lines:
        fields = line.split(":")
        if not line.strip():
            continue
        if not API_USER.fullmatch(fields[0]) or len(logins) >= MAX_WEBMIN_USERS:
            logins["(unlisted)"] = []
            continue
        allow = fields[4] if len(fields) > 4 else ""
        logins[fields[0]] = networks_of(allow.removeprefix("allow ").replace(";", ":").split()) if allow.startswith("allow ") else []
    return logins


class Rule(NamedTuple):
    """One incoming allow or limit rule, as the firewall check needs it."""

    ports: str
    source: str
    family: str  # "4" from user.rules, "6" from user6.rules
    tcp: bool  # it admits TCP: "tcp" or "any"
    # Exactly the form hardening writes (`ufw allow [from <network> to any] port <port> proto tcp`): allow, TCP, to any
    # destination, from any source port, on every interface, no application. Only such a grant is evidence of access.
    full: bool


def ufw_tuples() -> list[Rule]:
    """Every incoming allow or limit rule, read once per precheck. A missing user6.rules (no IPv6) holds no rule; a
    rules file that cannot be read stops the precheck, so no rule goes unseen."""
    found: list[Rule] = []
    for name, family in (("user.rules", "4"), ("user6.rules", "6")):
        try:
            text = (ETC / "ufw" / name).read_text(errors="replace")
        except FileNotFoundError:
            continue
        for action, protocol, ports, destination, source_ports, source, application, interface in UFW_TUPLE.findall(text):
            full = (action, protocol, source_ports, application, interface) == ("allow", "tcp", "any", "", "") and (
                destination in ANYWHERE
            )
            found.append(Rule(ports, source, family, protocol in {"tcp", "any"}, full))
    return found


def covers(ports: str, port: str) -> bool:
    """Whether a rule's ports ("any", "22", "22,80", "8000:8100") include the port. An expression it cannot read
    counts as including it, so an unknown rule is refused, never passed."""
    if ports == "any":
        return True
    number = int(port)
    for part in ports.split(","):
        low, _, high = part.partition(":")
        if not low.isdigit() or (high and not high.isdigit()):
            return True
        if int(low) <= number <= int(high or low):
            return True
    return False


def firewall_networks(rules: list[Rule]) -> dict[str, list[str]]:
    """The networks ufw lets reach each port through a full grant limited to sources: the administrative allowlist
    the last hardening applied, for SSH and for Webmin."""
    by_port: dict[str, set[str]] = {}
    for rule in rules:
        if rule.full and rule.source not in ANYWHERE:
            by_port.setdefault(rule.ports, set()).add(rule.source)
    return {port: networks_of(sorted(sources)) for port, sources in sorted(by_port.items())}


def public_ports(rules: list[Rule], *, full: bool = False) -> list[str]:
    """The port expressions ufw opens to anyone: any rule, any protocol, or only full TCP grants (the web ports, and
    customer SFTP where the profile offers it)."""
    return sorted({rule.ports for rule in rules if rule.source in ANYWHERE and (rule.full or not full)})


def sftp_families(rules: list[Rule]) -> list[str]:
    """The address families with the customer SFTP grant hardening writes (`ufw allow 2222/tcp`): it writes it in
    both, or in neither."""
    return sorted({rule.family for rule in rules if rule.full and rule.source in ANYWHERE and rule.ports == SFTP_PORT})


def inexact_ports(rules: list[Rule]) -> list[str]:
    """The port expressions of every rule that admits TCP in a form hardening never writes: limit, logging, a
    destination, a source port, an interface or an application. Hardening replaces such a rule on its ports."""
    return sorted({rule.ports for rule in rules if rule.tcp and not rule.full})


def firewall_hooks() -> dict[str, str]:
    """The executable ufw reload hooks by digest: the firewall activation refuses any that is not approved by digest."""
    hooks = {}
    for name in ("before.init", "after.init"):
        path = ETC / "ufw" / name
        if path.is_file() and os.access(path, os.X_OK):
            hooks[f"/etc/ufw/{name}"] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hooks


def edit(run: str) -> dict[str, Any]:
    if not RUN.fullmatch(run):
        raise ValueError("invalid run id")
    with (ETC / GUARD).open("a") as stream:
        stream.write(f"# praho /etc history acceptance {run}: a hand edit that hardening must revert\n")
    return {"edited": GUARD}


def chain(pre: str, run: str) -> dict[str, Any]:
    if not SHA.fullmatch(pre) or not RUN.fullmatch(run):
        raise ValueError("invalid head or run id")
    lines = [line for line in journal() if line["playbook"] == PLAYBOOK and line["run"] == run]
    heads = {line["mode"]: line["head"] for line in lines if SHA.fullmatch(line["head"])}
    return {
        "journal": [{key: line[key] for key in ("mode", "head", "result")} for line in lines],
        "commits": commits(f"{pre}..HEAD"),
        "blobs": {name: blob(revision) for name, revision in (("pre", pre), *heads.items())},
    }


def before_commits() -> dict[str, Any]:
    """Every "praho: before ..." commit: what changed on the node outside a recorded writer, by file name only.

    Whole, up to sanity bounds that a node's history never nears; "truncated" says when one was reached."""
    found = commits(limit=MAX_BEFORE_SCANNED + 1, grep="^praho: before ", max_names=MAX_BEFORE_NAMES)
    listed = [{**entry, "sha": entry["sha"][:12]} for entry in found if entry["subject"].startswith("praho: before ")]
    capped = len(found) > MAX_BEFORE_SCANNED or any(entry["unlisted"] and len(entry["files"]) >= MAX_BEFORE_NAMES for entry in found)
    return {"commits": listed[:MAX_BEFORE_SCANNED], "truncated": capped}


def main() -> int:
    command, *arguments = sys.argv[1:] or [""]
    if command == "precheck" and not arguments:
        answer = precheck()
    elif command == "edit" and len(arguments) == 1:
        answer = edit(arguments[0])
    elif command == "chain" and len(arguments) == 2:
        answer = chain(*arguments)
    elif command == "before-commits" and not arguments:
        answer = before_commits()
    else:
        print(__doc__, file=sys.stderr)
        return 2
    print(json.dumps(answer, separators=(",", ":")))
    return 0


# --- controller side ------------------------------------------------------------------------------------------------


def new_run_id() -> str:
    return "etchist-" + secrets.token_hex(16)


def harden_values(path: Path) -> dict[str, Any]:
    """The node's own hardening values, from a private file the operator writes from Platform's record of the node.

    A direct run with other values would converge a different policy (another API login, firewall or profile), so the
    file must carry them, and the dry run then proves they change nothing.
    """
    try:
        info = path.lstat()
    except OSError as error:
        raise ValueError("PRAHO_NATIVE_ETC_HISTORY_VARS must name the node's private hardening values file") from error
    if (
        not stat.S_ISREG(info.st_mode)
        or stat.S_IMODE(info.st_mode) != 0o600
        or info.st_uid != os.getuid()
        or info.st_size > MAX_VARS_BYTES
    ):
        raise ValueError("The hardening values file must be a private (0600), locally owned, bounded regular file")
    values = json.loads(path.read_text())
    if not isinstance(values, dict):
        raise ValueError("The hardening values file must hold one JSON object")
    unexpected = sorted(key for key in values if key not in OPERATOR_VALUES)
    if unexpected:
        raise ValueError("The hardening values file must not set " + ", ".join(unexpected))
    user, profile, cidrs = (values.get(key) for key in ("praho_api_user", "security_policy_version", "node_admin_allowed_cidrs"))
    if not isinstance(user, str) or not API_USER.fullmatch(user) or user == "root":
        raise ValueError("praho_api_user must be the node's dedicated API login")
    if profile not in PROFILES:
        raise ValueError("security_policy_version must be the node's selected profile, one hardening converges")
    if not isinstance(cidrs, list) or not cidrs or not all(isinstance(cidr, str) for cidr in cidrs):
        raise ValueError("node_admin_allowed_cidrs must be Platform's list for this node")
    for cidr in cidrs:
        network = ipaddress.ip_network(cidr, strict=True)
        if network.prefixlen == 0 or str(network) != cidr:
            raise ValueError(f"node_admin_allowed_cidrs holds {cidr}: only canonical, bounded networks")
    if profile in CROWDSEC_PROFILES and (
        not values.get("crowdsec_gateway_public_key")
        or not re.fullmatch(r"[0-9a-f]{64}", str(values.get("security_configuration_digest", "")))
    ):
        raise ValueError("A CrowdSec profile needs its crowdsec_gateway_public_key and security_configuration_digest")
    return {**values, "security_hardening_approved": True}


def firewall_refusal(values: dict[str, Any], answer: dict[str, Any], ssh_port: int) -> str | None:  # noqa: PLR0911 -- one refusal per check
    """Whether the firewall the real run's activation converges differs from the node's, which --check cannot tell:
    a rule it would replace or close, other administrative networks, or another customer SFTP state."""
    wanted = sorted(values["node_admin_allowed_cidrs"])
    firewall = answer.get("firewall_networks", {})
    public = answer.get("public_ports", [])
    # The real run's firewall activation replaces any rule on these ports that is not its own, and --check skips it.
    for port, service in ((str(ssh_port), "SSH"), (WEBMIN_PORT, "Webmin"), (SFTP_PORT, "customer SFTP")):
        inexact = sorted(ports for ports in answer.get("inexact_ports", []) if covers(ports, port))
        if inexact:
            return (
                f"a firewall rule hardening never writes reaches {service} (port {port}) through ports"
                f" {', '.join(inexact)}, and hardening would replace it"
            )
    for port, service in ((str(ssh_port), "SSH"), (WEBMIN_PORT, "Webmin")):
        if any(covers(ports, port) for ports in public):
            return f"the firewall lets anyone reach {service} (port {port}), which hardening would close"
        # Hardening keeps one full rule per network and port: a list, range or any-port grant would go too.
        wider = sorted(key for key in firewall if key != port and covers(key, port))
        if wider:
            return (
                f"the firewall lets networks reach {service} (port {port}) through ports {', '.join(wider)},"
                " which hardening would remove"
            )
        if firewall.get(port) != wanted:
            return (
                f"node_admin_allowed_cidrs differ from the networks the firewall lets reach {service} (port {port}): "
                + ", ".join(firewall.get(port) or ["none"])
            )
    # Customer SFTP admits anyone (its own allowlist table narrows it): a grant from some networks would be removed.
    restricted = sorted(key for key in firewall if covers(key, SFTP_PORT))
    if restricted:
        return f"the firewall lets networks reach customer SFTP (port {SFTP_PORT}) through ports {', '.join(restricted)}, which hardening would remove"
    # The firewall activation closes or opens the customer SFTP port by the profile, in both address families, and
    # --check skips it.
    families = answer.get("sftp_families", [])
    if families not in ([], ["4", "6"]):
        return f"customer SFTP (port {SFTP_PORT}) is open on IPv{families[0]} only; hardening opens or closes it on both"
    full_public = answer.get("public_tcp_ports", [])
    wider_public = sorted(ports for ports in full_public if ports != SFTP_PORT and covers(ports, SFTP_PORT))
    if wider_public:
        return f"the firewall opens customer SFTP (port {SFTP_PORT}) through ports {', '.join(wider_public)}, which hardening would replace"
    offers = families == ["4", "6"]
    if (values["security_policy_version"] in SFTP_PROFILES) != offers:
        return (
            f"security_policy_version {values['security_policy_version']} "
            + ("does not offer" if offers else "offers")
            + f" customer SFTP, but the firewall {'opens' if offers else 'keeps closed'} port {SFTP_PORT}"
        )
    return None


def policy_refusal(values: dict[str, Any], answer: dict[str, Any], ssh_port: int) -> str | None:  # noqa: PLR0911 -- one refusal per check
    """Whether the values are the ones the node's last hardening applied, as far as the node shows it.

    A dry run cannot tell: the firewall activation and the Webmin login update are commands, which --check skips.
    """
    wanted = sorted(values["node_admin_allowed_cidrs"])
    logins = answer.get("webmin_logins", {})
    if "(unlisted)" in logins:
        return "Some Webmin logins could not be listed, so the API login cannot be told apart"
    if values["praho_api_user"] not in logins:
        return f"{values['praho_api_user']} is not a Webmin login on this node"
    # Hardening lets only the dedicated API login in from the administrative networks; every other login is loopback.
    if logins[values["praho_api_user"]] != wanted:
        return (
            f"{values['praho_api_user']} may sign in from " + ", ".join(logins[values["praho_api_user"]] or ["nowhere"])
            + ", so it is not the node's dedicated API login for these networks"
        )
    sharing = sorted(login for login, networks in logins.items() if networks == wanted)
    if sharing != [values["praho_api_user"]]:
        return "More than one Webmin login may sign in from these networks: " + ", ".join(sharing)
    # Hardening cuts every other login to loopback: one that is not already would lose its access.
    remote_logins = sorted(
        login for login, networks in logins.items() if login != values["praho_api_user"] and networks != ["127.0.0.1/32"]
    )
    if remote_logins:
        return "Other Webmin logins may sign in from outside the node: " + ", ".join(remote_logins)
    if refusal := firewall_refusal(values, answer, ssh_port):
        return refusal
    approved = values.get("security_reviewed_firewall_hooks") or {}
    unapproved = sorted(hook for hook, digest in answer.get("firewall_hooks", {}).items() if approved.get(hook) != digest)
    if unapproved:
        return "security_reviewed_firewall_hooks does not approve the executable hooks " + ", ".join(unapproved)
    return None


def precheck_refusal(answer: dict[str, Any]) -> str | None:  # noqa: PLR0911 -- one refusal per check
    """Why the node cannot run the check now, or None. Nothing has been written when this refuses."""
    if not answer.get("installed") or not answer.get("helper"):
        return "This node keeps no PRAHO /etc history (no etckeeper role or no recording helper)"
    if not answer.get("hardened"):
        return "Harden the node first: the check needs a completed virtualmin_harden.yml run"
    if not answer.get("guard_tracked"):
        return f"{GUARD} is not tracked in /etc history"
    uncommitted = answer.get("uncommitted", [])
    if any(name not in VIRTUALMIN_PERIODIC for name in uncommitted):
        return "Uncommitted /etc changes would join the hand edit: " + ", ".join(uncommitted)
    if answer.get("open_runs"):
        return "A PRAHO run is open on the node: " + ", ".join(answer["open_runs"])
    if not SHA.fullmatch(str(answer.get("head", ""))):
        return "The /etc history has no readable HEAD"
    if answer.get("firewall_state") != "active":
        return (
            f"The firewall is {answer.get('firewall_state', 'unread')}, not active with incoming denied and outgoing"
            " allowed: hardening would enable it or change its defaults, which the dry run cannot show"
        )
    return None


def recap_changed(output: str) -> int | None:
    """The changed count from the play recap's single host line, or None when the recap is missing."""
    found = re.findall(r"^\S+\s*:\s*ok=\d+\s+changed=(\d+)", output, re.MULTILINE)
    return int(found[-1]) if len(found) == 1 else None


def changed_tasks(output: str) -> list[str]:
    """The names of the tasks a run reported as changed: names only, never their output."""
    names, task = [], ""
    for line in output.splitlines():
        if match := re.match(r"^(?:TASK|RUNNING HANDLER) \[(.*)\]", line):
            task = match.group(1)
        elif line.startswith("changed:") and task and task not in names:
            names.append(task[:120])
    return names


def verdict(  # noqa: PLR0911 -- one verdict per link of the chain
    run: str, pre: str, facts: dict[str, Any], explained: dict[str, Any]
) -> dict[str, Any]:
    """pass, inconclusive (another writer or a deferred step got in the way) or fail, with the reasons."""
    before_subject, after_subject = f"praho: before {PLAYBOOK} {run}", f"praho: {PLAYBOOK} {run}"
    lines = {line["mode"]: line for line in facts.get("journal", [])}
    found = facts.get("commits", [])
    by_sha = {entry["sha"]: entry for entry in found}
    summary: dict[str, Any] = {"run": run, "pre": pre[:12], "edited": GUARD}

    def result(kind: str, reason: str) -> dict[str, Any]:
        return {**summary, "verdict": kind, "reason": reason}

    if "before" not in lines or "after" not in lines:
        return result("fail", "the run's before or after journal line is missing")
    if "deferred" in (lines["before"]["result"], lines["after"]["result"]):
        return result("inconclusive", "a package run or the daily commit was in progress: a step deferred")
    touching = [entry for entry in reversed(found) if GUARD in entry["files"]]
    if not touching:
        return result("fail", "no commit after the pre-edit head names the edited file")
    # The before-step's own commit with another subject is a broken label, not another writer. Only a before-step that
    # committed owns its journalled head: a clean one journals the head another writer left.
    own = lines["before"]["result"] == "committed" and touching[0]["sha"] == lines["before"]["head"]
    if touching[0]["subject"] != before_subject and not own:
        return result("inconclusive", f"another writer committed the hand edit first: {touching[0]['subject']}")
    before, after = by_sha.get(lines["before"]["head"]), by_sha.get(lines["after"]["head"])
    summary["before"] = {key: before[key] for key in ("subject", "files")} if before else None
    summary["after"] = {key: after[key] for key in ("subject", "files", "unlisted")} if after else None
    if before is None or before["subject"] != before_subject or GUARD not in before["files"]:
        return result("fail", f"the before-step's commit is not {before_subject!r} naming the edited file")
    if after is None or after["subject"] != after_subject or GUARD not in after["files"]:
        return result("fail", f"the after-step's commit is not {after_subject!r} naming the edited file")
    blobs = facts.get("blobs", {})
    if not all(SHA.fullmatch(str(blobs.get(name))) for name in ("pre", "before", "after")):
        return result("fail", f"the edited file's blob ids could not all be read: {blobs}")
    if not blobs["pre"] == blobs["after"] != blobs["before"]:
        return result("fail", "the hardening commit did not put the file back as it was before the edit")
    boundary = explained.get("boundary", {})
    if boundary.get("kind") != "review" or boundary.get("head") != pre:
        return result("fail", f"the explainer did not take the pre-edit head as its boundary: {boundary}")
    entry = next((file for file in explained.get("files", []) if file.get("path") == GUARD), None)
    subjects = [commit.get("subject") for commit in (entry or {}).get("commits", [])]
    summary["explainer"] = subjects
    if subjects != [before_subject]:
        return result("fail", f"the explainer named {subjects} for the edited file, not the before-step's commit")
    return result("pass", "the before-step recorded the hand edit and the hardening commit reverted it")


def with_firewall_after(result: dict[str, Any], values: dict[str, Any], after: dict[str, Any], ssh_port: int) -> dict[str, Any]:
    """The verdict, with the firewall the real run left beside it: a pass only while that firewall still holds the
    node's own policy. --check skips the firewall activation, and the activation keeps customer SFTP closed and still
    succeeds when its helper cannot confirm the SFTP table, so a successful run can leave a v4 node without it. A
    verdict that is not a pass keeps its own reason."""
    judged = {**result, "firewall_after": {key: after.get(key) for key in FIREWALL_EVIDENCE}}
    if result["verdict"] != "pass":
        return judged
    state = after.get("firewall_state")
    refusal = f"the firewall is {state}" if state != "active" else firewall_refusal(values, after, ssh_port)
    if refusal is None:
        return judged
    return {**judged, "verdict": "fail", "reason": "after the hardening run, the firewall no longer holds the node's policy: " + refusal}


if __name__ == "__main__":
    sys.exit(main())
