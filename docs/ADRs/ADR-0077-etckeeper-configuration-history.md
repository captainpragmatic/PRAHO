# ADR-0077: /etc Configuration History with etckeeper

## Status

**Accepted** — 2026-12-18 (#777, the buildable half). Drift attribution added 2026-12-25 (§6). The Virtualmin
post-change commit added 2026-12-27 (§7). The Node status card reading the history moved to #775 on 2026-12-29 (see
"Moved to #775").

## Date

2026-12-18

## Authors

PRAHO maintainers

## Context

During an incident the first question about a node is what changed, and when. Before #777 nothing recorded `/etc` as a
whole: apt keeps a package history, and Virtualmin keeps revisions of its own files only. A Virtualmin update that
rewrote a template, a hand edit, an apt default and a playbook change all looked the same afterwards.

etckeeper keeps `/etc` in a git repository on the host. It commits before and after every apt run and once a day, and
`.etckeeper` records the modes and owners git does not.

## Decision

### 1. Every PRAHO-managed host keeps its `/etc` history

The shared role `deploy/ansible/roles/etckeeper` runs from `common_base.yml` (Virtualmin and Blesta nodes) and from
the `common` role (Platform and Portal hosts). It installs git and etckeeper, keeps the daily timer and the apt
pre/post commits (`AVOID_COMMIT_BEFORE_INSTALL=0`), and leaves `/etc/.git` and `/etc/.etckeeper` root-only:
`core.sharedRepository=0600`, plus a one-time `chmod -R go-rwx` (the package alone leaves hundreds of group- and
world-readable objects under a 0700 directory). The play proves `find /etc/.git /etc/.etckeeper -perm /077` is empty.

Imported servers never run `common_base` and get no history; the playbook brackets are no-ops there.

### 2. Private keys never enter the history; passwords stay, documented

The owner decided on 2026-12-17 to exclude key files and keep the rest. Every file that holds a private key is ignored:
`*.key`, `*.p12`, `*.pfx`, `*.ppk`, `ssl/virtualmin/*/ssl.everything` (key, certificate and chain), certbot's
`letsencrypt/archive/`, `letsencrypt/keys/` and `letsencrypt/accounts/`, `ssl/private/`, the SSH host private keys,
`webmin/miniserv.pem` and `usermin/miniserv.pem` (key and certificate), and `praho/keys/` on Platform hosts.
`ssl.combined` holds no key (checked on the Virtualmin lab image) and stays tracked.

- **Order is the safety property.** The package's postinst makes the first commit, so the role writes the ignore
  rules (the key rules, and Webmin's lock and in-flight files) and proves them with git's own matcher before it
  installs the package. Adopting an older repository, it stops tracking any non-secret file the rules now ignore. It writes them again after
  etckeeper's generated section, because the last matching rule wins.
- **The rules live in the root `/etc/.gitignore` only.** A nested `.gitignore` in
  `/etc/webmin/virtual-server/domains` would break the component inventory, which refuses non-decimal names there.
- **A commit guard is the backstop.** `40praho-private-key-guard` is installed in `commit.d`, where it runs between
  staging and committing for every writer (apt hook, daily timer, PRAHO run). It is also in `pre-commit.d`, which the
  repository's git pre-commit hook runs, so a hand-run `git commit` is covered too. It takes any file holding a PEM
  private key, text or binary, out of the index (a tracked file that gained a key stops being tracked, and history
  keeps only its key-free versions), adds it to the root-only `.git/info/exclude`, and lets the rest of the commit go
  ahead. Failing the commit would fail apt itself (its hooks commit) and every PRAHO operation on the host over one
  stray key. The refusal is loud: stderr, syslog (`praho-etckeeper`, `auth.warning`) and
  `/var/lib/praho-etckeeper/refused-keys`. Every helper call then reports `refused-keys=N`, and every role run prints
  the paths. Keys in other encodings (DER, PKCS#12 or JWK under an unlisted name) are not detected, so the name rules
  are the defence there: certbot's JWK account keys are ignored as `letsencrypt/accounts/`.
- **An existing repository that already holds a secret is refused.** The role checks paths in every commit's diff
  against each parent (merges included) and in the index. It also reads every blob reachable from a ref or the
  index, so a key committed under any name, and since removed, is still found. It never rewrites history; that is
  an operator decision.
- **Residual race, accepted.** etckeeper's writers share no lock. If the daily timer and a PRAHO commit overlap
  exactly when an unlisted key appears, one writer could commit a file the other staged after its guard ran. Three
  things keep this unlikely: every key Virtualmin and PRAHO write is ignored by name, the helper skips while the
  daily autocommit or a package run is active, and the window is milliseconds.
- **The pre-commit copy is bypassable by design.** `git commit --no-verify` or a changed `core.hooksPath` skips it. It
  only covers a root operator's hand-run commit, and root can bypass anything here. The `commit.d` copy, which every
  etckeeper writer runs, is the guard that matters.
- **Refused blobs stay on disk until git prunes them.** A key the guard kept out was already written to `/etc/.git` as
  an unreachable object by `git add`. It is in no commit, and it is root-only like the file itself. `git gc` prunes
  it after two weeks, or at once with `git -C /etc prune --expire=now`.

Kept and tracked, root-only, documented here as password history: `/etc/webmin/virtual-server/domains/*` (Virtualmin
domain passwords), `/etc/shadow`, `/etc/gshadow`, `/etc/webmin/miniserv.users` (Webmin password hashes, the PRAHO API
user's included), `/etc/webmin/mysql/config` (the MariaDB root password, when Webmin stores one: the lab image uses
socket authentication and holds none), `/etc/mysql/debian.cnf`, `/etc/praho-blesta-config` (the Blesta database
password) and the CrowdSec credential files. They never leave the host through PRAHO. They are, however, inside the provider's
disk snapshots of the host, as is the rest of `/etc`: the history is exactly as sensitive as `/etc` itself.

### 3. PRAHO runs bracket their changes, and say when attribution is uncertain

Every mutating node playbook (`ALLOWED_PLAYBOOKS` minus the three read-only ones) and `native.yml` call
`/usr/local/sbin/praho-etckeeper-commit` twice:

- **`before`, right after the playbook's preflight refusals.** Changes made since the last commit (by hand, or by
  anything else) are committed as `praho: before <playbook> <run id>`, and the run's record is opened.
- **`after`, as the play's last task** (or last in the playbook's existing `always`). The run's changes are committed
  as `praho: <playbook> <run id>` and its record is closed. Without its own record it refuses before committing.

`ssh-hardening.yml` and `virtualmin_firewall.yml` only wrap a role shared with Platform hosts. There the bracket is
`pre_tasks`/`post_tasks`, so the before-commit runs ahead of the role's own validation: a refused run can commit only
drift that predates it, under that label.

Every call appends its boundary, `head=<sha> result=<committed|clean|deferred|open>`, to
`/var/lib/praho-etckeeper/journal`. A run's change set is `<before head>..<after head>`. That span includes the apt
pre/post commits and any daily commit made during the run, which carry their own messages.

Attribution is never asserted beyond what is known:

- When other PRAHO runs are open (a concurrent run, or one that died), each commit's body lists them as "Open PRAHO
  runs, whose changes may be in this commit". A run that died is marked stale after a day, and its record is pruned
  after a week.
- While a package run (etckeeper's `packagelist.pre-install` lock) or the daily autocommit is in progress, the
  helper records `deferred` and does not commit. It never waits, so it never stretches the caller's deadline (quota
  and hosting-policy calls allow 90 to 180 seconds). A deferred `after` keeps its record open. The next commit made by
  the helper names that run as deferred and closes it, with a `closed … result=deferred-closed` journal line that ends
  its span.
- If another etckeeper writer commits the same changes first, the helper records `raced`, not a failure. A
  successful run is never failed by the daily timer.
- A failed run has no after-commit. Its changes are committed by the next commit, whose body names the open record.
- **The after-step never fails the play.** The operation it closes has already happened, so failing it would undo
  nothing. In `native.yml` it would make the controller's recovery re-hold a site that deployed. An error there (no
  record, a held `index.lock`, the lock timeout) is journalled as `result=error`, logged to syslog and printed, and
  the step exits 0 with the record left open. A before-step may still fail: nothing has changed yet. It waits up to
  10 seconds for a held `index.lock` and reports a stale one by its age.
- **A record left by an earlier run with the same explicit id is superseded.** A manual re-run with the same
  `-e praho_run_id` is the usual case. The next `before` names the old record in its commit body, journals it as
  `superseded` and replaces it, so a re-run is never blocked. A generated id (`cli-…`) is never superseded: a clash
  there would be a live run.

This replaces a literal `always` around each playbook. That would mean re-indenting about 3,000 lines across 30
playbooks and hiding their tasks from the playbook tests, and an `always` still never runs when the controller dies or
times out. The journal covers both.

### 4. One run id from Platform

`AnsibleService` gives each top-level run a fresh `uuid4` hex id (`praho_run_id`), shared by the firewall and SSH runs
it starts first. Imported-server runs get their own. It is set last, after every caller and policy merge, so no caller
chooses it. The playbook-owned `praho_etckeeper_run_id`/`praho_etckeeper_run_generated` are dropped there too, because
as extra-vars they would outrank the playbooks' own chooser, and the Platform log line reads `Running: <playbook> on <host> (run <id>)`. `native.yml` uses its
`native_operation_token`, and its after-step runs before customer traffic reopens. A direct command-line run without
`praho_run_id` gets `cli-<16 random characters>`. Each playbook chooses it once, with `set_fact` before its
before-step, so the before and after steps share it and overlapping runs keep separate records. The chooser also records whether
it generated the id, and the hooks pass that to the helper (`--generated` or `--explicit`). Only an explicit id can
supersede an earlier record. A run resumed past the chooser (`--start-at-task`) still renders its hooks: its after-step
records an error and continues, and its before-step refuses without an id. Drills may pass
`-e praho_run_id=$(uuidgen)` to label a run themselves.

**The hook argv contract is append-only.** New flags must be optional, and the helper ignores an unknown leading
`--option` with a notice on stderr. This release is the installed base: a later playbook that adds a flag must still
run against this helper until `common_base` upgrades it. `before` and `after` keep their positional validation.

### 5. Repeat runs make no commit

Marker files no longer carry the run's timestamp: `CONFIG_DATE` is gone from the backup, Blesta and hardening
markers, and `INSTALL_DATE` keeps the first installation's date. These writers still change `/etc` on every run and
are recorded truthfully as playbook changes:

- the PRAHO API user's password is re-encrypted with a fresh salt (`miniserv.users`);
- `virtualmin_backup.yml` deletes and recreates its schedule;
- `blesta.yml` generates a new database password.

### 6. Drift attribution names the commits behind a change

A drift finding says what differs. The history says when it changed, and under which label.
`praho-etckeeper-explain.py` (Python 3.10+, standard library) lists the files touched since the last clean
observation, and for each one up to three commits that touched it, newest first. It is shipped with each run, like
the security inspector, so Platform never runs a copy left on a node.

- **What leaves the node:** file names and commit subjects only, never a diff or a file's contents.
  - The bounds: at most 10 files (then a count of the rest) and 3 commits each.
  - Paths and subjects are printable ASCII, at most 160 and 100 characters. The whole answer is at most 8 KiB.
  - etckeeper's apt subject quotes the operator's command line (`committing changes in /etc made by "…"`). That
    part becomes `"..."`.
  - `.etckeeper` is never listed.
  - Subjects are reported as they are: there is no attribution classifier.
- **The boundary**, in order:
  1. the head Platform recorded at the start of the node's newest clean observation, while that commit is still an
     ancestor of HEAD. A clean observation is stable and would pass the full policy verification (`verify_evidence`,
     the check a hardening run must pass), so it has neither hardening nor tenant drift;
  2. otherwise the journal's last completed `virtualmin_harden.yml` run. It is labelled approximate, because a
     completed run does not prove the node was clean. Only the newest five completed runs are tried, so a
     re-initialised history cannot use up the budget;
  3. otherwise the last 20 commits.

  For each hardening run completed after the clean observation (the newest 20), only that run's own commit is left
  out: the commit `praho: virtualmin_harden.yml <run>` between the head its before-step journalled as captured and
  its after head. Every such run counts, not only the last: a later run that changed nothing has no commit of its own,
  and an earlier run's changes stay left out. A run whose span overlaps a later run's span, or whose after head a
  rollback removed from the history, is not left out. Inside a left-out span only the commit walk reads changes: a
  merge made by hand during that run, whose resolution removes a file, is not listed (etckeeper and PRAHO never
  merge).
  Every other commit in that span (a daily autocommit, an apt commit, a hand commit) stays listed. Its before-commit
  (`praho: before virtualmin_harden.yml <run>`) stays listed, so a hand edit it captured is still shown, attributed to
  the moment it was captured. Only the run's nearest opening line in the journal counts. The run hides nothing when
  that line is not a before-step journalled as committed or clean at a readable head (a retry may have deferred, read
  no HEAD, or been opened by the role's bootstrap), when that head does not lead to the run's after head (a rollback
  in between), or when its after-step made no commit of its own (`raced`, or a deferred run closed by another
  writer's commit, which holds the run's changes).

  A base-profile node has no tenant report. It never has a review boundary, and always falls back to the journal.
  Only reviews recorded under the node's current profile count: a profile change retires older boundaries.
  Whether a review can be a boundary is decided when it is recorded (`NodeSecurityReview.etc_clean_head`), so the
  boundary never depends on how many reviews came after it. A policy verification (after Apply or Verify, or a
  generated node's proof) records no history, and the page says so.
- **Ranking:**
  1. the drifted accounts named in the tenant report: their domain records, their sub-servers through `parent=`, and
     their PHP pools and vhosts;
  2. `passwd`, `shadow` and `group`, when a shell or description drifted;
  3. the rest, most recent first.
- **Stability:**
  - The inspection reads HEAD before the inspector starts.
  - The explainer resolves HEAD once, reads only up to that commit, and reads HEAD again after its last read.
  - Only when all three agree is the observation stable, and only a stable observation can become a clean boundary.
- **Read-only:**
  - `GIT_OPTIONAL_LOCKS=0`. It never takes the PRAHO recording lock or git's index lock.
  - It has a 10-second internal budget, and its tasks have their own 10- and 15-second budgets.
  - It cannot fail the play that runs it, even when the connection drops (`ignore_unreachable`).
  - A host without history answers `absent`.
  - A history it cannot read in full (a missing object, a corrupt index, a record it cannot parse) answers
    `unreadable`, never "no change". Each record starts with an empty NUL-terminated token, which neither a subject (git
    forbids NUL in commit messages) nor a file name (never empty) can produce.
  - A merge lists what it changed against its first parent, so a resolution-only change is listed under the merge.
    A boundary-to-head diff also catches a net change the walk misses (a merge that undid a change made after a
    boundary on its second parent). Such a path is shown as changed since the boundary.
  - "No change" is said only after a complete read. Files left out for their length or characters are counted, and a
    scan past a boundary that stops at its 2,000-commit bound says so.
- **Where it shows:**
  - A dry run of `virtualmin_harden.yml` prints `Drift attribution: …` just before its after-step.
  - An Inspect on a managed node's Security page stores the answer beside the review
    (`NodeSecurityReview.etc_attribution`), outside the evidence and its digest. The page shows it under
    "Configuration changes since the last clean observation". Platform re-checks every bound and drops a malformed
    answer whole; the inspection itself is unaffected.
  - Decisions (acknowledge, apply, verify) never ask for it.
  - An imported node is never asked: its history, if any, is the operator's own.

### 7. A Virtualmin change is committed after its post-change hook

Without this, a change made in Virtualmin waits for the daily commit or the next PRAHO before-commit, under someone
else's label.

- **The dispatcher only queues.** Virtualmin waits for its `post_command`, so the dispatcher (`praho-usage-hook`,
  extended, never replaced, ADR-0078) only writes the hook's raw action and domain to
  `/var/lib/praho-etckeeper/panel/pending/<epoch>-<pid>` and returns. It writes a temporary file, then renames it, with
  umask 077 in a subshell. It does this only when that queue exists. It takes no lock, never waits, and never changes the
  hook's result. It runs the operator's previous hook first, and that hook's exit status stays the dispatcher's. So
  this hook's own marker never starts a commit while that hook is still writing. A recording already queued (an
  earlier hook, a deferred retry) takes no notice of a hook in progress, and can still commit a change caught half
  written. The rest of that change lands in the next commit.
- **A root unit commits.** `praho-etckeeper-panel.path` starts the oneshot `praho-etckeeper-panel.service`, which runs
  `/usr/local/sbin/praho-etckeeper-panel`. It hands each marker to
  `praho-etckeeper-commit panel <action> <domain> <event id> <event epoch>`, oldest first, one helper call per marker,
  under the recording lock the run brackets use. There is no batching, change list or classifier.
- **Labelled honestly.** The subject is `virtualmin: after <action> <domain> (every /etc change since <time>)`. The
  action is mapped from `CREATE_DOMAIN` to `create-domain`, and an invalid action or domain reads `unknown`. The body
  says:
  - the commit holds every /etc change since the previous commit, not only Virtualmin's;
  - a commit made after the hook may already hold its change;
  - work Virtualmin did after its hook lands in a later commit.

  Open runs are named, as in every commit. The last paragraph is the trailer `PRAHO-Panel-Event: <event id>`.
  Each recording appends a line to its own journal, `/var/lib/praho-etckeeper/panel-journal`, never to the run journal.
  On a busy panel it would otherwise push the PRAHO runs' lines, which the drift explainer reads as its boundary, out
  of the run journal's newest 5,000.
- **Never held up (ADR-0078's no-hold-and-wait rule).**
  - The helper defers during a package run or etckeeper's daily commit. It also defers while a PRAHO run is in
    progress (its record open, its after-commit not deferred, opened in the last six hours), so a hook during a
    hardening run never commits that run's half-applied changes under Virtualmin's name. A Virtualmin change made
    while the run is open lands in the run's own commit, which the drift explainer leaves out with the run. A run
    open longer than six hours died, and holds nothing back. A deferred claim leaves the watched
    directories, and a five-minute timer queues it again. A claim not recorded within a day, whatever its queue
    state (the units stopped, the host off), moves to `panel/failed` without calling the helper: an old hook never
    labels today's changes. A claim with an unjournalled record is not in that case: it was recorded, and only its
    journal line is still owed.
  - The runner stops a slow helper itself after 270 seconds, inside the unit's 300-second timeout. It sends SIGTERM to
    the helper's whole process group first, then SIGKILL, and keeps the claim. It starts no claim after 180 seconds.
  - Anything in the queue that is not a regular file named like a marker is moved aside, and so is a completion
    record that is not a regular file. It is never followed or read, and its claim goes on without a record.
  - The service has no start limit, so a burst of hooks never leaves the queue without a consumer.
- **Recorded once.** The helper writes `panel/done/<event id>` under the lock right after the commit. A claim replayed
  after a crash is retired by that record, or by its trailer among the last 50 commits. A helper killed between its
  commit and its record, with 50 more commits landing before the replay, records the event twice. `panel/processing`
  is watched, so the replay starts at once.
- **Journalled before done.** The record is marked `unjournalled` until the event's line is in `panel-journal`, and
  only a whole unmarked record retires a claim. An empty or cut-short record counts as unjournalled, and the helper
  stops before it would install one. A failed append is an error. The claim is deferred, and its retry journals
  the stored outcome as `captured` without reading the tree again, so a clean or raced event never labels a later
  edit. The runner passes `--recorded` for it: that call never reads the tree or commits, and fails for a later retry
  if the record is gone. The journals are trimmed after the record is final, so a failed trim never journals an event twice. That
  retry runs whatever the claim's age, since it reads no tree and commits nothing. A claim a day old without a
  record never calls the helper: its trailer among the last 50 commits retires it, from any queue.
- **Where it runs.** The role installs the runner, the queue (root, 0700) and the units, and idles on a host without
  the dispatcher. `virtualmin_harden.yml` imports these tasks on a node where the role is installed.
  - The tenant baseline installs the new dispatcher together with the tenant program that pins its bytes.
  - A standalone usage run (`virtualmin_usage.yml`, a `virtualmin.yml` re-run) keeps a tenant node's installed
    dispatcher and only restores its owner and mode.
  - Nodes on a v2 profile take no new work (ADR-0078), so nothing re-hardens them or reinstalls their dispatcher, and
    they make no panel commits. Their panel changes land in the next commit, as before. A standalone usage run on a
    node with no tenant program does install the new dispatcher. If the role's queue is there, that node records its
    panel changes too.
- **A Virtualmin action that runs no post-change command** makes no panel commit. Its change lands in the next commit
  made on the node.
- **Deploying.** The dispatcher's bytes are pinned twice: by the tenant program (`$dispatcher_sha256`) and by
  component usage. Component usage accepts the new digest and both earlier ones.
  - Deploying Platform revokes nothing. Destination authority comes from the node's stored verified review, so a
    node keeps serving on the dispatcher and tenant program it has.
  - Then re-harden each tenant-profile node with the Security page's inspect-then-apply flow (ADR-0078). Recording an
    inspection sets the node `unreviewed`, so it takes no new work until the hardening is applied. On a node that
    still has the old tenant program, the inspection also finds no usable tenant checker, because the inspector runs
    only the program this Platform ships. Inspect, then apply, in one sitting.
- **Rollback is a forward fix**, as for ADR-0078. A re-hardened node runs a dispatcher only the new tenant program
  pins. A fix keeps that digest accepted. It never reverts to a program that refuses it.

### Known gaps

- The ssh-hardening rollback timer rewrites `sshd_config` after the play. That change shows as a change outside the
  run.
- native.yml's hold markers (`praho-native/hold-*`) and its operation lock directory are ignored as churn: the last
  hold is cleared after the closing commit, which would otherwise leave an unattributed deletion.
- Virtualmin's own churn sits inside tracked files: a domain file's `lastsave`/`lastsave_script`, and the IP and Let's
  Encrypt caches in `virtual-server/config`. It lands in the next commit: a panel recording (§7), an apt hook's, a
  run's before- or closing commit, or the daily commit. Only Webmin's lock and in-flight write files are ignored.
- **Host playbooks with no bracket.** These top-level playbooks make no before or after commit, so their /etc changes
  land in whichever commit comes next: an apt hook's (CrowdSec installs packages after writing its configuration), the
  daily autocommit, or the next `praho: before native.yml`.
  - `deploy/ansible/playbooks/crowdsec.yml` and `ssh-hardening.yml`, run standalone. `native.yml` runs the
    ssh-hardening role inside its own bracket, so only standalone runs are affected.
  - `native-hold.yml`'s failure recovery: stopping and disabling `praho-qcluster.service` removes its tracked
    systemd link.
  - The legacy `native-single-server.yml` entry point. Its `common` role makes a `praho: etckeeper-role` baseline
    commit of whatever is still uncommitted at that point, with no bracket around it. That can include the run's
    earlier ssh-hardening changes and any pending edit, unless the package's initial commit or an apt hook took them
    first.

  They stay unbracketed for now. CrowdSec's policy preview ends the host inside its role, and native-hold must keep
  working when recording fails, so bracketing them needs its own design.

## Acceptance (#777)

| # | Criterion | Proven by |
|---|---|---|
| 1 | The first run leaves `/etc/.git` 0700 root, a clean tree, the init commit and a `praho: common_base` commit | Docker `test_the_first_deploy_closes_the_run_that_installs_etckeeper` and `test_the_role_keeps_every_private_key_out_and_converges`. A real Ubuntu node on 2026-12-29 had both `praho: common_base` commits and nothing uncommitted |
| 2 | `apt-get install --reinstall quota` makes etckeeper's own pre/post commits | Exercised, not counted: the Docker key test invokes `apt-get install --reinstall quota` through the real package's hooks (on its fixture this installs quota rather than reinstalling it). The 2026-12-29 node had the apt pre/post commits for the webmin and virtualmin-core installs |
| 3 | A hand edit, then `virtualmin_harden.yml`, gives a `praho: before` commit with the edit and a hardening commit that reverts it, and the drift annotation names the first | In halves: Docker `test_the_explainer_names_a_bracketed_runs_commits_and_its_journal_boundary` (the brackets and the explainer), and the lab's `test_etc_drift_attribution.py` (the attribution read). As one chain on a real node: the opt-in `make test-virtualmin-etc-history`, whose probe and verdict `tests/deploy/test_etckeeper_vm_acceptance.py` tests. Run it right after a hardening run, before any domain exists: Virtualmin gives a domain owner a Webmin login that only the next hardening limits to loopback, and the check refuses until then. It passed on a real Ubuntu 26.04 node (Virtualmin 8.3.0, `virtualmin-web-only-v4`) on 2026-12-30: the before-commit held the edit, the hardening commit reverted it by blob id, the explainer named the before-commit, and the firewall the run left still held the node's policy |
| 4 | A `create-domain` gives one commit (in §7's one-commit form, `virtualmin: after create-domain <domain> …`) | Docker `test_a_virtualmin_hook_becomes_one_commit_through_the_installed_units`. On the 2026-12-29 node, three create-domains, a disable, an enable and a delete each gave one commit |
| 5 | `find /etc/.git /etc/.etckeeper -perm /077` is empty | The role checks it on every run outside check mode. Docker `test_the_role_keeps_every_private_key_out_and_converges`, and the 2026-12-29 node |
| 6 | The daily timer commits a stray edit within 24 hours, and the Platform card shows it | Moved to #775 with the card |
| 7 | Running `common_base.yml` twice makes no further commit | For the role and `common_base.yml`'s bracket tasks: Docker `test_the_first_deploy_closes_the_run_that_installs_etckeeper` (the chooser, the brackets and the role, twice) and `test_the_role_keeps_every_private_key_out_and_converges` (the role twice). The whole playbook run twice is not proven |

## Moved to #775

- **The Node status card reading the history over SSH, and acceptance 6.** Both moved to #775 on 2026-12-29, with
  its health poll and Node status card. Until the card exists, the configuration history is read on the host, and it
  is unavailable without SSH. That keeps "API monitoring works without SSH" (ADR-0064).

## Consequences

- Incident forensics on a host is `git -C /etc log -p --since=…`, and the journal maps a Platform run id to its span.
- A key file Virtualmin or an operator adds outside the known paths is kept out of history and reported on every run
  until it is added to the role's ignore rules. Commits, apt and PRAHO operations carry on.
- No repository is pushed off a host (pushing would need its own design and encryption). A rebuilt host starts a fresh
  history from the playbooks.

## Related

ADR-0029 (drift detection, amended for attribution), ADR-0064 (bounded system status, amended), ADR-0060, ADR-0076.
