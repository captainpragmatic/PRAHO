# etckeeper role

Keeps `/etc` in a root-only git history on every PRAHO host (#777,
[ADR-0077](../../../../docs/ADRs/ADR-0077-etckeeper-configuration-history.md)).

- **Included from:** `services/platform/infrastructure/ansible/playbooks/common_base.yml` (Virtualmin and Blesta
  nodes) and `deploy/ansible/roles/common` (Platform and Portal hosts).
- **Packaged:** the Platform image copies it (`deploy/platform/Dockerfile`, re-included in `.dockerignore`), because
  Platform runs the node playbooks from its image. `tests/deploy/test_runtime_controller.py` checks every role the
  node playbooks use.
- **Not covered:** imported servers, which never run `common_base`.

## What it does, in order

1. **Refuses an existing `/etc/.git` it can't trust:** one that isn't etckeeper's git repository, or whose history
   or index holds a secret. That means a secret path in any commit's diff against each parent (merges included), or
   a PEM private key in any reachable blob, whatever its name.
2. **Writes the head ignore block** (private keys and Webmin's lock and in-flight files) to the root
   `/etc/.gitignore` and proves it with git's own matcher, before the package's postinst makes the first commit.
3. **Installs the commit guard** `/etc/etckeeper/commit.d/40praho-private-key-guard`, then the package.
4. **Configures etckeeper:** `VCS="git"`, `AVOID_COMMIT_BEFORE_INSTALL=0`, the daily timer on.
5. **Writes the tail ignore block** after etckeeper's own section: keep `*.dpkg-old`/`*.dpkg-dist` tracked, ignore
   Webmin lock and in-flight files, and repeat the secret rules so they win.
6. **Stops tracking anything the rules now ignore.** An older install may have tracked Webmin lock files; secrets
   never get this far, because step 1 refused them.
7. **Makes the repository root-only** (`core.sharedRepository=0600`, `chmod -R go-rwx`) and proves it.
8. **Installs the Virtualmin post-change recording** (`tasks/panel.yml`): the runner, its queue and its units (see
   "Recording Virtualmin changes"). It idles on a host without the Virtualmin dispatcher.
9. **Commits its own changes.** It does this as a `baseline`, or, inside `common_base.yml` / `native.yml`, it opens
   that run's record (`bootstrap`) so the playbook's after-commit closes it.

Never use a nested `.gitignore`. Webmin's domain directory refuses non-decimal names, and the component inventory
fails on one.

## What is kept out, and what is kept

- **Ignored (private keys):**
  - `*.key`, `*.p12`, `*.pfx`, `*.ppk`;
  - `ssl/virtualmin/*/ssl.everything`;
  - `ssl/private/`;
  - `ssh/ssh_host_*_key`;
  - `webmin/miniserv.pem` and `usermin/miniserv.pem`;
  - `praho/keys/`;
  - certbot's `letsencrypt/archive/`, `letsencrypt/keys/` and `letsencrypt/accounts/` (JWK account keys, which the
    PEM guard cannot see).
- **The guard:** it keeps any other staged PEM private key, text or binary, out of every commit, whether from apt, the
  daily timer, PRAHO or a hand-run `git commit`. It is installed in `commit.d` and `pre-commit.d`. It takes the
  file out of the index (a tracked file that gained a key stops being tracked, and history keeps only its key-free
  versions), excludes it in `.git/info/exclude` and lets the rest commit, so apt and PRAHO runs carry on. It reports the
  path on stderr, in syslog and in `/var/lib/praho-etckeeper/refused-keys`. Helper calls then print
  `refused-keys=N` and role runs list the paths. Add the path to `etckeeper_secret_patterns`, then clear that file.
- **Tracked, root-only (passwords):**
  - Virtualmin domain files;
  - `shadow`;
  - `mysql/debian.cnf`;
  - `/etc/praho-blesta-config`;
  - the CrowdSec credentials.

The history is as sensitive as `/etc` itself.

**Never pushed off the host.** It is still inside the provider's disk snapshots of the host, like the rest of `/etc`.

## Recording PRAHO runs

```
praho-etckeeper-commit [--generated|--explicit|--other...] before|after|baseline|bootstrap <playbook> <run id>
praho-etckeeper-commit [--recorded] panel <action> <domain> <event id> <event epoch>
```

The argv contract is append-only: new flags must be optional, and the helper ignores an unknown leading `--option`
with a notice. A newer playbook therefore never aborts on an older installed helper.

- `before`: commits earlier changes as `praho: before <playbook> <run id>` and opens the run's record in
  `/var/lib/praho-etckeeper/runs/`.
- `after`: commits the run's changes as `praho: <playbook> <run id>`. Without its own record it refuses before
  committing.
- **Open runs:** commits made while other runs are open list them in the body as possibly included.
- **The journal:** every call appends `head=<sha> result=…` to `/var/lib/praho-etckeeper/journal`, so a run's change
  set is `<before head>..<after head>`, including the apt and daily commits made during it. It keeps the newest 5,000
  lines. Panel recordings write to `panel-journal` instead, so a busy panel never pushes a run's lines out. Every
  append to either journal first ends a last line cut short by an earlier failed append, so each line stands whole.
- **Other writers:** while a package run or the daily autocommit is in progress, the helper records `deferred` and
  doesn't commit. It never waits. A deferred `after` keeps its record, and the next commit made here names it, then
  closes it. When another writer commits the same changes first, the result is `raced`, not an error.
- **Exit status:** exit 0 prints one line, `praho-etckeeper: <committed|clean|deferred|raced|absent|open> …`. Any error is
  non-zero and fails the task.

Platform's run id appears in its log line, `Running: <playbook> on <host> (run <id>)`, and `native.yml` uses its
operation token. A manual run without `-e praho_run_id=…` gets a `cli-<random>` id, chosen once per run with
`set_fact`. Re-running with the same explicit id supersedes the failed run's record (named in the commit, journalled
as `superseded`). Generated ids are never superseded: the hooks pass `--generated` or `--explicit`. A run resumed past
the chooser has no id: its after-step warns and continues, and its before-step refuses.

`after` never fails the play: the operation has happened. An error (no record after a `--start-at-task` run, a held
`index.lock`) is journalled as `result=error`, logged to syslog and printed as `praho-etckeeper: error after …`, with
the record left open. `before` waits up to 10 seconds for a held `index.lock`, then fails and reports the lock's age.

## Recording Virtualmin changes

Virtualmin's post-change dispatcher (`praho-usage-hook`) runs the operator's previous hook first. Then it writes the
hook's action and domain to `/var/lib/praho-etckeeper/panel/pending/<epoch>-<pid>` and returns. It does this only when
that queue exists, and never waits (ADR-0077 §7).
- **The units:**
  - `praho-etckeeper-panel.path` watches `pending` and `processing`, and starts `praho-etckeeper-panel.service`
    (oneshot, no start limit, 300-second timeout).
  - The service runs `/usr/local/sbin/praho-etckeeper-panel`.
  - `praho-etckeeper-panel.timer` starts the same service every five minutes.
- **One recording per hook:** the runner calls `praho-etckeeper-commit panel …` once per marker, oldest first. It
  commits only when `/etc` has changed since the previous commit. Two hooks close together can share one commit: the
  second finds nothing left and the journal says `clean`. The subject is
  `virtualmin: after <action> <domain> (every /etc change since <time>)` and the trailer is
  `PRAHO-Panel-Event: <event id>`. Results:
  - `committed`, `clean`, `raced`, or `captured` (the event is already recorded) retire the marker;
  - `deferred` (a package run, the daily commit, or a PRAHO run in progress that opened in the last six hours) or an
    error moves it to `deferred`, which the timer queues again after five minutes;
  - a marker a day old that was never recorded moves to `failed`, and so does anything in the queue that is not a
    marker. A completion record that is not a regular file is moved aside too, never followed or read.
- **Recorded once:** the helper writes `panel/done/<event id>` under the lock, right after its commit. A claim replayed
  after a crash is retired by that record, or by its trailer among the last 50 commits. Only a helper killed between
  its commit and its record, with 50 more commits before the replay, records an event twice (ADR-0077 §7).
- **Journalled before done:** the record reads `<time> <result> unjournalled` until the event's line is in
  `panel-journal`, then `<time> <result>`. Only that whole second form retires a claim: an empty or cut-short record
  counts as unjournalled, and the helper stops before it would install one. A failed append is an error: the claim is
  deferred, and the retry (`--recorded`) journals the stored outcome as `captured`. It never reads the tree or
  commits, and fails for a later retry if the record is gone. That retry runs whatever the claim's age, since it
  commits nothing. A claim a day old without a record never calls the helper: its trailer among the last 50 commits
  retires it, and otherwise it moves to `failed`.
- **Never held up:** the runner stops a slow helper after 270 seconds (SIGTERM to its process group, then SIGKILL),
  keeps the claim, and starts no claim after 180 seconds.

```
ls /var/lib/praho-etckeeper/panel/{pending,processing,deferred,failed}
journalctl -u praho-etckeeper-panel.service
cat /var/lib/praho-etckeeper/panel-journal
```

## Reading the history on a host

```
git -C /etc log --stat --since='2 days ago'
grep ' <run id> ' /var/lib/praho-etckeeper/journal
git -C /etc log <before head>..<after head> --stat
ls /var/lib/praho-etckeeper/runs/        # open runs; a dead one is stale after a day
```

## Reading the history from Platform

Drift attribution (ADR-0077 §6) reads this history: the files changed since the last clean observation, and the
commits that touched them, by subject and file name only.
- **Not installed by this role:** the explainer, `playbooks/files/praho-etckeeper-explain.py`, is shipped with each
  run, like the security inspector.
- **Read-only:** `GIT_OPTIONAL_LOCKS=0`. It never takes the recording lock or git's index lock, and it never commits.
- **Its own journal boundary:** the last `after virtualmin_harden.yml … result=committed|clean|raced`, or a
  `closed … result=deferred-closed` line.

## A host whose history already holds a key

The role refuses to adopt it. Choose one on the host, as root, with the key paths in hand:

1. **Re-initialise.** Move `/etc/.git` aside and re-run the role: it initialises a fresh repository and commits it at
   once through the private-key guard. History is lost. If you run `etckeeper init` by hand instead, follow it with
   `etckeeper commit "re-initialised"` before re-running the role, so the guard keeps unlisted keys out. Otherwise the
   role's history check finds them staged and names them as `(index) <path>`.
2. **Rewrite the history** with `git filter-repo --invert-paths --path <key path>` on `/etc/.git`. Then run
   `git -C /etc gc --prune=now`.

Re-run the role either way. PRAHO never rewrites a history itself.

A key the guard kept out was already written into `/etc/.git` as an unreachable object (root-only, in no commit). `git
gc` prunes it after two weeks, or prune it at once with `git -C /etc prune --expire=now`.
