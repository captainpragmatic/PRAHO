#!/bin/bash
# Whether a backup writer may still hold a staged archive (#428).
#
# Run by virtualmin_remote_cleanup.yml as root when refuse_while_writing is set, before the exact
# archive and its .dom/.info sidecars are removed. A backup-domain call PRAHO stopped waiting for
# keeps running on the node, so the removal must wait until nothing can still be writing them.
#
# Prints exactly one line and exits 0 only for the first:
#   PRAHO_ARCHIVE_IDLE            no backup program runs and nothing holds the archive or a sidecar
#   PRAHO_ARCHIVE_BUSY <reason>   anything else, including a process table it cannot read
#
# The matching is the write barrier's (praho-write-barrier.sh, domain_operations): remote.cgi and
# the native program it runs cannot be attributed to an archive, so any of them means busy. It
# reads command lines from the process table rather than ps, so PRAHO_PROC_ROOT can stand in for
# /proc in tests.
set -u

PROC_ROOT=${PRAHO_PROC_ROOT:-/proc}
ARCHIVE=${PRAHO_ARCHIVE_PATH:-}

busy() {
  printf 'PRAHO_ARCHIVE_BUSY %s\n' "$1"
  exit 3
}

[[ $ARCHIVE =~ ^/[A-Za-z0-9/_.-]+$ && $ARCHIVE != *..* ]] || busy invalid_path
[[ -d $PROC_ROOT ]] || busy no_process_table

shopt -s nullglob
processes=("$PROC_ROOT"/[0-9]*)
((${#processes[@]} > 0)) || busy no_process_table

writer='virtual-server/(remote[.]cgi|backup-domain[.]pl)([[:space:]]|$)'
for process in "${processes[@]}"; do
  pid=${process##*/}
  [[ $pid =~ ^[0-9]+$ ]] || continue
  if ! arguments=$({ tr '\0' ' ' <"$process/cmdline"; } 2>/dev/null); then
    # A process can end between the glob and the read; one still there that cannot be read is unknown.
    [[ -d $process ]] || continue
    busy "unreadable_process $pid"
  fi
  [[ ! $arguments =~ $writer ]] || busy "backup_running $pid"

  descriptors=$process/fd
  if [[ ! -d $descriptors || ! -r $descriptors || ! -x $descriptors ]]; then
    [[ -d $process ]] || continue
    busy "unreadable_descriptors $pid"
  fi
  for descriptor in "$descriptors"/*; do
    if ! target=$(readlink -- "$descriptor" 2>/dev/null); then
      # Only a descriptor that closed between the glob and the read is benign; any other failure is unknown.
      [[ -e $descriptor || -L $descriptor ]] || continue
      busy "unreadable_descriptor $pid"
    fi
    case $target in
      "$ARCHIVE" | "$ARCHIVE.dom" | "$ARCHIVE.info") busy "archive_open $pid" ;;
    esac
  done
done

printf 'PRAHO_ARCHIVE_IDLE\n'
