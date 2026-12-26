"""The component policy callback (praho-component-policy.pl) against a native library that records what it disables."""

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase

POLICY = Path(settings.BASE_DIR) / "infrastructure/ansible/playbooks/files/praho-component-policy.pl"

# Records each native call. As Virtualmin 8.3.0 does, disable_virtual_server disables every requested feature whatever
# the record says and then writes the record's disabled list from what it disabled; try_function calls one feature's
# function.
NATIVE = r"""
package virtual_server;
our $root = $ENV{'FIXTURE_ROOT'};
sub read_kv { my ($p) = @_; my %h; open(my $f, '<', $p) or return undef; while (<$f>) { chomp; my ($k, $v) = split(/=/, $_, 2); $h{$k} = $v; } return \%h; }
sub write_kv { my ($p, $h) = @_; open(my $f, '>', $p) or die; print $f map { "$_=$h->{$_}\n" } sort keys %$h; close $f; }
sub called { open(my $l, '>>', "$root/calls") or die; print $l "@_\n"; close $l; }
sub lock_domain {}
sub unlock_domain {}
sub get_domain { return read_kv("$root/domain"); }
sub save_domain { write_kv("$root/domain", $_[0]); return 1; }
our $usermodule = 'useradmin';
sub require_useradmin {}
sub foreign_call { return ({ user => 'customer', pass => (-e "$root/owner-locked" ? '!$6$live' : '$6$live') }); }
sub disable_unix { called('disable_unix'); $_[0]->{'disabled_oldpass'} = '$6$live'; return 1; }
sub disable_web { called('disable_web'); return 1; }
sub disable_ssl { called('disable_ssl'); return 1; }
sub try_function { my ($feature, $function, $d) = @_; no strict 'refs'; my $ok = &{"virtual_server::$function"}($d); return (1, $ok); }
sub disable_virtual_server {
    my ($d, $reason, $why, $only) = @_;
    called('disable_virtual_server', @$only);
    my @disabled = grep { $d->{$_} } @$only;
    called("disable_$_") for @disabled;
    $d->{'disabled'} = join(',', @disabled);
    save_domain($d);
    return undef;
}
sub enable_virtual_server { return undef; }
sub run_post_actions { return 1; }
1;
"""


class ComponentPolicyProgramTests(SimpleTestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "virtual-server-lib.pl").write_text(NATIVE)
        source = POLICY.read_text()
        for old, new in (
            ('die "Component policy requires root" unless $> == 0;', ""),
            ("chdir('/usr/share/webmin/virtual-server')", f"chdir('{self.root}')"),
        ):
            self.assertIn(old, source)
            source = source.replace(old, new)
        self.program = self.root / "policy.pl"
        self.program.write_text(source)
        self.domain = {
            "id": "987654321", "dom": "example.test", "user": "customer", "uid": "1201", "gid": "1201",
            "home": "/home/customer", "unix": "1", "web": "1",
        }

    def write_domain(self, **fields: str) -> None:
        values = {**self.domain, **fields}
        (self.root / "domain").write_text("".join(f"{key}={value}\n" for key, value in sorted(values.items())))

    def domain_record(self) -> dict[str, str]:
        return dict(line.split("=", 1) for line in (self.root / "domain").read_text().splitlines())

    def calls(self) -> list[str]:
        path = self.root / "calls"
        return path.read_text().splitlines() if path.exists() else []

    def disable(self) -> subprocess.CompletedProcess[str]:
        request = {"domain_id": "987654321", "domain": "example.test", "owner": "customer", "uid": "1201", "gid": "1201", "enabled": False}
        perl = shutil.which("perl") or "/usr/bin/perl"
        return subprocess.run(  # noqa: S603 -- the program this test wrote
            [perl, str(self.program)], input=json.dumps(request), capture_output=True, text=True, check=False,
            env={"FIXTURE_ROOT": str(self.root), "PATH": "/usr/bin:/bin"},
        )

    def test_an_enabled_record_is_disabled_whole(self) -> None:
        self.write_domain(disabled="")
        result = self.disable()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls()[0], "disable_virtual_server unix web ssl")
        self.assertEqual(self.domain_record()["disabled"], "unix,web")

    def test_a_record_still_disabled_after_a_stopped_enable_disables_only_the_reopened_owner(self) -> None:
        # The enable stopped after enable_unix reopened the owner's login and before the record was saved: web is still
        # disabled and must not be disabled a second time.
        self.write_domain(disabled="unix,web")
        result = self.disable()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), ["disable_unix"])
        record = self.domain_record()
        self.assertEqual(record["disabled"], "unix,web")
        self.assertEqual(record["disabled_oldpass"], "$6$live")

    def test_a_retry_after_a_failed_web_disable_disables_web_and_leaves_the_locked_owner_alone(self) -> None:
        # An earlier containment locked the owner and then failed on web: the record lists unix only. Disabling unix
        # again would save the lock string as the password to restore.
        self.write_domain(disabled="unix")
        (self.root / "owner-locked").write_text("")
        result = self.disable()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), ["disable_web"])
        self.assertEqual(self.domain_record()["disabled"], "unix,web")

    def test_a_locked_owner_missing_from_the_record_is_listed_without_disabling_it_again(self) -> None:
        self.write_domain(disabled="web")
        (self.root / "owner-locked").write_text("")
        result = self.disable()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.domain_record()["disabled"], "unix,web")
