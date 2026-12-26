"""The component policy callback (praho-component-policy.pl) against a native library that behaves like Virtualmin's."""

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase

POLICY = Path(settings.BASE_DIR) / "infrastructure/ansible/playbooks/files/praho-component-policy.pl"

# As Virtualmin 8.3.0 does: disable_virtual_server runs each feature's disable whatever the record says, and
# disable_unix saves the owner's current password and shell as what enable restores, then locks the login.
NATIVE = r"""
package virtual_server;
our $root = $ENV{'FIXTURE_ROOT'};
our $usermodule = 'useradmin';
sub read_kv { my ($p) = @_; my %h; open(my $f, '<', $p) or return undef; while (<$f>) { chomp; my ($k, $v) = split(/=/, $_, 2); $h{$k} = $v; } return \%h; }
sub write_kv { my ($p, $h) = @_; open(my $f, '>', $p) or die; print $f map { "$_=$h->{$_}\n" } sort keys %$h; close $f; }
sub lock_domain {}
sub unlock_domain {}
sub get_domain { return read_kv("$root/domain"); }
sub save_domain { write_kv("$root/domain", $_[0]); return 1; }
sub require_useradmin {}
sub foreign_call { my $u = read_kv("$root/owner"); return ({ %$u }); }
sub get_common_available_shells { return ({ shell => '/usr/sbin/nologin' }); }
sub disable_virtual_server {
    my ($d) = @_;
    my $u = read_kv("$root/owner");
    $d->{'disabled_oldpass'} = $u->{'pass'};
    if ($u->{'shell'} ne '/usr/sbin/nologin') { $d->{'disabled_shell'} = $u->{'shell'}; } else { delete($d->{'disabled_shell'}); }
    $u->{'pass'} = '!'; $u->{'shell'} = '/usr/sbin/nologin';
    write_kv("$root/owner", $u);
    $d->{'disabled'} = 'unix,web';
    save_domain($d);
    # Virtualmin unlocks the domain inside disable_virtual_server: another writer can change the record now.
    if (-e "$root/concurrent-writer") { my $fresh = read_kv("$root/domain"); $fresh->{'owner'} = 'Changed meanwhile'; write_kv("$root/domain", $fresh); }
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
            "home": "/home/customer", "unix": "1", "web": "1", "disabled": "",
        }

    def write(self, name: str, values: dict[str, str]) -> None:
        (self.root / name).write_text("".join(f"{key}={value}\n" for key, value in sorted(values.items())))

    def read(self, name: str) -> dict[str, str]:
        return dict(line.split("=", 1) for line in (self.root / name).read_text().splitlines())

    def disable(self) -> subprocess.CompletedProcess[str]:
        request = {"domain_id": "987654321", "domain": "example.test", "owner": "customer", "uid": "1201", "gid": "1201", "enabled": False}
        perl = shutil.which("perl") or "/usr/bin/perl"
        return subprocess.run(  # noqa: S603 -- the program this test wrote
            [perl, str(self.program)], input=json.dumps(request), capture_output=True, text=True, check=False,
            env={"FIXTURE_ROOT": str(self.root), "PATH": "/usr/bin:/bin"},
        )

    def test_a_first_disable_saves_the_owners_password_and_shell_for_the_enable(self) -> None:
        self.write("domain", self.domain)
        self.write("owner", {"user": "customer", "pass": "$6$original", "shell": "/bin/bash"})
        result = self.disable()
        self.assertEqual(result.returncode, 0, result.stderr)
        domain = self.read("domain")
        self.assertEqual((domain["disabled_oldpass"], domain["disabled_shell"]), ("$6$original", "/bin/bash"))

    def test_a_retried_disable_on_a_locked_owner_keeps_the_password_and_shell_saved_before(self) -> None:
        # An earlier disable locked the owner and saved what to restore, then stopped before the record said disabled.
        self.write("domain", {**self.domain, "disabled_oldpass": "$6$original", "disabled_shell": "/bin/bash"})
        self.write("owner", {"user": "customer", "pass": "!", "shell": "/usr/sbin/nologin"})
        result = self.disable()
        self.assertEqual(result.returncode, 0, result.stderr)
        domain = self.read("domain")
        self.assertEqual((domain["disabled_oldpass"], domain["disabled_shell"]), ("$6$original", "/bin/bash"))
        self.assertEqual(domain["disabled"], "unix,web")

    def test_the_kept_values_are_written_into_the_record_as_it_is_now_not_over_another_writers_change(self) -> None:
        self.write("domain", {**self.domain, "disabled_oldpass": "$6$original", "disabled_shell": "/bin/bash"})
        self.write("owner", {"user": "customer", "pass": "!", "shell": "/usr/sbin/nologin"})
        (self.root / "concurrent-writer").write_text("")
        result = self.disable()
        self.assertEqual(result.returncode, 0, result.stderr)
        domain = self.read("domain")
        self.assertEqual(domain["owner"], "Changed meanwhile")
        self.assertEqual((domain["disabled_oldpass"], domain["disabled_shell"]), ("$6$original", "/bin/bash"))
