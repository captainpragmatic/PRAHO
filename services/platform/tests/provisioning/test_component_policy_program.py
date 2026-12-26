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
# save-fail-<n>: the n-th save is lost (returns false); every save is also kept as saved-<n>.
our $saves = 0;
sub save_domain { $saves++; return 0 if -e "$root/save-fail-$saves"; write_kv("$root/domain", $_[0]); write_kv("$root/saved-$saves", $_[0]); return 1; }
our $usermodule = 'useradmin';
sub require_useradmin {}
sub foreign_call { return ({ user => 'customer', pass => (-e "$root/owner-locked" ? '!$6$live' : '$6$live') }); }
sub disable_unix { called('disable_unix'); return 0 if -e "$root/disable-fail-unix"; $_[0]->{'disabled_oldpass'} = '$6$live'; return 1; }
# A vhost's live disabled state, as Virtualmin's create_disable_directives leaves it: an AliasMatch to the disabled page.
sub mark_off { open(my $m, '>', "$root/vhost-off-$_[0]") or die; close $m; }
sub disable_web { called('disable_web'); mark_off($_[0]->{'web_port'}); return 1; }
# disable-fail-<feature>: that feature's native disable reports failure and leaves its vhost serving.
sub disable_ssl { called('disable_ssl'); return 0 if -e "$root/disable-fail-ssl"; mark_off($_[0]->{'web_sslport'}); return 1; }
sub require_apache {}
sub get_apache_virtual { my ($name, $port) = @_; return -e "$root/vhost-missing-$port" ? () : ("vhost", $port); }
# The template's disabled URL, as create_disable_directives redirects to it: with ${DOM} substituted.
sub get_template { return { disabled_url => 'https://disabled.example.net/${DOM}' }; }
sub substitute_domain_template { my ($text, $d) = @_; $text =~ s/\$\{DOM\}/$d->{'dom'}/g; return $text; }
sub disabled_website_html { return "/home/customer/public_html/disabled_by_virtualmin.html"; }
package apache;
sub find_directive {
    my ($name, $port) = @_;
    if ($name eq 'RedirectMatch') {
        open(my $f, '<', "$virtual_server::root/vhost-redirect-$port") or return ();
        chomp(my $value = <$f>);
        return ($value);
    }
    return () unless $name eq 'AliasMatch' && -e "$virtual_server::root/vhost-off-$port";
    return ('^/.*$ /home/customer/public_html/disabled_by_virtualmin.html');
}
package virtual_server;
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
sub run_post_actions { open(my $l, '>>', "$root/post-actions") or die; print $l "ran\n"; close $l; return !-e "$root/post-actions-fail"; }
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
            "home": "/home/customer", "unix": "1", "web": "1", "web_port": "80", "web_sslport": "443",
        }

    def vhost_disabled(self, port: str) -> None:
        (self.root / f"vhost-off-{port}").write_text("")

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
        self.vhost_disabled("80")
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
        self.vhost_disabled("80")
        (self.root / "owner-locked").write_text("")
        result = self.disable()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.domain_record()["disabled"], "unix,web")

    def test_a_listed_web_the_stopped_enable_already_reopened_is_disabled_again(self) -> None:
        # The owner is open, so the enable got past enable_unix; it also reopened the vhost before it saved the
        # record, which still lists web. The live vhost decides, not the list.
        self.write_domain(disabled="unix,web")
        result = self.disable()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), ["disable_unix", "disable_web"])
        self.assertEqual(self.domain_record()["disabled"], "unix,web")

    def test_a_retry_after_a_containment_that_stopped_before_its_record_save_disables_nothing_twice(self) -> None:
        # The first containment locked the owner and disabled the vhost, then died before saving the record.
        self.write_domain(disabled="")
        (self.root / "owner-locked").write_text("")
        self.vhost_disabled("80")
        result = self.disable()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.domain_record()["disabled"], "unix,web")

    def test_an_already_disabled_vhost_the_record_does_not_list_is_listed_without_disabling_it_again(self) -> None:
        self.write_domain(disabled="unix")
        (self.root / "owner-locked").write_text("")
        self.vhost_disabled("80")
        result = self.disable()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.domain_record()["disabled"], "unix,web")

    def test_a_configured_vhost_that_cannot_be_found_is_never_counted_as_disabled(self) -> None:
        self.write_domain(disabled="unix")
        (self.root / "owner-locked").write_text("")
        (self.root / "vhost-missing-80").write_text("")
        result = self.disable()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.domain_record()["disabled"], "unix")

    def test_a_missing_vhost_never_stops_the_owner_being_locked_first(self) -> None:
        # Containment still fails overall, but only after the owner's login is locked and that progress is saved.
        self.write_domain(disabled="")
        (self.root / "vhost-missing-80").write_text("")
        result = self.disable()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.calls(), ["disable_unix"])
        self.assertEqual(self.domain_record()["disabled"], "unix")

    def test_an_unresolved_vhost_still_applies_the_disable_of_the_vhost_that_was_found(self) -> None:
        # Web cannot be found, ssl serves: ssl is disabled, and its pending Apache reload runs before the failure.
        self.write_domain(disabled="", ssl="1")
        (self.root / "vhost-missing-80").write_text("")
        result = self.disable()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.calls(), ["disable_unix", "disable_ssl"])
        self.assertTrue((self.root / "post-actions").exists())
        self.assertIn("cannot find the web vhost", result.stderr)
        self.assertEqual(self.domain_record()["disabled"], "ssl,unix")

    def test_failed_post_actions_on_that_path_are_reported(self) -> None:
        self.write_domain(disabled="", ssl="1")
        (self.root / "vhost-missing-80").write_text("")
        (self.root / "post-actions-fail").write_text("")
        result = self.disable()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("post-actions failed", result.stderr)

    def write_redirect(self, port: str, value: str) -> None:
        (self.root / f"vhost-redirect-{port}").write_text(value + "\n")

    def test_a_customers_own_site_wide_redirect_is_serving_and_gets_disabled(self) -> None:
        self.write_domain(disabled="unix")
        (self.root / "owner-locked").write_text("")
        self.write_redirect("80", "^/.*$ https://elsewhere.example.org/")
        result = self.disable()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), ["disable_web"])

    def test_virtualmins_own_disable_redirect_is_recognised_as_disabled(self) -> None:
        self.write_domain(disabled="unix")
        (self.root / "owner-locked").write_text("")
        self.write_redirect("80", "^/.*$ https://disabled.example.net/example.test")
        result = self.disable()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.domain_record()["disabled"], "unix,web")

    def test_a_failed_ssl_disable_after_web_saves_the_web_progress_and_applies_it_before_failing(self) -> None:
        # The owner is already locked; web disables, then ssl fails. Web's disable is recorded and its pending Apache
        # reload runs, so Apache stops serving the old HTTP configuration; ssl is not listed.
        self.write_domain(disabled="unix", ssl="1")
        (self.root / "owner-locked").write_text("")
        (self.root / "disable-fail-ssl").write_text("")
        result = self.disable()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("could not disable ssl", result.stderr)
        self.assertEqual(self.calls(), ["disable_web", "disable_ssl"])
        self.assertEqual(self.domain_record()["disabled"], "unix,web")
        self.assertTrue((self.root / "post-actions").exists())

    def test_failed_post_actions_after_a_per_feature_disable_fail_the_callback(self) -> None:
        self.write_domain(disabled="unix")
        (self.root / "owner-locked").write_text("")
        (self.root / "post-actions-fail").write_text("")
        result = self.disable()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("post-actions failed", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_failed_post_actions_after_a_whole_disable_fail_the_callback(self) -> None:
        self.write_domain(disabled="")
        (self.root / "post-actions-fail").write_text("")
        result = self.disable()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("post-actions failed", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_a_failed_owner_lock_still_disables_the_serving_website_and_is_reported(self) -> None:
        # A partial containment: web listed, then the owner reopened and unix fails. Ssl still serves and is disabled;
        # unix is not listed, so a retry locks the owner, and the failure is reported after ssl's reload.
        self.write_domain(disabled="web", ssl="1")
        self.vhost_disabled("80")
        (self.root / "disable-fail-unix").write_text("")
        result = self.disable()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("could not disable unix", result.stderr)
        self.assertEqual(self.calls(), ["disable_unix", "disable_ssl"])
        self.assertEqual(self.domain_record()["disabled"], "ssl,web")
        self.assertTrue((self.root / "post-actions").exists())

    def test_a_listed_feature_whose_disable_fails_is_no_longer_listed(self) -> None:
        # A stopped enable reopened ssl and the owner while the record still lists both; both disables fail. The saved
        # record names only what is disabled now: web.
        self.write_domain(disabled="ssl,unix,web", ssl="1")
        self.vhost_disabled("80")
        (self.root / "disable-fail-ssl").write_text("")
        (self.root / "disable-fail-unix").write_text("")
        result = self.disable()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.calls(), ["disable_unix", "disable_ssl"])
        self.assertEqual(self.domain_record()["disabled"], "web")
        self.assertTrue((self.root / "post-actions").exists())

    def test_the_owner_checkpoint_never_lists_a_vhost_that_still_serves(self) -> None:
        # A stopped enable reopened ssl and the owner while the record lists everything. The owner locks and its
        # checkpoint is saved; ssl then fails and the final save is lost. The record left behind must not claim ssl.
        self.write_domain(disabled="ssl,unix,web", ssl="1")
        self.vhost_disabled("80")
        (self.root / "disable-fail-ssl").write_text("")
        (self.root / "save-fail-2").write_text("")
        result = self.disable()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.calls(), ["disable_unix", "disable_ssl"])
        self.assertEqual(self.domain_record()["disabled"], "unix,web")
