"""Exercise the real tenant baseline program against a substituted native Virtualmin boundary.

Only root identity, filesystem locations, the passwd lookup and usermod are substituted. Template,
account and dispatcher logic run unmodified.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import signal
import subprocess
import tempfile
import time
from pathlib import Path
from typing import ClassVar

from django.test import SimpleTestCase

FILES = Path(__file__).resolve().parents[2] / "infrastructure/ansible/playbooks/files"
SOURCE = FILES / "praho-tenant-policy.pl"


def passwd_record(name: str, uid: int | str, gid: int | str, gecos: str, home: str, shell: str) -> str:  # noqa: PLR0913 -- one argument per passwd field
    """One /etc/passwd line for the fixture, built from its fields (the shadowed password field is "x")."""
    return ":".join((name, "x", str(uid), str(gid), gecos, home, shell)) + "\n"
HOOK = FILES / "praho-usage-hook"
CONTROLS = {
    "templates",
    "shell",
    "gecos",
    "cgi",
    "htaccess",
    "php_pool",
    "files",
    "logs",
    "suid",
    "kernel",
    "update_safety",
    "dispatcher",
}

NATIVE = r"""
use JSON::PP ();
our (%config, $module_config_directory, $templates_dir, $custom_fields_file, $domains_dir, @list_templates_cache);
my $root = $ENV{'PRAHO_NATIVE_FIXTURE'};
$module_config_directory = "$root/native";
$templates_dir = "$module_config_directory/templates";
$custom_fields_file = "$module_config_directory/custom-fields";
$domains_dir = "$module_config_directory/domains";
sub read_file {
    my ($path, $hash) = @_;
    open(my $f, '<', $path) or return 0;
    while (my $line = <$f>) { chomp $line; my ($k, $v) = split(/=/, $line, 2); $hash->{$k} = $v if defined $v; }
    close $f;
    return 1;
}
sub write_file {
    my ($path, $hash) = @_;
    open(my $f, '>', $path) or die; print $f map { "$_=$hash->{$_}\n" } sort keys %$hash; close $f or die;
}
sub save_module_config { write_file("$module_config_directory/config", $_[0]); %config = %{$_[0]}; }
sub read_file_contents { open(my $f, '<', $_[0]) or return undef; local $/; return <$f>; }
sub lock_file { open(my $l, '>>', "$root/locks") or die; print $l "lock $_[0]\n"; close $l; }
sub unlock_file {
    open(my $l, '>>', "$root/locks") or die; print $l "unlock $_[0]\n"; close $l;
    main::fake_drop_lock($_[0]) if -e "$root/real-locks";
}
sub list_custom_fields {
    my @rv;
    open(my $f, '<', $custom_fields_file) or return ();
    while (my $line = <$f>) {
        chomp $line; my @a = split(/:/, $line, 6);
        push @rv, {name => $a[0], type => $a[1], opts => $a[2], desc => $a[3], show => $a[4], visible => $a[5]};
    }
    return @rv;
}
sub save_custom_fields {
    open(my $f, '>', $custom_fields_file) or die;
    print $f join(':', @$_{qw(name type opts desc show visible)}), "\n" for @{$_[0]};
    close $f or die;
}
sub get_domain {
    my ($id) = @_;
    my %d; read_file("$domains_dir/$id", \%d) or return undef;
    return \%d;
}
sub list_domains {
    opendir(my $dir, $domains_dir) or return ();
    return map { get_domain($_) } sort grep { /^\d+$/ } readdir($dir);
}
# Webmin's lock_file, for a test that needs real contention: wait while a live process holds the file, then hold it.
sub main::fake_take_lock {
    my ($file) = @_;
    my $until = time() + 10;
    while (open(my $l, '<', "$file.lock")) {
        my $pid = int(<$l> // 0);
        close $l;
        last unless $pid && $pid != $$ && kill(0, $pid);
        die "fixture: still waiting for $file after 10 s\n" if time() >= $until;
        select(undef, undef, undef, 0.05);
    }
    open(my $l, '>', "$file.lock") or die; print $l "$$\n"; close $l;
    # As Webmin records what this process holds.
    $main::locked_file_list{$file} = 0;
}
sub main::fake_drop_lock {
    my ($file) = @_;
    open(my $l, '<', "$file.lock") or return;
    my $pid = int(<$l> // 0);
    close $l;
    unlink("$file.lock") if $pid == $$;
    delete $main::locked_file_list{$file};
}
sub lock_domain {
    my $id = ref($_[0]) ? $_[0]->{'id'} : $_[0];
    # A repair unit's timeout, killing the run in the middle of this account.
    POSIX::_exit(137) if -e "$root/killed-at-$id";
    if (-e "$root/real-locks") {
        # Recorded when the repair would block here behind a live holder instead of backing off.
        # A native operation can take the domain between the repair's look and this call.
        if (-x "$root/before-lock-domain" && !-e "$root/before-lock-domain-ran") {
            open(my $r, '>', "$root/before-lock-domain-ran") or die; close $r;
            system('/bin/sh', "$root/before-lock-domain");
        }
        if (open(my $l, '<', "$domains_dir/$id.lock")) {
            my $pid = int(<$l> // 0);
            close $l;
            if ($pid && $pid != $$ && kill(0, $pid)) { open(my $b, '>', "$root/lock-domain-blocked") or die; close $b; }
        }
        main::fake_take_lock("$domains_dir/$id");
    }
    lock_file("$domains_dir/$id");
}
sub unlock_domain {
    my $id = ref($_[0]) ? $_[0]->{'id'} : $_[0];
    main::fake_drop_lock("$domains_dir/$id") if -e "$root/real-locks";
    unlock_file("$domains_dir/$id");
}

sub save_domain { write_file("$domains_dir/$_[0]->{'id'}", $_[0]); }
sub write_file_contents { open(my $f, '>', $_[0]) or die; print $f $_[1]; close $f or die; }
sub require_apache {}
# A test can change the tree while the repair waits for the web lock.
sub obtain_lock_web {
    system('/bin/sh', "$root/while-waiting") if -x "$root/while-waiting";
    return unless -e "$root/real-locks";
    main::fake_take_lock("$domains_dir/$_[0]->{'id'}");
    main::fake_take_lock(get_website_file($_[0]));
}
sub release_lock_web {
    if (-e "$root/real-locks") {
        main::fake_drop_lock(get_website_file($_[0]));
        main::fake_drop_lock("$domains_dir/$_[0]->{'id'}");
    }
    # A test can start a native operation the moment the repair lets go of its web locks.
    system('/bin/sh', "$root/after-web-release") if -x "$root/after-web-release";
}
sub register_post_action { open(my $l, '>>', "$root/post-actions") or die; print $l "registered\n"; close $l; }
sub run_post_actions {}
sub restart_apache {
    open(my $l, '>>', "$root/reloads") or die; print $l "reload\n"; close $l;
    return !-e "$root/reload-fails";
}
sub public_html_dir { return "$_[0]->{'home'}/public_html"; }
my %fake_rows;
sub main::fake_reset {
    my ($name) = @_;
    open(my $f, '<', "$root/$name") or do { $fake_rows{$name} = []; return; };
    $fake_rows{$name} = [map { chomp; [split(/:/, $_, -1)] } <$f>];
}
sub main::fake_find {
    my ($name, $index, $value) = @_;
    open(my $f, '<', "$root/$name") or return ();
    while (my $line = <$f>) { chomp $line; my @row = split(/:/, $line, -1); return @row[0 .. 3] if $row[$index] eq $value; }
    return ();
}
sub main::fake_next {
    my ($name) = @_;
    my $row = shift(@{$fake_rows{$name} || []}) or return ();
    # getpwent: name, passwd, uid, gid, ...; getgrent: name, passwd, gid, members.
    return $name eq 'passwd' ? @$row[0, 1, 2, 3] : @$row[0, 1, 2, 3];
}
sub get_website_file { return "$root/vhosts/$_[0]->{'id'}-80.json"; }
sub test_lock {
    my ($file) = @_;
    open(my $l, '<', "$file.lock") or return undef;
    my $pid = int(<$l> // 0);
    return $pid && kill(0, $pid) ? $pid : undef;
}
sub get_domain_php_mode { return $_[0]->{'fake_php'} // 'fpm'; }
sub get_system_hostname { return $_[1] ? ($ENV{'FAKE_FQDN'} // 'node.example.test') : ($ENV{'FAKE_HOSTNAME'} // $ENV{'FAKE_FQDN'} // 'node.example.test'); }
sub get_php_fpm_config { return {dir => "$root/pools", shortversion => '8.2'}; }
sub get_php_fpm_config_value {
    my ($d, $name) = @_;
    open(my $f, '<', "$root/pools/$d->{'id'}.conf") or return undef;
    while (my $line = <$f>) { return $2 if $line =~ /^\s*(\S+)\s*=\s*(.*?)\s*$/ && $1 eq $name; }
    return undef;
}
sub save_php_fpm_config_value {
    my ($d, $name, $value) = @_;
    my $file = "$root/pools/$d->{'id'}.conf";
    my @lines = do { open(my $f, '<', $file) or die; <$f> };
    my $found = 0;
    for (@lines) { if (/^\s*(\S+)\s*=/ && $1 eq $name) { $_ = "$name = $value\n"; $found = 1; } }
    push @lines, "$name = $value\n" unless $found;
    write_file_contents($file, join('', @lines));
    return 1;
}
sub unflush_file_lines {}
sub restart_php_fpm_server {
    open(my $l, '>>', "$root/fpm-reloads") or die; print $l "reload\n"; close $l;
    return !-e "$root/fpm-fails";
}
sub get_domain_cgi_mode { return $_[0]->{'fake_cgi'} || undef; }
sub save_domain_cgi_mode {
    my ($d, $mode) = @_; $d->{'fake_cgi'} = $mode; save_domain($d);
    system('/bin/sh', "$root/after-cgi-change") if -x "$root/after-cgi-change";
    return undef;
}
sub get_apache_virtual {
    my ($name, $port) = @_;
    my ($d) = grep { $_->{'dom'} eq $name } list_domains();
    my $file = "$root/vhosts/$d->{'id'}-$port.json";
    return () unless -f $file;
    my $members = JSON::PP::decode_json(read_file_contents($file));
    $members->{'file'} = $file;
    return ({file => $file, line => 0}, $members);
}
sub flush_file_lines {
    my ($file) = @_;
    my $members = $main::vhost_cache{$file} or return;
    my %copy = %$members; delete $copy{'file'};
    write_file_contents($file, JSON::PP->new->canonical->encode(\%copy));
}
package apache;
sub get_config { return []; }
sub find_httpd_conf { return ("$ENV{'PRAHO_NATIVE_FIXTURE'}/httpd.conf"); }
sub find_directive_struct {
    my ($n, $v) = @_;
    $main::vhost_cache{$v->{'file'}} = $v;
    return map { {words => [$_], members => {__vhost => $v, __dir => $_}} } @{$v->{'dirs'}};
}
sub save_directive_struct { my ($old, $new, $v) = @_; $v->{'dirs'} = [grep { $_ ne $old->{'words'}->[0] } @{$v->{'dirs'}}]; }
sub find_directive {
    my ($n, $v) = @_;
    if ($v->{'__dir'}) { return @{(($v->{'__vhost'}->{lc($n)} || {})->{$v->{'__dir'}}) || []}; }
    $main::vhost_cache{$v->{'file'}} = $v;
    return @{$v->{lc($n)} || []} if $n =~ /Log\z/;
    return @{$v->{'scriptalias'} || []};
}
sub save_directive {
    my ($n, $values, $v) = @_;
    if ($v->{'__dir'}) { $v->{'__vhost'}->{lc($n)}->{$v->{'__dir'}} = [@$values]; return; }
    $v->{'scriptalias'} = [@$values];
}
sub test_config { return -e "$ENV{'PRAHO_NATIVE_FIXTURE'}/apache-refuses" ? 'refused' : undef; }
sub flush_config_cache {}
package virtual_server;
read_file("$module_config_directory/config", \%config);
1;
"""

# usermod substitute: edits the fixture passwd file the substituted getpwnam reads.
USERMOD = r"""#!/usr/bin/perl
use strict; use warnings;
my $root = $ENV{'PRAHO_NATIVE_FIXTURE'};
if (-e "$root/usermod-fails") {
    if (-e "$root/holder-at-failure") {
        # Another process takes the user database just as this fails, for a reason of its own.
        my $pid = fork() // die;
        if (!$pid) { close(STDOUT); close(STDERR); exec('/bin/sleep', '3'); }
        open(my $l, '>', "$root/etc/passwd.lock") or die; print $l "$pid\n"; close $l;
    }
    print STDERR "usermod: user udbf is currently used by process 1\n";
    exit(9);
}
# As shadow does through gettext: its words follow the caller's locale, unless that locale is C.
sub refusal {
    my ($db) = @_;
    my $locale = $ENV{'LC_ALL'} || $ENV{'LC_MESSAGES'} || $ENV{'LANG'} || 'C';
    return "usermod: cannot lock /etc/$db; try again later.\n" if $locale =~ /\A(?:C|POSIX)(?:\.|\z)/;
    return "usermod: nu se poate bloca /etc/$db; incercati din nou mai tarziu.\n" if ($ENV{'LANGUAGE'} || $locale) =~ /\Aro/;
    return "usermod: cannot lock /etc/$db; try again later.\n";
}
if (-e "$root/refuse-always") { print STDERR refusal('passwd'); exit(1); }
# shadow's refusal with no holder left to see: only its own words say the user database was locked.
if (-e "$root/refuse-at-usermod") { unlink("$root/refuse-at-usermod"); print STDERR refusal('passwd'); exit(1); }
# As shadow does: a user-database lock file naming a live process (Webmin's lock_file) refuses the change at once.
for my $db (qw(passwd shadow group gshadow)) {
    open(my $l, '<', "$root/etc/$db.lock") or next;
    my $pid = int(<$l> // 0);
    if ($pid && kill(0, $pid)) { print STDERR refusal($db); exit(1); }
}
if (-e "$root/event-during-repair") { open(my $m, '>', "$root/tenant/dirty/" . `cat $root/event-during-repair`) or die; close $m; }
my ($flag, $value, $user) = @ARGV;
my $field = $flag eq '-s' ? 6 : $flag eq '-c' ? 4 : die "unsupported flag\n";
open(my $in, '<', "$root/passwd") or die; my @lines = <$in>; close $in;
for (@lines) { my @f = split(/:/, $_, -1); chomp $f[-1]; if ($f[0] eq $user) { $f[$field] = $value; $_ = join(':', @f) . "\n"; } }
open(my $out, '>', "$root/passwd") or die; print $out @lines; close $out;
open(my $log, '>>', "$root/usermod-calls") or die; print $log "@ARGV\n"; close $log;
"""

PASSWD_LOOKUP = r"""sub tenant_user {
    my ($domain) = @_;
    open(my $f, '<', "$ENV{'PRAHO_NATIVE_FIXTURE'}/passwd") or return [];
    while (my $line = <$f>) {
        chomp $line; my @f = split(/:/, $line, -1);
        # getpwnam order: name, passwd, uid, gid, quota, comment, gcos, dir, shell
        return [$f[0], $f[1], $f[2], $f[3], '', '', $f[4], $f[5], $f[6]] if $f[0] eq $domain->{'user'};
    }
    return [];
}"""


# An idle budget an interleaving test can finish in on a loaded machine.
SLOW = {"FAKE_IDLE_SECONDS": "10"}


class TenantPolicyProgramTests(SimpleTestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()  # no linked ancestor, as on a node
        self.native = self.root / "native"
        (self.native / "templates").mkdir(parents=True)
        (self.native / "domains").mkdir()
        (self.root / "usage").mkdir()
        self.hook = self.root / "praho-usage-hook"
        self.hook.write_bytes(HOOK.read_bytes())
        self.hook.chmod(0o700)
        self.write_config({"hashpass": "1", "defushell": "none", "shell": "/dev/null", "post_command": str(self.hook)})
        (self.root / "passwd").write_text("")
        usermod = self.root / "usermod"
        usermod.write_text(USERMOD)
        usermod.chmod(0o755)
        systemctl = self.root / "systemctl"
        systemctl.write_text(
            f'#!/bin/sh\nif [ "$*" = "show apache2.service -p MainPID --value" ]; then echo 4242; exit 0; fi\n'
            f'if [ "$1 $3 $4" = "show -p LoadState" ]; then cat "{self.root}/load-$2" 2>/dev/null || echo loaded; exit 0; fi\n'
            f'if [ "$1" = show ]; then cat "{self.root}/apache-umask" 2>/dev/null || echo 0022; exit 0; fi\n'
            f'if [ "$1" = is-enabled ]; then cat "{self.root}/enabled-$2" 2>/dev/null || echo disabled; exit 0; fi\n'
            f'[ "$*" = "is-active --quiet praho-tenant-repair.path" ] && {{ [ ! -e {self.root}/trigger-stopped ]; exit; }}\n'
            f'[ "$1 $2" = "is-active --quiet" ] && {{ [ -e "{self.root}/active-$3" ]; exit; }}\n'
            f'if [ "$1" = list-units ]; then [ -e "{self.root}/armed-resume" ] && echo "praho-apt-resume-17.timer loaded active waiting x"; exit 0; fi\n'
            f'exit 1\n'
        )
        systemctl.chmod(0o755)
        apt_config = self.root / "apt-config"
        apt_config.write_text(f'#!/bin/sh\n[ -e "{self.root}/apt-config-fails" ] && exit 100\ncat "{self.root}/apt-blacklist" 2>/dev/null\nexit 0\n')
        apt_config.chmod(0o755)
        dpkg_query = self.root / "dpkg-query"
        dpkg_query.write_text(
            f'#!/bin/sh\nfor last; do :; done\n[ -e "{self.root}/dpkg-fails" ] && exit 2\n'
            f'if [ -e "{self.root}/status-$last" ]; then cat "{self.root}/status-$last"; exit 0; fi\n'
            f'[ "$last" = fcgiwrap ] && {{ printf "unknown ok not-installed"; exit 0; }}\nexit 1\n'
        )
        dpkg_query.chmod(0o755)
        apachectl = self.root / "apache2ctl"
        apachectl.write_text(
            f'#!/bin/sh\n[ -e "{self.root}/apachectl-fails" ] && exit 1\n'
            f'if [ "$3" = DUMP_INCLUDES ]; then echo "Included configuration files:";'
            f' if [ -e "{self.root}/guard-suffix" ]; then echo "  (1) {self.root}/guard-enabled.old.conf";'
            f' elif [ ! -e "{self.root}/guard-unloaded" ]; then echo "  (1) {self.root}/guard-enabled"; fi;'
            f' [ -e "{self.root}/dump-fails" ] && exit 1; exit 0; fi\n'
            f'printf "Loaded Modules:\\n core_module (static)\\n"\n'
            f'cat "{self.root}/extra-modules" 2>/dev/null\nexit 0\n'
        )
        apachectl.chmod(0o755)
        (self.root / "vhosts").mkdir()
        # Repair state and units as hardening installs them.
        for name in ("dirty", "processing", "failed"):
            (self.root / "tenant" / name).mkdir(parents=True, exist_ok=True)
            (self.root / "tenant" / name).chmod(0o700)
        (self.root / "tenant").chmod(0o700)
        for unit in ("repair.service", "retry.service"):
            (self.root / unit).write_text("[Service]\n")
        (self.root / "active-praho-tenant-retry.timer").write_text("")
        # The /home guard as hardening installs it.
        (self.root / "guard-available").write_bytes((FILES / "praho-home-symlinks.conf").read_bytes())
        (self.root / "guard-available").chmod(0o644)  # as hardening installs it, whatever this process's umask
        (self.root / "guard-enabled").symlink_to(self.root / "guard-available")
        self.mark_guard_loaded()
        # As deployed: a umask only removes bits, so it is never group- or world-writable, which identification judges.
        (self.root / "logs").mkdir(mode=0o751)
        detect = self.root / "detect-virt"
        detect.write_text(
            f'#!/bin/sh\n[ -e "{self.root}/detect-odd" ] && exit 1\n'
            f'if [ -e "{self.root}/container" ]; then echo docker; exit 0; fi\necho none; exit 1\n'
        )
        detect.chmod(0o755)
        self.write_module_tools()
        validator = self.root / "php-fpm8.2"
        validator.write_text(f'#!/bin/sh\n[ -e "{self.root}/fpm-refuses" ] && exit 78\nexit 0\n')
        validator.chmod(0o755)
        source = SOURCE.read_text()
        replacements = {
            "unless $> == 0": "unless 1",
            # The walk drops to the account owner on a node; the lab proves that. Here it keeps the test user.
            "sub tenant_become_owner {": "sub tenant_become_owner { return;",
            # The dispatcher must be root-owned; the test's files belong to the test user.
            "$info[4] == 0": "$info[4] == $<",
            "/usr/share/webmin/virtual-server": str(self.native),
            "/var/lib/praho/tenant": str(self.root / "tenant"),
            "/var/lib/praho/usage/lock": str(self.root / "usage/lock"),
            "/usr/local/libexec/praho-usage-hook": str(self.hook),
            "/usr/bin/systemctl": str(systemctl),
            "/usr/sbin/apache2ctl": str(apachectl),
            "/var/lib/praho/component-fences": str(self.root / "fences"),
            "/var/lib/praho/component-targets": str(self.root / "component-targets"),
            "/var/lib/praho/component-web-fences": str(self.root / "web-fences"),
            # Short by default, so a Busy test is quick; an interleaving test that must finish takes a longer budget.
            "my $idle_seconds = 180;": "my $idle_seconds = $ENV{'FAKE_IDLE_SECONDS'} // 2;",
            "my $pending_seconds = 240;": "my $pending_seconds = $ENV{'FAKE_PENDING_SECONDS'} // 240;",
            "my $pending_floor = 10;": "my $pending_floor = $ENV{'FAKE_PENDING_FLOOR'} // 10;",
            "my $lock_try_seconds = 3;": "my $lock_try_seconds = $ENV{'FAKE_LOCK_TRY'} // 3;",
            "my $user_db_dir = '/etc';": f"my $user_db_dir = '{self.root}/etc';",
            "/usr/sbin/php-fpm": str(self.root / "php-fpm"),
            # Site homes must be owned by the account; the test's directories belong to the test user.
            "@info && Fcntl::S_ISDIR($info[2]) && $info[4] == $owner->[2] ? 1 : 0;": "1;",
            # Fixture homes are not real directories; one test turns the real canonical-path check back on.
            "my $canonical = Cwd::realpath($path);": "my $canonical = $ENV{'PRAHO_REAL_PATHS'} ? Cwd::realpath($path) : $path;",
            "/usr/bin/dpkg-query": str(dpkg_query),
            "my $proc_root = '/proc';": f"my $proc_root = '{self.root}/proc';",
            "my $mods_enabled = '/etc/apache2/mods-enabled';": f"my $mods_enabled = '{self.root}/mods';",
            "my $a2dismod = '/usr/sbin/a2dismod';": f"my $a2dismod = '{self.root}/a2dismod';",
            "'/etc/systemd/system/praho-tenant-repair.service', '/etc/systemd/system/praho-tenant-retry.service'": (
                f"'{self.root}/repair.service', '{self.root}/retry.service'"
            ),
            "my $home_guard_available = '/etc/apache2/conf-available/praho-home-symlinks.conf';": (
                f"my $home_guard_available = '{self.root}/guard-available';"
            ),
            "my $home_guard_loaded = '/etc/apache2/.praho-web-root-guard-loaded';": (
                f"my $home_guard_loaded = '{self.root}/guard-loaded';"
            ),
            "$marker[4] == 0": "$marker[4] == $<",
            # The fixture's protected root is this test's own directory, under a world-writable temp on some hosts.
            # Root ownership stands for the test user; the mode rules are judged as written. Ancestors outside this
            # test's own directory (a world-writable temp on some hosts) are taken as protected.
            "return 0 unless @dir && Fcntl::S_ISDIR($dir[2]) && $dir[4] == 0 && !($dir[2] & 02);": (
                "return 1 if index($path, $ENV{'PRAHO_NATIVE_FIXTURE'}) != 0;\n"
                "    return 0 unless @dir && Fcntl::S_ISDIR($dir[2]) && $dir[4] == $< && !($dir[2] & 02);"
            ),
            "my $home_guard_enabled = '/etc/apache2/conf-enabled/praho-home-symlinks.conf';": (
                f"my $home_guard_enabled = '{self.root}/guard-enabled';"
            ),
            "$available[4] == 0": "$available[4] == $<",
            # The fixture's accounts share one gid; each owner's group is named after the owner, as Virtualmin makes it.
            "tenant_group_name($owner->[3]) : undef;": "$owner->[0] : undef;",
            "my @suid_stripped = qw(/usr/bin/chfn /usr/bin/chsh /usr/bin/newgrp /usr/bin/gpasswd /usr/bin/wall /usr/bin/at\n"
            "    /usr/lib/apache2/suexec-custom);": f"my @suid_stripped = ('{self.root}/bin/chfn', '{self.root}/bin/at');",
            "my $statoverride_db = '/var/lib/dpkg/statoverride';": f"my $statoverride_db = '{self.root}/statoverride';",
            "my $detect_virt = '/usr/bin/systemd-detect-virt';": f"my $detect_virt = '{detect}';",
            "my $kernel_dropin = '/etc/sysctl.d/99-praho-kernel.conf';": f"my $kernel_dropin = '{self.root}/99-praho-kernel.conf';",
            "my $fstab = '/etc/fstab';": f"my $fstab = '{self.root}/fstab';",
            "my $apt_config = '/usr/bin/apt-config';": f"my $apt_config = '{apt_config}';",
            "my $apt_pause_state = '/var/lib/praho/apt-pause/timers';": f"my $apt_pause_state = '{self.root}/apt-pause-timers';",
            "my $apt_resume_failed = '/var/lib/praho/apt-pause/resume-failed';": f"my $apt_resume_failed = '{self.root}/resume-failed';",
            "my (undef, undef, $proc_gid, $proc_members) = getgrnam('proc');": (
                "my ($proc_gid, $proc_members) = (990, $ENV{'PROC_MEMBERS'} // '');"
            ),
            # Account and group enumeration read the fixture's passwd and group files.
            "setpwent();": "main::fake_reset('passwd');",
            "getpwent()": "main::fake_next('passwd')",
            "endpwent();": "1;",
            "setgrent();": "main::fake_reset('group');",
            "getgrent()": "main::fake_next('group')",
            "endgrent();": "1;",
            "my @named = getpwnam($owner->[0]);": "my @named = main::fake_find('passwd', 0, $owner->[0]);",
            "my @group = getgrgid($gid);": "my @group = main::fake_find('group', 2, $gid);",
            "$dropin[4] == 0": "$dropin[4] == $<",
            # Node paths and ownership: the test user and its own group stand in for root and the account group.
            "my %node_modes = ('/home' => 0711, '/var/log/virtualmin' => 0751);": (
                f"my %node_modes = ('{self.root}/home' => 0711, '{self.root}/logs' => 0751);"
            ),
            "my $system_logs = '/var/log';": f"my $system_logs = '{self.root}/var-log';",
            "my $home_tmpfiles = '/etc/tmpfiles.d/home.conf';": f"my $home_tmpfiles = '{self.root}/home-tmpfiles.conf';",
            "my $syslog_gid = getgrnam('syslog');": "my $syslog_gid = $ENV{'FAKE_SYSLOG_GID'};",
            "$log[4] == 0": "$log[4] == $<",
            "$log[5] == 0 && ": "$log[5] == ($ENV{'FAKE_ROOT_GID'} // ($) + 0)) && ",
            "my $account_logs = '/var/log/virtualmin';": f"my $account_logs = '{self.root}/logs';",
            "/etc/systemd/system/apache2.service.d/praho-umask.conf": str(self.root / "umask.conf"),
            "$info[5] == 0 && ": "$info[5] == ($) + 0) && ",
            "sub tenant_log_gid { my ($owner) = @_; return $owner->[3]; }": "sub tenant_log_gid { return $) + 0; }",
            "chown(0, tenant_log_gid": "chown($<, tenant_log_gid",
            "sub tenant_user { my ($domain) = @_; return [getpwnam($domain->{'user'})]; }": PASSWD_LOOKUP,
        }
        # Earlier versions of the program ran usermod; its substitute (not asserted) lets these tests judge them too.
        for original, replacement in [*replacements.items(), ("/usr/sbin/usermod", str(usermod))]:
            self.assertTrue(original in source or original == "/usr/sbin/usermod", original)
            source = source.replace(original, replacement)
        (self.native / "virtual-server-lib.pl").write_text(NATIVE)
        self.program = self.root / "tenant.pl"
        self.program.write_text(source)

    def write_config(self, values: dict[str, str]) -> None:
        (self.native / "config").write_text("".join(f"{key}={value}\n" for key, value in sorted(values.items())))

    def config(self) -> dict[str, str]:
        return dict(line.split("=", 1) for line in (self.native / "config").read_text().splitlines())

    def mark_guard_loaded(self) -> None:
        """What hardening records after Apache reloaded with the guard: its sha1 and the enabling link's inode."""
        sha1 = hashlib.sha1((self.root / "guard-available").read_bytes()).hexdigest()  # noqa: S324 -- Ansible's copy checksum
        (self.root / "guard-loaded").write_text(f"{sha1} {(self.root / 'guard-enabled').lstat().st_ino}\n")
        (self.root / "guard-loaded").chmod(0o644)  # as hardening writes it, whatever the runner's umask

    def write_module_tools(self) -> None:
        a2dismod = self.root / "a2dismod"
        # Disabling takes a moment, as on a node: a repair arriving meanwhile must not reload in between.
        a2dismod.write_text(
            f'#!/bin/sh\nfor last; do :; done\nsleep 1\nrm -f "{self.root}/mods/$last.load"\necho "dismod $last" >> "{self.root}/reloads"\n'
        )
        a2dismod.chmod(0o755)
        (self.root / "mods").mkdir()

    def account(  # noqa: PLR0913 -- one keyword per native account field the fixture writes
        self, identity: str, user: str, *, login_shell: str, gecos: str, uid: int = 1001, pool: bool = True, **fields: str
    ) -> None:
        # Each account has its own primary group, as Virtualmin gives it.
        gid = str(2000 + int(identity))
        domain = {"id": identity, "dom": f"{user}.test", "user": user, "unix": "1", "uid": "1001", "ugid": gid, **fields}
        if fields.get("web") and pool:
            self.pool(identity, fields.get("home", f"/home/{user}"), user=user)
        (self.native / "domains" / identity).write_text("".join(f"{k}={v}\n" for k, v in sorted(domain.items())))
        with (self.root / "passwd").open("a") as passwd:
            passwd.write(passwd_record(user, uid, domain["ugid"], gecos, fields.get("home", f"/home/{user}"), login_shell))
        # Virtualmin's own group for the account, with Apache in it.
        with (self.root / "group").open("a") as group:
            group.write(f"{user}:x:{domain['ugid']}:www-data\n")

    def pool(self, identity: str, home: str, *, user: str | None = None, **overrides: str | None) -> Path:
        directives = {
            "php_admin_value[open_basedir]": f"{home}/:/usr/share/php/",
            "php_admin_value[disable_functions]": "exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,pcntl_fork,dl,putenv",
            "php_admin_flag[allow_url_include]": "Off",
            "php_admin_flag[expose_php]": "Off",
            "php_admin_value[sys_temp_dir]": f"{home}/tmp",  # noqa: S108 -- the account's own temp, not /tmp
            "security.limit_extensions": ".php",
            "rlimit_core": "0",
            "request_terminate_timeout": "120",
            "pm": "ondemand",
        }
        directives.update(overrides)
        path = self.root / "pools" / f"{identity}.conf"
        path.parent.mkdir(exist_ok=True)
        if user is None:
            record = self.native / "domains" / identity
            user = self.domain(identity).get("user", "x") if record.exists() else "x"
        # Virtualmin's own pool header: the site's section, running as the account (group named after the owner).
        path.write_text(
            f"[{identity}]\nuser = {user}\ngroup = {user}\n" + "".join(f"{k} = {v}\n" for k, v in directives.items() if v is not None)
        )
        return path

    def domain(self, identity: str) -> dict[str, str]:
        return dict(line.split("=", 1) for line in (self.native / "domains" / identity).read_text().splitlines())

    def passwd(self, user: str) -> list[str]:
        for line in (self.root / "passwd").read_text().splitlines():
            if line.startswith(user + ":"):
                return line.split(":")
        raise AssertionError(user)

    def run_program(self, *arguments: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 -- fixed interpreter and a program written into this test's directory
            ["/usr/bin/perl", str(self.program), *arguments],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
            env={**os.environ, "PRAHO_NATIVE_FIXTURE": str(self.root), **(env or {})},
        )

    def check(self) -> dict[str, object]:
        result = self.run_program("check")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(set(report["controls"]), CONTROLS)
        return report

    def test_converge_moves_an_old_seed_out_of_gecos_into_the_root_only_field(self) -> None:
        self.account(
            "101", "alpha", login_shell="/bin/bash", gecos="PRAHO=abc|CID=7", owner="PRAHO=abc|CID=7", web="1", dir="1", home="/home/alpha"
        )
        self.vhost("101", dirs=[], scriptalias=[])
        before = self.check()
        self.assertEqual(before["controls"]["shell"], "fail")
        self.assertEqual(before["controls"]["gecos"], "fail")
        self.assertEqual(before["accounts"]["drift"], ["101:shell", "101:gecos"])
        result = self.run_program("converge", "101")
        self.assertEqual(result.returncode, 0, result.stderr)
        domain = self.domain("101")
        self.assertEqual(domain["owner"], "Hosting account")
        self.assertEqual(domain["field_praho_seed"], "PRAHO=abc|CID=7")
        self.assertEqual(self.passwd("alpha")[4], "Hosting account")
        self.assertEqual(self.passwd("alpha")[6], "/bin/false")
        after = self.check()
        self.assertEqual((after["controls"]["shell"], after["controls"]["gecos"]), ("pass", "pass"))
        self.assertEqual(after["accounts"]["drift"], [])
        again = self.run_program("converge", "101")
        self.assertIn("changed=0", again.stdout)

    def test_a_seed_already_in_the_field_is_never_overwritten_by_the_description(self) -> None:
        self.account(
            "102", "beta", login_shell="/bin/false", gecos="old", owner="PRAHO=stale|CID=1", field_praho_seed="PRAHO=new|CID=1",
            web="1", dir="1", home="/home/beta",
        )
        self.vhost("102", dirs=[], scriptalias=[])
        result = self.run_program("converge", "102")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.domain("102")["field_praho_seed"], "PRAHO=new|CID=1")

    def test_a_disabled_account_keeps_its_no_login_shell_and_enable_restores_false(self) -> None:
        self.account(
            "103", "gamma", login_shell="/dev/null", gecos="Hosting account", owner="Hosting account",
            disabled="unix,web", disabled_shell="/bin/bash",
        )
        self.assertEqual(self.check()["accounts"]["drift"], ["103:shell"])
        self.assertEqual(self.run_program("converge", "103").returncode, 0)
        self.assertEqual(self.passwd("gamma")[6], "/dev/null")
        self.assertEqual(self.domain("103")["disabled_shell"], "/bin/false")
        self.assertEqual(self.check()["accounts"]["drift"], [])

    def test_an_enabled_account_drops_a_stale_saved_shell(self) -> None:
        self.account(
            "104", "delta", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account",
            disabled_shell="/bin/bash",
        )
        self.assertEqual(self.check()["accounts"]["drift"], ["104:shell"])
        self.assertEqual(self.run_program("converge", "104").returncode, 0)
        self.assertNotIn("disabled_shell", self.domain("104"))

    def test_apply_templates_sets_the_owner_shell_and_declares_the_hidden_seed_field(self) -> None:
        (self.native / "templates/5").write_text("ushell=/bin/bash\nweb=x\n")
        (self.native / "templates/6").write_text("ushell=none\n")
        self.assertEqual(self.check()["controls"]["templates"], "fail")
        result = self.run_program("apply-templates")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.config()["defushell"], "/bin/false")
        self.assertIn("ushell=/bin/false", (self.native / "templates/5").read_text())
        self.assertIn("ushell=none", (self.native / "templates/6").read_text())
        self.assertEqual((self.native / "custom-fields").read_text(), "praho_seed:0::PRAHO recovery seed:0:2\n")
        self.assertEqual((self.native / "custom-fields").stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.check()["controls"]["templates"], "pass")
        self.assertIn("changed=0", self.run_program("apply-templates").stdout)

    def test_a_visible_seed_field_or_unhashed_passwords_fail_the_templates_control(self) -> None:
        self.assertEqual(self.run_program("apply-templates").returncode, 0)
        (self.native / "custom-fields").write_text("praho_seed:0::PRAHO recovery seed:1:0\n")
        self.assertEqual(self.check()["controls"]["templates"], "fail")
        self.assertEqual(self.run_program("apply-templates").returncode, 0)
        self.assertEqual(self.check()["controls"]["templates"], "pass")
        self.write_config({**self.config(), "hashpass": "0"})
        self.assertEqual(self.check()["controls"]["templates"], "fail")
        refused = self.run_program("apply-templates")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("hashpass", refused.stderr)

    def test_mark_dirty_records_the_top_level_account_and_ignores_repairs(self) -> None:
        dirty = self.root / "tenant/dirty"
        self.assertEqual(self.run_program("mark-dirty", env={"VIRTUALSERVER_ID": "55"}).returncode, 0)
        self.assertEqual(self.run_program("mark-dirty", env={"VIRTUALSERVER_ID": "56", "PARENT_VIRTUALSERVER_ID": "57"}).returncode, 0)
        self.assertEqual(self.run_program("mark-dirty", env={"VIRTUALSERVER_ID": "../x"}).returncode, 0)
        self.assertEqual(self.run_program("mark-dirty", env={"VIRTUALSERVER_ID": "58", "PRAHO_TENANT_CONVERGING": "1"}).returncode, 0)
        self.assertEqual(sorted(path.name for path in dirty.iterdir()), ["55", "57", "all"])
        self.assertEqual(self.check()["accounts"]["dirty"], 3)

    def test_mark_dirty_loads_no_native_library(self) -> None:
        (self.native / "virtual-server-lib.pl").write_text("die 'loaded';\n")
        self.assertEqual(self.run_program("mark-dirty", env={"VIRTUALSERVER_ID": "60"}).returncode, 0)

    def test_pending_repairs_clear_their_marker_and_failures_stay_visible(self) -> None:
        self.account("105", "eps", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account")
        self.run_program("mark-dirty", env={"VIRTUALSERVER_ID": "105"})
        (self.root / "usermod-fails").write_text("")
        failed = self.run_program("converge-pending")
        self.assertNotEqual(failed.returncode, 0)
        report = self.check()
        self.assertEqual((report["accounts"]["dirty"], report["accounts"]["failed"]), (0, 1))
        (self.root / "usermod-fails").unlink()
        self.run_program("mark-dirty", env={"VIRTUALSERVER_ID": "105"})
        self.assertEqual(self.run_program("converge-pending").returncode, 0)
        report = self.check()
        self.assertEqual((report["accounts"]["dirty"], report["accounts"]["failed"]), (0, 0))
        self.assertEqual(report["accounts"]["drift"], [])

    def test_a_failure_for_a_deleted_account_no_longer_counts(self) -> None:
        (self.root / "tenant/failed").mkdir(parents=True, exist_ok=True)
        (self.root / "tenant/failed/999").write_text("gone\n")
        self.assertEqual(self.check()["accounts"]["failed"], 0)

    def test_converge_all_reports_changes_and_is_idempotent(self) -> None:
        self.account("106", "zeta", login_shell="/bin/bash", gecos="x", owner="x")
        self.account("107", "eta", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account")
        first = self.run_program("converge-all")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertIn("accounts=2 changed=3 errors=0", first.stdout)
        self.assertIn("changed=0", self.run_program("converge-all").stdout)

    def test_the_dispatcher_control_needs_the_exact_executable_hook_and_a_running_trigger(self) -> None:
        self.assertEqual(self.check()["controls"]["dispatcher"], "pass")
        original = HOOK.read_bytes()
        for name, mutate in (
            ("commented marker", lambda: self.hook.write_bytes(b"#!/bin/sh\nexit 0\n# praho-tenant-policy mark-dirty\n")),
            ("not executable", lambda: self.hook.chmod(0o600)),
            ("stopped trigger", lambda: (self.root / "trigger-stopped").write_text("")),
            ("other hook selected", lambda: self.write_config({**self.config(), "post_command": "/usr/local/bin/other"})),
        ):
            with self.subTest(name=name):
                mutate()
                self.assertEqual(self.check()["controls"]["dispatcher"], "fail")
                self.hook.write_bytes(original)
                self.hook.chmod(0o700)
                (self.root / "trigger-stopped").unlink(missing_ok=True)
                self.write_config({**self.config(), "post_command": str(self.hook)})
                self.assertEqual(self.check()["controls"]["dispatcher"], "pass")

    def test_the_program_pins_the_dispatcher_it_ships_with(self) -> None:
        import hashlib  # noqa: PLC0415

        self.assertIn(f"my $dispatcher_sha256 = '{hashlib.sha256(HOOK.read_bytes()).hexdigest()}';", SOURCE.read_text())

    def test_root_never_changes_a_name_that_belongs_to_another_identity(self) -> None:
        self.account("108", "theta", login_shell="/bin/bash", gecos="x", owner="x", uid=2002)
        self.assertEqual(self.check()["accounts"]["drift"], ["108:shell", "108:gecos", "108:cgi", "108:htaccess", "108:php_pool", "108:logs"])
        refused = self.run_program("converge", "108")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("identity", refused.stderr)
        self.assertFalse((self.root / "usermod-calls").exists())
        self.assertEqual(self.check()["accounts"]["failed"], 1)

    def test_a_disabled_account_with_a_login_shell_is_drift_and_gets_false(self) -> None:
        self.account(
            "109", "iota", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account",
            disabled="unix", disabled_shell="/bin/false",
        )
        self.write_config({**self.config(), "shell": "/bin/bash"})
        self.assertEqual(self.check()["accounts"]["drift"], ["109:shell"])
        self.assertEqual(self.run_program("converge", "109").returncode, 0)
        self.assertEqual(self.passwd("iota")[6], "/bin/false")

    def test_an_event_during_an_explicit_repair_keeps_its_marker(self) -> None:
        self.account("110", "kappa", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account")
        self.run_program("mark-dirty", env={"VIRTUALSERVER_ID": "110"})
        (self.root / "event-during-repair").write_text("110")
        self.assertEqual(self.run_program("converge", "110").returncode, 0)
        self.assertTrue((self.root / "tenant/dirty/110").exists())
        self.assertFalse((self.root / "tenant/processing/110").exists())

    def test_an_interrupted_claim_is_redone_by_the_next_pending_run(self) -> None:
        self.account("111", "lambda", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account")
        self.account("112", "mu", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account")
        (self.root / "tenant/processing").mkdir(parents=True, exist_ok=True)
        (self.root / "tenant/processing/all").write_text("claimed\n")
        self.assertEqual(self.check()["accounts"]["dirty"], 1)
        self.assertEqual(self.run_program("converge-pending").returncode, 0)
        self.assertEqual(list((self.root / "tenant/processing").iterdir()), [])
        report = self.check()
        self.assertEqual((report["accounts"]["dirty"], report["accounts"]["drift"]), (0, []))

    def logs(self, domain: str, extra: list[str] | None = None) -> dict[str, list[str]]:
        logs = self.root / "logs"
        return {
            "customlog": [f"{logs}/{domain}_access_log combined", *(extra or [])],
            "errorlog": [f"{logs}/{domain}_error_log"],
        }

    def vhost(self, identity: str, port: int = 80, **members: object) -> Path:
        path = self.root / "vhosts" / f"{identity}-{port}.json"
        path.write_text(json.dumps(members, sort_keys=True))
        return path

    def test_apply_templates_drops_cgi_from_new_vhosts_and_keeps_every_other_line(self) -> None:
        web = "\t".join(
            [
                "ServerName ${DOM}",
                'CustomLog /var/log/praho/usage.log "v1 x ${ID} %{end:usec}t %B"',
                "CustomLog /var/log/virtualmin/${DOM}_access_log combined",
                "ScriptAlias /cgi-bin/ ${HOME}/cgi-bin/",
                "<Directory ${HOME}/public_html>",
                "    Require all granted",
                "</Directory>",
                "<Directory ${HOME}/cgi-bin>",
                "    Require all granted",
                "    AllowOverride All",
                "</Directory>",
            ]
        )
        self.write_config({**self.config(), "apache_config": web, "cgimode": "fcgiwrap"})
        (self.native / "templates/5").write_text("web_cgimode=fcgiwrap\nweb=ScriptAlias /cgi-bin/ x\tServerName y\n")
        (self.native / "templates/6").write_text("web_cgimode=none\nweb=\n")
        self.assertEqual(self.run_program("apply-templates").returncode, 0)
        config = self.config()
        self.assertEqual(config["cgimode"], "none")
        self.assertEqual(
            config["apache_config"].split("\t"),
            [
                "ServerName ${DOM}",
                'CustomLog /var/log/praho/usage.log "v1 x ${ID} %{end:usec}t %B"',
                "CustomLog /var/log/virtualmin/${DOM}_access_log combined",
                "<Directory ${HOME}/public_html>",
                "    Require all granted",
                "</Directory>",
            ],
        )
        self.assertEqual((self.native / "templates/5").read_text(), "web=ServerName y\nweb_cgimode=none\n")
        self.assertIn("changed=0", self.run_program("apply-templates").stdout)

    def test_converge_turns_off_an_accounts_cgi_and_cleans_its_sub_servers_vhosts(self) -> None:
        self.account(
            "120", "nu", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account",
            web="1", ssl="1", home="/home/nu", fake_cgi="fcgiwrap",
        )
        (self.native / "domains/121").write_text("id=121\ndom=sub.nu.test\nparent=120\nuser=nu\nweb=1\nhome=/home/nu/domains/sub\n")
        self.pool("121", "/home/nu/domains/sub")
        plain = self.vhost("120", dirs=["/home/nu/public_html", "/home/nu/cgi-bin"], scriptalias=["/cgi-bin/ /home/nu/cgi-bin/"])
        secure = self.vhost("120", 443, dirs=["/home/nu/cgi-bin/"], scriptalias=[])
        child = self.vhost("121", dirs=["/home/nu/domains/sub/cgi-bin"], scriptalias=[])
        self.assertEqual(self.check()["accounts"]["drift"], ["120:cgi"])
        result = self.run_program("converge", "120")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(plain.read_text()), {"dirs": ["/home/nu/public_html"], "scriptalias": []})
        self.assertEqual(json.loads(secure.read_text())["dirs"], [])
        self.assertEqual(json.loads(child.read_text())["dirs"], [])
        self.assertEqual(self.domain("120")["fake_cgi"], "")
        self.assertEqual(self.check()["accounts"]["drift"], [])
        # Converge reloads Apache itself and clears the reload obligation only afterwards.
        self.assertEqual((self.root / "reloads").read_text(), "reload\n")
        self.assertFalse((self.root / "tenant/apache-reload-pending").exists())

    def test_a_vhost_apache_refuses_is_restored_and_the_failure_recorded(self) -> None:
        self.account("122", "xi", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/xi")
        original = json.dumps({"dirs": ["/home/xi/cgi-bin"], "scriptalias": []}, sort_keys=True)
        path = self.vhost("122", dirs=["/home/xi/cgi-bin"], scriptalias=[])
        (self.root / "apache-refuses").write_text("")
        self.assertNotEqual(self.run_program("converge", "122").returncode, 0)
        self.assertEqual(path.read_text(), original)
        self.assertEqual(self.check()["accounts"]["failed"], 1)

    def test_a_loaded_script_module_or_any_uncertain_runner_state_fails_the_cgi_control(self) -> None:
        self.assertEqual(self.check()["controls"]["cgi"], "pass")
        for name, setup in (
            ("module loaded from any file", lambda: (self.root / "extra-modules").write_text(" cgid_module (shared)\n")),
            ("module inventory unavailable", lambda: (self.root / "apachectl-fails").write_text("")),
            ("installed runner", lambda: (self.root / "status-fcgiwrap").write_text("install ok installed")),
            ("held runner", lambda: (self.root / "status-apache2-suexec-custom").write_text("hold ok installed")),
            ("half-installed runner", lambda: (self.root / "status-fcgiwrap").write_text("install reinstreq half-installed")),
            ("package query failure", lambda: (self.root / "dpkg-fails").write_text("")),
            ("reload still pending", lambda: (self.root / "tenant").mkdir(exist_ok=True) or (self.root / "tenant/apache-reload-pending").write_text("x")),
        ):
            with self.subTest(name=name):
                setup()
                self.assertEqual(self.check()["controls"]["cgi"], "fail")
                for leftover in ("extra-modules", "apachectl-fails", "status-fcgiwrap", "status-apache2-suexec-custom", "dpkg-fails", "tenant/apache-reload-pending"):
                    (self.root / leftover).unlink(missing_ok=True)
                self.assertEqual(self.check()["controls"]["cgi"], "pass")

    def test_removed_runners_count_as_absent(self) -> None:
        (self.root / "status-fcgiwrap").write_text("unknown ok config-files")
        self.assertEqual(self.check()["controls"]["cgi"], "pass")

    def test_module_removal_and_its_reload_never_interleave_with_a_repair(self) -> None:
        for module in ("cgid", "userdir"):
            (self.root / f"mods/{module}.load").write_text("")
        env = {**os.environ, "PRAHO_NATIVE_FIXTURE": str(self.root)}
        modules = subprocess.Popen(  # noqa: S603 -- fixed interpreter and a program written into this test's directory
            ["/usr/bin/perl", str(self.program), "apply-modules"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        # A repair that starts while the modules are being disabled waits for the same lock.
        deadline = time.monotonic() + 5
        while not (self.root / "tenant/apache-reload-pending").exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue((self.root / "tenant/apache-reload-pending").exists())
        repair = self.run_program("apply-reload")
        out, err = modules.communicate(timeout=20)
        self.assertEqual(modules.returncode, 0, err)
        self.assertIn("disabled=2 reloaded=1", out)
        self.assertTrue((self.root / "tenant/modules-applied-v1").exists())
        self.assertEqual(repair.returncode, 0, repair.stderr)
        # Both modules were gone before Apache reloaded, and nothing reloaded in between.
        self.assertEqual((self.root / "reloads").read_text().splitlines(), ["dismod cgid", "dismod userdir", "reload"])
        self.assertFalse((self.root / "tenant/apache-reload-pending").exists())

    def test_the_module_policy_is_applied_with_one_reload_even_when_nothing_is_left_on_disk(self) -> None:
        # An earlier version removed the module links but never reloaded: the first run reloads anyway, once.
        first = self.run_program("apply-modules")
        self.assertIn("disabled=0 reloaded=1", first.stdout)
        self.assertEqual((self.root / "reloads").read_text(), "reload\n")
        second = self.run_program("apply-modules")
        self.assertIn("disabled=0 reloaded=0", second.stdout)
        # A failed reload leaves the policy unrecorded, so the next run reloads again.
        (self.root / "tenant/modules-applied-v1").unlink()
        (self.root / "reload-fails").write_text("")
        self.assertNotEqual(self.run_program("apply-modules").returncode, 0)
        self.assertFalse((self.root / "tenant/modules-applied-v1").exists())

    def test_a_reload_still_pending_fails_the_repair_commands_even_with_nothing_queued(self) -> None:
        (self.root / "tenant/apache-reload-pending").write_text("1\n")
        (self.root / "reload-fails").write_text("")
        for mode in ("converge-pending", "converge-all"):
            with self.subTest(mode=mode):
                self.assertNotEqual(self.run_program(mode).returncode, 0)
        # For converge-all that is the node's own failure (2), which stops a hardening play; an account's is 1.
        self.assertEqual(self.run_program("converge-all").returncode, 2)
        (self.root / "reload-fails").unlink()
        self.assertEqual(self.run_program("converge-pending").returncode, 0)
        self.assertFalse((self.root / "tenant/apache-reload-pending").exists())

    def test_a_failed_reload_keeps_the_obligation_until_a_later_run_reloads(self) -> None:
        self.account("123", "omicron", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/omicron")
        self.vhost("123", dirs=["/home/omicron/cgi-bin"], scriptalias=[])
        (self.root / "reload-fails").write_text("")
        self.assertNotEqual(self.run_program("converge", "123").returncode, 0)
        self.assertTrue((self.root / "tenant/apache-reload-pending").exists())
        self.assertEqual(self.check()["controls"]["cgi"], "fail")
        (self.root / "reload-fails").unlink()
        result = self.run_program("apply-reload")
        self.assertIn("reloaded=1", result.stdout)
        self.assertFalse((self.root / "tenant/apache-reload-pending").exists())
        self.assertIn("reloaded=0", self.run_program("apply-reload").stdout)

    def test_an_identity_mismatch_changes_no_web_state(self) -> None:
        self.account("124", "pi", login_shell="/bin/bash", gecos="x", owner="x", uid=2002, web="1", home="/home/pi", fake_cgi="fcgiwrap")
        path = self.vhost("124", dirs=["/home/pi/cgi-bin"], scriptalias=["/cgi-bin/ /home/pi/cgi-bin/"])
        before = path.read_text()
        self.assertNotEqual(self.run_program("converge", "124").returncode, 0)
        self.assertEqual(path.read_text(), before)
        self.assertEqual(self.domain("124")["fake_cgi"], "fcgiwrap")
        self.assertFalse((self.root / "reloads").exists())

    def test_a_missing_expected_vhost_cannot_pass_or_converge(self) -> None:
        self.account("125", "rho", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", ssl="1", home="/home/rho")
        self.vhost("125", dirs=["/home/rho/public_html"], scriptalias=[])
        self.assertEqual(self.check()["accounts"]["drift"], ["125:cgi", "125:htaccess", "125:logs"])
        refused = self.run_program("converge", "125")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("Missing hosting route", refused.stderr)

    def test_every_cgi_alias_spelling_leaves_templates_and_vhosts(self) -> None:
        web = "\t".join(
            [
                'ScriptAlias "/cgi-bin/" "${HOME}/cgi-bin/"', "ScriptAlias /cgi-bin ${HOME}/cgi-bin",
                "ScriptAlias /cgi-bin/app/ ${HOME}/cgi-bin/app/", "ScriptAlias /cgi-binary/ /x/", "ServerName ${DOM}",
            ]
        )
        self.write_config({**self.config(), "apache_config": web})
        self.assertEqual(self.run_program("apply-templates").returncode, 0)
        self.assertEqual(self.config()["apache_config"].split("\t"), ["ScriptAlias /cgi-binary/ /x/", "ServerName ${DOM}"])
        self.account("126", "sigma", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/sigma")
        path = self.vhost(
            "126", dirs=[], scriptalias=['"/cgi-bin" "/home/sigma/cgi-bin"', '"/cgi-bin/app" "/home/sigma/cgi-bin/app"', "/cgi-binary/ /x/"]
        )
        self.assertEqual(self.check()["accounts"]["drift"], ["126:cgi"])
        self.assertEqual(self.run_program("converge", "126").returncode, 0)
        self.assertEqual(json.loads(path.read_text())["scriptalias"], ["/cgi-binary/ /x/"])

    def test_an_unterminated_cgi_block_is_refused_not_truncated(self) -> None:
        unclosed = ["<Directory ${HOME}/cgi-bin>", "Require all granted", 'CustomLog /var/log/praho/usage.log "v1"']
        # Also when a complete block follows, whose </Directory> would otherwise close the cgi-bin one.
        followed = [*unclosed[:2], "<Directory ${HOME}/public_html>", "Require all granted", "</Directory>", unclosed[2]]
        for lines in (unclosed, followed):
            with self.subTest(lines=len(lines)):
                web = "\t".join(lines)
                self.write_config({**self.config(), "apache_config": web})
                refused = self.run_program("apply-templates")
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn("Unsupported CGI block", refused.stderr)
                self.assertEqual(self.config()["apache_config"], web)
                self.assertEqual(self.check()["controls"]["templates"], "fail")

    def test_apply_templates_narrows_htaccess_overrides(self) -> None:
        web = "\t".join(
            [
                "<Directory ${HOME}/public_html>",
                "    AllowOverride All Options=ExecCGI,Includes,IncludesNOEXEC,Indexes,MultiViews,SymLinksIfOwnerMatch",
                "</Directory>",
                "<Directory ${HOME}/narrow>",
                "    AllowOverride AuthConfig",
                "</Directory>",
            ]
        )
        self.write_config({**self.config(), "apache_config": web})
        self.assertEqual(self.check()["controls"]["templates"], "fail")
        self.assertEqual(self.run_program("apply-templates").returncode, 0)
        lines = self.config()["apache_config"].split("\t")
        self.assertEqual(lines[1], "    AllowOverride AuthConfig FileInfo Indexes Limit Options=Indexes,MultiViews,SymLinksIfOwnerMatch")
        self.assertEqual(lines[4], "    AllowOverride AuthConfig")
        self.assertEqual(self.check()["controls"]["templates"], "pass")

    def test_converge_narrows_every_vhost_override_and_check_names_a_wide_one(self) -> None:
        self.account("130", "tau", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/tau")
        (self.root / "home-tau").mkdir()
        wide = ["All Options=ExecCGI,Includes,IncludesNOEXEC,Indexes,MultiViews,SymLinksIfOwnerMatch"]
        path = self.vhost(
            "130", dirs=["/home/tau/public_html"], scriptalias=[],
            allowoverride={"/home/tau/public_html": wide},
        )
        report = self.check()
        self.assertEqual((report["controls"]["htaccess"], report["accounts"]["drift"]), ("fail", ["130:htaccess"]))
        result = self.run_program("converge", "130")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            json.loads(path.read_text())["allowoverride"]["/home/tau/public_html"],
            ["AuthConfig FileInfo Indexes Limit Options=Indexes,MultiViews,SymLinksIfOwnerMatch"],
        )
        self.assertEqual(self.check()["controls"]["htaccess"], "pass")

    def test_a_vhost_following_symlinks_is_htaccess_drift(self) -> None:
        self.account("131", "upsilon", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/upsilon")
        self.vhost("131", dirs=["/home/upsilon/public_html"], scriptalias=[], options={"/home/upsilon/public_html": ["+FollowSymLinks"]})
        self.assertEqual(self.check()["accounts"]["drift"], ["131:htaccess"])

    def test_a_restored_htaccess_asking_for_forbidden_options_is_refused_and_recorded(self) -> None:
        home = self.root / "homes/phi"
        (home / "public_html/blog").mkdir(parents=True)
        self.account("132", "phi", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home=str(home))
        self.vhost("132", dirs=[f"{home}/public_html"], scriptalias=[])
        (home / "public_html/.htaccess").write_text("RewriteEngine On\nOptions +SymLinksIfOwnerMatch\n")
        self.assertEqual(self.run_program("converge", "132").returncode, 0)
        (home / "public_html/blog/.htaccess").write_text("Options +ExecCGI\n")
        refused = self.run_program("converge", "132")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("blog/.htaccess", refused.stderr)
        self.assertEqual(self.check()["accounts"]["failed"], 1)

    def test_a_site_whose_htaccess_needs_more_keeps_serving_under_its_old_override(self) -> None:
        home = self.root / "homes/kappa2"
        (home / "public_html").mkdir(parents=True)
        self.account("175", "kapd", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", home=str(home))
        wide = "All Options=ExecCGI,Includes,Indexes,MultiViews,SymLinksIfOwnerMatch"
        path = self.vhost("175", dirs=[f"{home}/public_html"], scriptalias=[], allowoverride={f"{home}/public_html": [wide]})
        (home / "public_html/.htaccess").write_text("Options +Includes\n")
        refused = self.run_program("converge", "175")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(".htaccess", refused.stderr)
        # The override was not narrowed under a site that would then answer 500; no Apache reload either.
        self.assertEqual(json.loads(path.read_text())["allowoverride"][f"{home}/public_html"], [wide])
        self.assertFalse((self.root / "tenant/apache-reload-pending").exists())
        # The other repairs still happened, and the account is failed until the file changes.
        self.assertEqual(self.passwd("kapd")[6], "/bin/false")
        self.assertEqual(self.check()["accounts"]["failed"], 1)
        (home / "public_html/.htaccess").write_text("Options -Indexes\n")
        self.assertEqual(self.run_program("converge", "175").returncode, 0)
        self.assertEqual(
            json.loads(path.read_text())["allowoverride"][f"{home}/public_html"],
            ["AuthConfig FileInfo Indexes Limit Options=Indexes,MultiViews,SymLinksIfOwnerMatch"],
        )

    def test_an_htaccess_changed_while_the_repair_waits_for_the_web_lock_keeps_the_override(self) -> None:
        home = self.root / "homes/kappa3"
        (home / "public_html").mkdir(parents=True)
        self.account("191", "kape", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home=str(home))
        wide = "All Options=ExecCGI,Includes,Indexes,MultiViews,SymLinksIfOwnerMatch"
        path = self.vhost("191", dirs=[f"{home}/public_html"], scriptalias=[], allowoverride={f"{home}/public_html": [wide]})
        (home / "public_html/.htaccess").write_text("RewriteEngine On\n")
        hook = self.root / "while-waiting"
        hook.write_text(f"#!/bin/sh\nprintf 'Options +Includes\\n' > '{home}/public_html/.htaccess'\n")
        hook.chmod(0o755)
        refused = self.run_program("converge", "191")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("Refused .htaccess", refused.stderr)
        self.assertEqual(json.loads(path.read_text())["allowoverride"][f"{home}/public_html"], [wide])

    def test_a_narrower_operator_override_after_the_previous_praho_one_stays_last(self) -> None:
        home = self.root / "homes/kappa4"
        (home / "public_html").mkdir(parents=True)
        self.account("192", "kapf", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home=str(home))
        previous = "AuthConfig FileInfo Limit Options=MultiViews,SymLinksIfOwnerMatch"
        path = self.vhost("192", dirs=[f"{home}/public_html"], scriptalias=[], allowoverride={f"{home}/public_html": [previous, "None"]})
        self.assertEqual(self.run_program("converge", "192").returncode, 0)
        self.assertEqual(
            json.loads(path.read_text())["allowoverride"][f"{home}/public_html"],
            ["AuthConfig FileInfo Indexes Limit Options=Indexes,MultiViews,SymLinksIfOwnerMatch", "None"],
        )

    def test_a_symlinked_htaccess_is_read_through_the_link_and_an_owner_matched_directory_link_is_descended(self) -> None:
        home = self.root / "homes/chi"
        (home / "public_html").mkdir(parents=True)
        outside = self.root / "outside"
        outside.mkdir()
        (outside / ".htaccess").write_text("Options +ExecCGI\n")
        (home / "public_html/link").symlink_to(outside)
        self.account("133", "chi", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home=str(home))
        self.vhost("133", dirs=[f"{home}/public_html"], scriptalias=[])
        # Apache follows a directory link whose owner matches its target and reads the .htaccess there; so does the walk,
        # and the site keeps its override until that file changes.
        refused = self.run_program("converge", "133")
        self.assertIn("link/.htaccess", refused.stderr)
        # A link loop is walked once.
        (outside / "loop").symlink_to(home / "public_html")
        self.assertIn("link/.htaccess", self.run_program("converge", "133").stderr)
        (outside / "loop").unlink()
        (home / "public_html/link").unlink()
        result = self.run_program("converge", "133")
        self.assertEqual(result.returncode, 0, result.stderr)
        # Apache reads a symlinked .htaccess through the link, so the walk does too.
        link = home / "public_html/.htaccess"
        link.symlink_to(outside / ".htaccess")
        refused = self.run_program("converge", "133")
        self.assertIn("Refused .htaccess in", refused.stderr)
        # A link that cannot be followed is reported, never passed (a loop fails for root too; the lab proves the
        # owner-only case on a real node).
        link.unlink()
        link.symlink_to(link)
        self.assertIn("cannot be read", self.run_program("converge", "133").stderr)
        # A dangling link is an absent .htaccess to Apache, and to the walk.
        link.unlink()
        link.symlink_to(outside / "missing")
        self.assertEqual(self.run_program("converge", "133").returncode, 0)

    def test_the_previous_praho_override_is_migrated_to_allow_indexes(self) -> None:
        previous = "AuthConfig FileInfo Limit Options=MultiViews,SymLinksIfOwnerMatch"
        self.write_config({**self.config(), "apache_config": f"AllowOverride {previous}"})
        self.assertEqual(self.run_program("apply-templates").returncode, 0)
        self.assertEqual(self.config()["apache_config"], "AllowOverride AuthConfig FileInfo Indexes Limit Options=Indexes,MultiViews,SymLinksIfOwnerMatch")
        self.account("174", "mgr", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/mgr")
        path = self.vhost("174", dirs=["/home/mgr/public_html"], scriptalias=[], allowoverride={"/home/mgr/public_html": [previous]})
        self.assertEqual(self.check()["accounts"]["drift"], ["174:htaccess"])
        self.assertEqual(self.run_program("converge", "174").returncode, 0)
        self.assertEqual(
            json.loads(path.read_text())["allowoverride"]["/home/mgr/public_html"],
            ["AuthConfig FileInfo Indexes Limit Options=Indexes,MultiViews,SymLinksIfOwnerMatch"],
        )

    def test_narrower_overrides_in_any_case_are_never_widened(self) -> None:
        web = "\t".join(
            ["AllowOverride none", "AllowOverride authconfig fileinfo", "AllowOverride AUTHCONFIG Options=multiviews", 'AllowOverride "none"']
        )
        self.write_config({**self.config(), "apache_config": web})
        self.assertEqual(self.run_program("apply-templates").returncode, 0)
        self.assertEqual(self.config()["apache_config"], web)

    def test_options_all_in_a_vhost_counts_as_following_symlinks(self) -> None:
        self.account("134", "psi", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/psi")
        path = self.vhost("134", dirs=["/home/psi/public_html"], scriptalias=[], options={"/home/psi/public_html": ["All"]})
        self.assertEqual(self.check()["accounts"]["drift"], ["134:htaccess"])
        path.write_text(json.dumps({"dirs": ["/home/psi/public_html"], "scriptalias": [], "options": {"/home/psi/public_html": ["All -FollowSymLinks"]}}))
        self.assertEqual(self.check()["accounts"]["drift"], [])

    def test_a_continued_options_line_is_read_as_apache_reads_it(self) -> None:
        home = self.root / "homes/omega"
        (home / "public_html").mkdir(parents=True)
        self.account("135", "omega", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home=str(home))
        self.vhost("135", dirs=[f"{home}/public_html"], scriptalias=[])
        (home / "public_html/.htaccess").write_text("Options +MultiViews \\\r\n  +Includes\r\n")
        refused = self.run_program("converge", "135")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(".htaccess", refused.stderr)
        # Apache refuses a removal of an option outside the override too.
        (home / "public_html/.htaccess").write_text("Options +MultiViews \\\n  -ExecCGI\n")
        self.assertNotEqual(self.run_program("converge", "135").returncode, 0)
        # Indexes is inside the override: a site switching listings off keeps serving.
        (home / "public_html/.htaccess").write_text("Options +MultiViews \\\n  -Indexes\n")
        self.assertEqual(self.run_program("converge", "135").returncode, 0)
        (home / "public_html/.htaccess").write_text("Options +MultiViews \\\n  -SymLinksIfOwnerMatch\n")
        self.assertEqual(self.run_program("converge", "135").returncode, 0)

    def test_quoted_and_split_options_are_read_as_apache_reads_them(self) -> None:
        home = self.root / "homes/delta2"
        (home / "public_html").mkdir(parents=True)
        self.account("139", "deltb", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home=str(home))
        self.vhost("139", dirs=[f"{home}/public_html"], scriptalias=[], options={f"{home}/public_html": ['"+FollowSymLinks"']})
        self.assertEqual(self.check()["accounts"]["drift"], ["139:htaccess"])
        self.vhost("139", dirs=[f"{home}/public_html"], scriptalias=[])
        for text, accepted in (
            ('Options "+MultiViews"\n', True),
            ("Options +Multi\\\nViews\n", True),
            ("Opti\\\nons -Indexes\n", True),
            ("Opti\\\nons -Includes\n", False),
            ('Options "All"\n', False),
        ):
            with self.subTest(text=text):
                (home / "public_html/.htaccess").write_text(text)
                result = self.run_program("converge", "139")
                self.assertEqual(result.returncode == 0, accepted, result.stderr)

    def test_an_unreadable_web_root_fails_the_repair_instead_of_passing(self) -> None:
        home = self.root / "homes/alpha2"
        (home / "public_html/locked").mkdir(parents=True)
        self.account("136", "alphb", login_shell="/bin/bash", gecos="PRAHO=y|CID=2", owner="PRAHO=y|CID=2", web="1", home=str(home))
        self.vhost("136", dirs=[f"{home}/public_html"], scriptalias=[])
        (home / "public_html/locked").chmod(0)
        try:
            refused = self.run_program("converge", "136")
        finally:
            (home / "public_html/locked").chmod(0o755)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("cannot be read", refused.stderr)
        # An inspection that cannot finish still lets the identity repairs happen first.
        self.assertEqual(self.passwd("alphb")[6], "/bin/false")
        self.assertEqual(self.domain("136")["field_praho_seed"], "PRAHO=y|CID=2")
        self.assertEqual(self.check()["accounts"]["failed"], 1)

    def test_a_refused_htaccess_still_gets_shell_and_gecos_repaired(self) -> None:
        home = self.root / "homes/beta2"
        (home / "public_html").mkdir(parents=True)
        self.account("137", "betb", login_shell="/bin/bash", gecos="PRAHO=x|CID=1", owner="PRAHO=x|CID=1", web="1", home=str(home))
        self.vhost("137", dirs=[f"{home}/public_html"], scriptalias=[])
        (home / "public_html/.htaccess").write_text("Options +Includes\n")
        self.assertNotEqual(self.run_program("converge", "137").returncode, 0)
        self.assertEqual(self.passwd("betb")[6], "/bin/false")
        self.assertEqual(self.passwd("betb")[4], "Hosting account")
        self.assertEqual(self.domain("137")["field_praho_seed"], "PRAHO=x|CID=1")

    def test_a_missing_route_or_pending_reload_also_fails_htaccess(self) -> None:
        self.account("138", "gammb", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", ssl="1", home="/home/gammb")
        self.vhost("138", dirs=["/home/gammb/public_html"], scriptalias=[], allowoverride={"/home/gammb/public_html": ["All"]})
        report = self.check()
        self.assertEqual(report["accounts"]["drift"], ["138:cgi", "138:htaccess", "138:logs"])
        (self.root / "vhosts/138-80.json").unlink()
        (self.native / "domains/138").unlink()
        (self.root / "tenant").mkdir(exist_ok=True)
        (self.root / "tenant/apache-reload-pending").write_text("x")
        self.assertEqual(self.check()["controls"]["htaccess"], "fail")

    def test_apply_templates_puts_the_pool_directives_in_place_and_keeps_others(self) -> None:
        self.write_config({**self.config(), "php_fpm": "pm.max_children = 8\tphp_admin_value[open_basedir] = /\tpm = dynamic", "php_fpmtype": "dynamic"})
        self.assertEqual(self.run_program("apply-templates").returncode, 0)
        lines = self.config()["php_fpm"].split("\t")
        self.assertEqual(lines[0], "pm.max_children = 8")
        self.assertIn("php_admin_value[open_basedir] = ${HOME}/:/usr/share/php/", lines)
        self.assertIn("pm = ondemand", lines)
        self.assertEqual(sum(line.startswith("pm =") for line in lines), 1)
        self.assertEqual(self.config()["php_fpmtype"], "ondemand")
        self.assertIn("changed=0", self.run_program("apply-templates").stdout)

    def test_each_weakened_pool_directive_is_drift_and_converge_restores_it(self) -> None:
        self.account("140", "epsb", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/epsb")
        self.vhost("140", dirs=[], scriptalias=[])
        for name, weak in (
            ("php_admin_value[open_basedir]", "/"),
            ("php_admin_value[disable_functions]", None),
            ("php_admin_flag[allow_url_include]", "On"),
            ("php_admin_value[sys_temp_dir]", "/srv/shared"),
            ("security.limit_extensions", ".php .phtml .cgi"),
            ("pm", "dynamic"),
        ):
            with self.subTest(name=name):
                path = self.pool("140", "/home/epsb", **{name: weak})
                self.assertEqual(self.check()["accounts"]["drift"], ["140:php_pool"])
                result = self.run_program("converge", "140")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"{name} = " + ("/home/epsb/:/usr/share/php/" if name.endswith("[open_basedir]") else ""), path.read_text())
                self.assertEqual(self.check()["accounts"]["drift"], [])
        self.assertTrue((self.root / "fpm-reloads").exists())

    def test_a_pool_running_as_someone_else_is_drift_and_never_edited(self) -> None:
        self.account("181", "omic", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/omic", pool=False)
        self.vhost("181", dirs=[], scriptalias=[])
        for header, case in (
            ("[181]\nuser = www-data\ngroup = omic\n", "user"),
            ("[181]\nuser = omic\ngroup = www-data\n", "group"),
            ("[999]\nuser = omic\ngroup = omic\n", "section"),
            ("[181]\nuser = omic\ngroup = omic\n[181b]\nuser = omic\n", "shared"),
        ):
            with self.subTest(case=case):
                path = self.pool("181", "/home/omic", pm="dynamic", user="omic")
                text = path.read_text().split("\n", 3)[3]
                path.write_text(header + text)
                before = path.read_text()
                self.assertEqual(self.check()["accounts"]["drift"], ["181:php_pool"])
                refused = self.run_program("converge", "181")
                self.assertIn("pool identity does not match", refused.stderr)
                self.assertEqual(path.read_text(), before)

    def test_pool_identity_is_read_as_php_fpm_reads_it_and_anything_ambiguous_is_refused(self) -> None:
        self.account("187", "pic", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/pic", pool=False)
        self.vhost("187", dirs=[], scriptalias=[])
        path = self.pool("187", "/home/pic", user="pic")
        compliant = path.read_text()
        self.assertEqual(self.check()["accounts"]["drift"], [])
        header = "[187]\nuser = pic\ngroup = pic\n"
        body = compliant.removeprefix(header)
        for case, text in (
            ("quoted", '[187]\nuser = "www-data"\ngroup = pic\n' + body),
            ("capitalised key", "[187]\nuser = pic\nUser = www-data\ngroup = pic\n" + body),
            ("repeated", header + body + "user = www-data\n"),
            ("include", header + body + "include = /etc/php/other.conf\n"),
            ("second section", header + body + "[187 ]\nuser = www-data\n"),
        ):
            with self.subTest(case=case):
                # Every PRAHO directive is in place: the identity alone is the drift.
                path.write_text(text)
                self.assertEqual(self.check()["accounts"]["drift"], ["187:php_pool"])
                refused = self.run_program("converge", "187")
                self.assertNotEqual(refused.returncode, 0)
                self.assertEqual(path.read_text(), text)
                self.assertFalse((self.root / "fpm-reloads").exists())
        path.write_text("; Virtualmin pool\n" + compliant)
        self.assertEqual(self.check()["accounts"]["drift"], [])

    def test_a_site_not_running_php_fpm_is_drift(self) -> None:
        self.account("141", "zetb", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/zetb", fake_php="fcgid")
        self.vhost("141", dirs=[], scriptalias=[])
        self.assertEqual(self.check()["accounts"]["drift"], ["141:php_pool"])
        self.assertNotEqual(self.run_program("converge", "141").returncode, 0)

    def test_pool_changes_wait_while_a_component_fence_is_active(self) -> None:
        self.account("142", "etab", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", home="/home/etab")
        self.vhost("142", dirs=[], scriptalias=[])
        path = self.pool("142", "/home/etab", pm="dynamic")
        fences = self.root / "fences"
        fences.mkdir()
        (fences / "9.json").write_text(json.dumps({"schema": 2, "phase": "held"}))
        deferred = self.run_program("converge", "142")
        self.assertNotEqual(deferred.returncode, 0)
        self.assertIn("component fence", deferred.stderr)
        self.assertIn("pm = dynamic", path.read_text())
        self.assertFalse((self.root / "fpm-reloads").exists())
        # The shell repair did not wait for the fence.
        self.assertEqual(self.passwd("etab")[6], "/bin/false")
        self.assertIn("queued=1", self.run_program("retry-failed").stdout)
        self.assertTrue((self.root / "tenant/dirty/142").exists())
        (fences / "9.json").write_text(json.dumps({"schema": 2, "phase": "released"}))
        self.assertEqual(self.run_program("converge-pending").returncode, 0)
        self.assertIn("pm = ondemand", path.read_text())
        self.assertEqual(self.check()["accounts"]["failed"], 0)

    def assert_deferred_until_released(self, identity: str, user: str, hold: object, release: object) -> None:
        vhost = self.vhost(identity, dirs=[f"/home/{user}/cgi-bin"], scriptalias=[])
        sealed = vhost.read_text()
        assert callable(hold) and callable(release)
        hold()
        # A restore's post_command (or any other event) marks the account; the path unit runs the async converge.
        (self.root / "tenant").mkdir(exist_ok=True)
        (self.root / "tenant/dirty").mkdir(exist_ok=True)
        (self.root / f"tenant/dirty/{identity}").write_text("1\n")
        deferred = self.run_program("converge-pending")
        self.assertEqual(deferred.returncode, 0, deferred.stderr)
        self.assertIn(f"deferred: account {identity}", deferred.stderr)
        # The sealed vhost is untouched, the account is not repaired, and its repair is pending, never failed.
        self.assertEqual(vhost.read_text(), sealed)
        self.assertEqual(self.passwd(user)[6], "/bin/bash")
        self.assertFalse((self.root / f"tenant/failed/{identity}").exists())
        self.assertGreaterEqual(self.check()["accounts"]["dirty"], 1)
        self.assertEqual(self.check()["accounts"]["failed"], 0)
        # The retry timer finds it still sealed and leaves it waiting, without a path-unit loop on the dirty queue.
        self.run_program("retry-failed")
        self.assertFalse((self.root / f"tenant/dirty/{identity}").exists())
        release()
        self.assertIn("queued=1", self.run_program("retry-failed").stdout)
        self.assertEqual(self.run_program("converge-pending").returncode, 0)
        self.assertEqual(self.passwd(user)[6], "/bin/false")
        self.assertNotEqual(vhost.read_text(), sealed)
        self.assertEqual(self.check()["accounts"]["dirty"], 0)

    def test_the_async_converge_defers_an_account_under_its_ingress_fence(self) -> None:
        self.account("195", "fenced", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/fenced", field_praho_seed="PRAHO=x")
        fences = self.root / "fences"
        fences.mkdir()
        self.assert_deferred_until_released(
            "195",
            "fenced",
            lambda: (fences / "195.json").write_text(json.dumps({"schema": 2, "phase": "held"})),
            lambda: (fences / "195.json").write_text(json.dumps({"schema": 2, "phase": "released"})),
        )

    def test_the_async_converge_defers_a_sealed_component_target(self) -> None:
        self.account("196", "sealed", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/sealed", field_praho_seed="PRAHO=x")
        journal = self.root / "component-targets/op-7/41.json"
        journal.parent.mkdir(parents=True)

        def phase(name: str) -> None:
            journal.write_text(json.dumps({"policy": "x", "phase": name, "target_domain_id": "196"}))

        self.assert_deferred_until_released("196", "sealed", lambda: phase("sealed"), lambda: phase("active"))

    def test_the_async_converge_defers_an_account_under_its_web_ingress_hold(self) -> None:
        # The source coordinator applies the web hold first and releases it last: in between, only this journal
        # (a component journal, schema 1) says the account is held. Applying (an interrupted apply), held and
        # retiring all keep its original vhost digest; released and retired do not.
        web = self.root / "web-fences"
        web.mkdir()
        for index, phase in enumerate(("held", "applying", "retiring")):
            with self.subTest(phase=phase):
                identity, user = str(201 + index), f"webheld{index}"
                self.account(identity, user, login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home=f"/home/{user}", field_praho_seed="PRAHO=x")
                journal = web / f"{identity}.json"
                self.assert_deferred_until_released(
                    identity,
                    user,
                    lambda journal=journal, phase=phase: journal.write_text(json.dumps({"schema": 1, "phase": phase})),
                    lambda journal=journal: journal.write_text(json.dumps({"schema": 1, "phase": "retired"})),
                )

    def test_a_hold_published_while_the_repair_runs_is_seen_under_its_lock(self) -> None:
        # The repair takes the hold's own journal lock without waiting and reads the journal again under it: a
        # publisher holding the lock (mid-apply, its journal not written yet) defers the account, never races it.
        import fcntl  # noqa: PLC0415

        self.account("205", "racing", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/racing", field_praho_seed="PRAHO=x")
        vhost = self.vhost("205", dirs=["/home/racing/cgi-bin"], scriptalias=[])
        sealed = vhost.read_text()
        web = self.root / "web-fences"
        web.mkdir(mode=0o700)
        (self.root / "tenant").mkdir(exist_ok=True)
        (self.root / "tenant/dirty").mkdir(exist_ok=True)
        (self.root / "tenant/dirty/205").write_text("1\n")
        with (web / "205.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            result = self.run_program("converge-pending")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("deferred: account 205", result.stderr)
        self.assertEqual(vhost.read_text(), sealed)
        self.assertTrue((self.root / "tenant/deferred/205").exists())

    def test_an_explicit_repair_or_verify_refuses_a_held_account(self) -> None:
        self.account("206", "heldop", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/heldop", field_praho_seed="PRAHO=x")
        vhost = self.vhost("206", dirs=["/home/heldop/cgi-bin"], scriptalias=[])
        sealed = vhost.read_text()
        (self.root / "web-fences").mkdir()
        (self.root / "web-fences/206.json").write_text(json.dumps({"schema": 1, "phase": "held"}))
        converge = self.run_program("converge", "206")
        self.assertNotEqual(converge.returncode, 0)
        self.assertIn("component move", converge.stderr)
        code, evidence = self.verify("206")
        self.assertNotEqual(code, 0)
        self.assertIn("component move", evidence["error"])
        self.assertEqual(vhost.read_text(), sealed)

    def test_a_released_repair_is_never_lost_when_queueing_it_is_interrupted(self) -> None:
        self.account("207", "requeue", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/requeue", field_praho_seed="PRAHO=x")
        self.vhost("207", dirs=[], scriptalias=[])
        (self.root / "fences").mkdir()
        (self.root / "fences/207.json").write_text(json.dumps({"schema": 2, "phase": "held"}))
        (self.root / "tenant").mkdir(exist_ok=True)
        (self.root / "tenant/dirty").mkdir(exist_ok=True)
        (self.root / "tenant/dirty/207").write_text("1\n")
        self.run_program("converge-pending")
        self.assertTrue((self.root / "tenant/deferred/207").exists())
        (self.root / "fences/207.json").write_text(json.dumps({"schema": 2, "phase": "released"}))
        # The queue cannot be written: the retry fails, and the deferred repair is still there for the next one.
        (self.root / "tenant/dirty").chmod(0o500)
        try:
            self.assertNotEqual(self.run_program("retry-failed").returncode, 0)
        finally:
            (self.root / "tenant/dirty").chmod(0o700)
        self.assertTrue((self.root / "tenant/deferred/207").exists())
        self.assertIn("queued=1", self.run_program("retry-failed").stdout)
        self.assertFalse((self.root / "tenant/deferred/207").exists())
        self.assertTrue((self.root / "tenant/dirty/207").exists())

    def test_an_explicit_repair_of_an_incomplete_unseeded_record_is_not_reported_as_converged(self) -> None:
        # No seed, so the bulk repairs treat it as not PRAHO's; an operator naming it still learns what it is, and
        # nothing is recorded that would change admission.
        self.account("208", "partial0", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/partial0")
        native = self.native / "domains/208"
        native.write_text(native.read_text().replace("unix=1", "unix=0"))
        result = self.run_program("converge", "208")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("PRAHO_TENANT_CONVERGED", result.stdout)
        self.assertIn("not a complete hosting account", result.stdout)
        self.assertFalse((self.root / "tenant/failed/208").exists())
        # A Unix account with no website (mail only) has its owner converged, and the result says only that.
        self.account("209", "partial1", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", dir="1", home="/home/partial1")
        owner_only = self.run_program("converge", "209")
        self.assertEqual(owner_only.returncode, 0, owner_only.stderr)
        self.assertIn("scope=owner (no website)", owner_only.stdout)
        self.assertEqual(self.passwd("partial1")[6], "/bin/false")

    def test_an_explicit_repair_or_verify_judges_the_hold_under_its_lock_and_keeps_the_pending_repair(self) -> None:
        import fcntl  # noqa: PLC0415

        self.account("213", "lockop", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/lockop", field_praho_seed="PRAHO=x")
        vhost = self.vhost("213", dirs=["/home/lockop/cgi-bin"], scriptalias=[])
        sealed = vhost.read_text()
        web = self.root / "web-fences"
        web.mkdir(mode=0o700)
        (self.root / "tenant").mkdir(exist_ok=True)
        (self.root / "tenant/dirty").mkdir(exist_ok=True)
        (self.root / "tenant/dirty/213").write_text("1\n")
        # A publisher holds the journal lock before its receipt exists: both explicit modes refuse.
        with (web / "213.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            converge = self.run_program("converge", "213")
            code, evidence = self.verify("213")
        self.assertNotEqual(converge.returncode, 0)
        self.assertIn("component move", converge.stderr)
        self.assertNotEqual(code, 0)
        self.assertIn("component move", evidence["error"])
        self.assertEqual(vhost.read_text(), sealed)
        self.assertFalse((self.root / "tenant/failed/213").exists())
        # The refused verify did not consume the pending repair.
        self.assertTrue((self.root / "tenant/dirty/213").exists())

    def test_a_web_journal_of_another_schema_is_never_read_as_released(self) -> None:
        self.account("214", "schemaweb", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/schemaweb", field_praho_seed="PRAHO=x")
        vhost = self.vhost("214", dirs=["/home/schemaweb/cgi-bin"], scriptalias=[])
        sealed = vhost.read_text()
        (self.root / "web-fences").mkdir()
        for schema in ("1", 2, None):
            with self.subTest(schema=schema):
                (self.root / "web-fences/214.json").write_text(json.dumps({"schema": schema, "phase": "released"}))
                self.assertNotEqual(self.run_program("converge", "214").returncode, 0)
                self.assertEqual(vhost.read_text(), sealed)

    def test_an_owner_only_report_needs_the_account_to_own_no_website_at_all(self) -> None:
        self.account("215", "ownerweb", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", dir="1", home="/home/ownerweb")
        self.account("216", "ownerweb", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", parent="215", dom="blog.ownerweb.test", web="1", dir="1", home="/home/ownerweb")
        self.vhost("216", dirs=[], scriptalias=[])
        result = self.run_program("converge", "215")
        self.assertIn("PRAHO_TENANT_CONVERGED 215", result.stdout, result.stderr[-600:])
        self.assertNotIn("scope=owner", result.stdout)

    def host_default(
        self, identity: str = "179798389737056", user: str = "_hostname", owner: str = "Default host domain",
        vhost: dict[str, object] | None = None, **overrides: str,
    ) -> None:
        """Virtualmin's installer-created host-default domain, as on the 26.04 VM (create_default_hostname_domain)."""
        fqdn = "node.example.test"
        fields = {
            "dom": fqdn, "group": "_hostname", "ugroup": "_hostname", "web": "1", "ssl": "1", "dir": "1",
            "defaultdomain": "1", "defaulthostdomain": "1", "defaultshell": "/dev/null", "default_php_mode": "4",
            "template": "0", "plan": "0", "home": "/home/._hostname", "fake_php": "none", **overrides,
        }
        self.account(identity, user, login_shell="/dev/null", gecos="Default host domain", owner=owner, pool=False, **fields)
        self.vhost(identity, dirs=[], scriptalias=[], **(vhost or {}))
        self.vhost(identity, port=443, dirs=[], scriptalias=[], **(vhost or {}))
        self.write_config({**self.config(), "defaultdomain_name": fqdn})

    def test_the_installers_host_default_domain_never_fails_a_fresh_node(self) -> None:
        # A fresh node from the public pipeline: the only domain is the installer's host-default (PHP mode none, no
        # pool). It is not a tenant account: the site controls skip it, its owner rules still apply.
        self.host_default()
        converged = self.run_program("converge-all")
        failed = self.root / "tenant/failed/179798389737056"
        self.assertEqual(converged.returncode, 0, failed.read_text() if failed.exists() else converged.stdout)
        report = self.check()
        self.assertEqual(report["controls"]["php_pool"], "pass", report)
        self.assertEqual(report["accounts"]["drift"], [], report)
        self.assertEqual(report["accounts"]["failed"], 0, report)
        self.assertFalse(any((self.root / "pools").glob("*179798389737056*")))
        self.assertEqual(self.passwd("_hostname")[6], "/bin/false")
        # It can never be admitted as a customer account.
        result = self.run_program("verify", "node.example.test", "op-1", self.NODE)
        receipt = json.loads(next(line for line in result.stdout.splitlines() if line.startswith("PRAHO_TENANT_VERIFY ")).partition(" ")[2])
        self.assertIs(receipt["verified"], False)
        self.assertEqual(receipt["error"], "Unknown account")
        # Schema 2: drift names restored .htaccess content apart (htaccess_content) from a wide override.
        self.assertEqual(receipt["schema"], 2)

    def panel_logs(self, *, link: bool = False) -> Path:
        # Virtualmin's web template on the panel's site: /var/log/virtualmin/${DOM}_{access,error}_log, with /var/log
        # as Ubuntu leaves it, root:syslog 0775 (here the test's own group stands for syslog).
        system_logs = self.root / "var-log"
        (system_logs / "virtualmin").mkdir(parents=True, exist_ok=True)
        os.chown(system_logs, -1, os.getegid())
        system_logs.chmod(0o775)
        (system_logs / "virtualmin").chmod(0o751)
        access = system_logs / "virtualmin/node.example.test_access_log"
        if link:
            access.symlink_to(self.root / "elsewhere")
        else:
            access.write_text("")
        self.host_default(vhost={
            "customlog": [f"{access} combined"],
            "errorlog": [f"{system_logs}/virtualmin/node.example.test_error_log"],
        })
        return access

    def logs_verdict(self) -> object:
        result = self.run_program("check", env={"FAKE_SYSLOG_GID": str(os.getegid())})
        return json.loads(result.stdout)["controls"]["logs"]

    def test_logs_under_ubuntus_var_log_are_identified_on_a_fresh_node(self) -> None:
        # The fresh-node failure: /var/log root:syslog 0775 made every destination below it unidentifiable.
        self.panel_logs()
        self.assertEqual(self.logs_verdict(), "pass")
        # An account's destination below /var/log is held to the same rule: writable by others, or group-writable by
        # any group but syslog, /var/log cannot be trusted and the destination cannot be identified.
        self.account("182", "vlog", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/vlog")
        self.vhost("182", dirs=[], scriptalias=[], **self.logs("vlog.test", [f"{self.root}/var-log/vlog.test_extra_log combined"]))
        self.assertEqual(self.logs_verdict(), "pass")
        (self.root / "var-log").chmod(0o777)
        self.assertEqual(self.logs_verdict(), "fail")
        (self.root / "var-log").chmod(0o775)
        result = self.run_program("check", env={"FAKE_SYSLOG_GID": str(os.getegid() + 4242)})
        self.assertEqual(json.loads(result.stdout)["controls"]["logs"], "fail")

    def test_the_panels_log_destinations_are_exclusion_only(self) -> None:
        # A panel destination that cannot be identified (here a link) never fails the node...
        access = self.panel_logs(link=True)
        self.assertEqual(self.logs_verdict(), "pass")
        # ...but no account is ever handed it, nor any log at all while it could reach one (here an account's own log).
        self.account("181", "pshare", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/pshare")
        self.vhost("181", dirs=[], scriptalias=[], customlog=[f"{access} combined"], errorlog=[f"{self.root}/logs/pshare.test_error_log"])
        report = json.loads(self.run_program("check", env={"FAKE_SYSLOG_GID": str(os.getegid())}).stdout)
        self.assertNotEqual(self.run_program("converge", "181", env={"FAKE_SYSLOG_GID": str(os.getegid())}).returncode, 0, report)
        self.assertTrue(access.is_symlink())

    def test_a_panel_log_alias_never_lets_an_account_be_handed_a_log_the_panel_writes(self) -> None:
        self.account("183", "alias", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/alias")
        self.vhost("183", dirs=[], scriptalias=[], **self.logs("alias.test"))
        target = self.root / "logs/alias.test_access_log"
        target.write_text("")
        target.chmod(0o644)
        (self.root / "elsewhere").unlink(missing_ok=True)
        access = self.panel_logs(link=True)
        access.unlink()
        access.symlink_to(target)
        env = {"FAKE_SYSLOG_GID": str(os.getegid())}
        self.assertEqual(json.loads(self.run_program("check", env=env).stdout)["controls"]["logs"], "fail")
        self.assertNotEqual(self.run_program("converge", "183", env=env).returncode, 0)
        self.assertEqual(target.stat().st_mode & 0o7777, 0o644)

    def test_a_record_that_only_partly_matches_the_host_default_is_judged_as_an_account(self) -> None:
        cases = (
            ("one marker", {"defaulthostdomain": "0"}, {}),
            ("another name", {}, {"FAKE_FQDN": "other.example.test", "FAKE_HOSTNAME": "other.example.test"}),
            ("a PRAHO account", {"field_praho_seed": "PRAHO=x"}, {}),
            ("a legacy PRAHO seed", {"owner": "PRAHO=abc|CID=7"}, {}),
        )
        for index, (case, overrides, env) in enumerate(cases):
            with self.subTest(case=case):
                identity = str(301 + index)
                self.host_default(identity, user=f"partial{index}", **overrides)
                report = json.loads(self.run_program("check", env=env).stdout)
                self.assertEqual(report["controls"]["php_pool"], "fail", case)
                (self.native / "domains" / identity).unlink()

    def test_a_log_the_panel_writes_is_never_handed_to_an_account(self) -> None:
        # Named for the account's site, and the panel writes it too: never the account's to own.
        shared = self.root / "logs/sharer.test_access_log"
        shared.write_text("")
        shared.chmod(0o600)
        self.host_default(vhost={"customlog": [f"{shared} combined"]})
        self.account("310", "sharer", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/sharer")
        self.vhost("310", dirs=[], scriptalias=[], **self.logs("sharer.test"))
        self.assertIn("shared with another account", self.run_program("converge", "310").stderr)
        self.assertEqual(shared.stat().st_mode & 0o7777, 0o600)

    def test_a_name_held_by_the_panel_and_another_record_is_ambiguous(self) -> None:
        self.host_default()
        self.account("311", "dupe", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", dom="node.example.test", web="1", dir="1", home="/home/dupe", field_praho_seed="PRAHO=x")
        self.vhost("311", dirs=[], scriptalias=[])
        for mode in ("verify", "check-account"):
            with self.subTest(mode=mode):
                result = self.run_program(mode, "node.example.test", "op-1", self.NODE)
                receipt = json.loads(next(line for line in result.stdout.splitlines() if line.startswith("PRAHO_TENANT_VERIFY ")).partition(" ")[2])
                self.assertEqual(receipt["error"], "Unknown account")

    def test_a_sub_server_of_the_panel_is_still_a_website_the_baseline_judges(self) -> None:
        self.host_default()
        self.account("312", "_hostname", login_shell="/dev/null", gecos="x", owner="x", parent="179798389737056", dom="sub.node.example.test", web="1", dir="1", home="/home/._hostname", fake_php="none", pool=False)
        self.vhost("312", dirs=[], scriptalias=[])
        report = self.check()
        self.assertEqual(report["controls"]["php_pool"], "fail", report)

    def test_a_repair_of_every_account_resumes_where_a_timeout_stopped_it(self) -> None:
        for identity, user in (("320", "first"), ("321", "second"), ("322", "third")):
            self.account(identity, user, login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home=f"/home/{user}")
            self.vhost(identity, dirs=[], scriptalias=[])
        (self.root / "tenant").mkdir(exist_ok=True)
        (self.root / "tenant/dirty").mkdir(exist_ok=True)
        (self.root / "tenant/dirty/all").write_text("1\n")
        (self.root / "killed-at-321").write_text("")
        killed = self.run_program("converge-pending")
        self.assertEqual(killed.returncode, 137)
        # The first account retired its own marker; the rest wait as their own markers, not as "all" again.
        processing = {path.name for path in (self.root / "tenant/processing").iterdir()}
        self.assertNotIn("all", processing)
        self.assertNotIn("320", processing)
        self.assertEqual(self.passwd("first")[6], "/bin/false")
        (self.root / "killed-at-321").unlink()
        self.assertEqual(self.run_program("converge-pending").returncode, 0)
        self.assertEqual([self.passwd(user)[6] for user in ("first", "second", "third")], ["/bin/false"] * 3)
        self.assertEqual(list((self.root / "tenant/processing").iterdir()), [])

    def test_hardening_defers_a_sealed_account_instead_of_failing_or_rewriting_it(self) -> None:
        self.account("197", "hardseal", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/hardseal", field_praho_seed="PRAHO=x")
        vhost = self.vhost("197", dirs=["/home/hardseal/cgi-bin"], scriptalias=[])
        sealed = vhost.read_text()
        (self.root / "fences").mkdir()
        (self.root / "fences/197.json").write_text(json.dumps({"schema": 2, "phase": "held"}))
        result = self.run_program("converge-all")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("deferred: account 197", result.stderr)
        self.assertEqual(vhost.read_text(), sealed)
        self.assertTrue((self.root / "tenant/deferred/197").exists())

    def test_a_repair_waits_for_a_native_operation_and_never_deadlocks_with_it(self) -> None:
        self.account("144", "iotb", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", home="/home/iotb")
        vhost = self.vhost("144", dirs=[], scriptalias=[])
        holder = subprocess.Popen(["/bin/sleep", "30"])  # a live process to hold the native lock
        self.addCleanup(holder.kill)
        Path(f"{vhost}.lock").write_text(f"{holder.pid}\n")
        busy = self.run_program("converge", "144")
        self.assertNotEqual(busy.returncode, 0)
        self.assertIn("Busy", busy.stderr)
        # Nothing changed while the native operation held the account.
        self.assertEqual(self.passwd("iotb")[6], "/bin/bash")
        holder.kill()
        holder.wait()
        self.assertEqual(self.run_program("converge", "144").returncode, 0)
        self.assertEqual(self.passwd("iotb")[6], "/bin/false")

    def test_a_repair_waits_for_a_native_user_database_lock(self) -> None:
        # A restore still writing the user database holds Webmin's /etc/passwd lock; the repair waits for it.
        self.account("148", "udbw", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account")
        (self.root / "etc").mkdir()
        # A detached holder that lets go a second later; as this test's own child it would linger as a zombie.
        holder = subprocess.run(
            ["/bin/sh", "-c", "/bin/sleep 1 >/dev/null 2>&1 & echo $!"], capture_output=True, text=True, check=True
        ).stdout.strip()
        (self.root / "etc/shadow.lock").write_text(f"{holder}\n")
        result = self.run_program("converge", "148")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.passwd("udbw")[6], "/bin/false")
        self.assertFalse((self.root / "tenant/failed/148").exists())

    def test_every_busy_the_program_reports_is_retried_by_platform(self) -> None:
        # A Busy receipt is transient; a wording the classifier does not know would refuse the account for good.
        from apps.provisioning.tenant_verification import is_transient_receipt  # noqa: PLC0415 -- test-only import

        messages = re.findall(r'die "(Busy: [^"$\\]*)', SOURCE.read_text())
        self.assertGreaterEqual(len(messages), 2)
        for message in messages:
            self.assertTrue(is_transient_receipt({"verified": False, "error": message}), message)

    def test_a_restore_holding_the_user_database_and_waiting_for_the_domain_finishes(self) -> None:
        # A restore creating the owner takes the user database, then the domain lock: the other order from the helper
        # above. It starts after the repair's idle check, while the repair works on the vhost. Both must finish.
        self.account("155", "udbx", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/udbx")
        self.vhost("155", dirs=[], scriptalias=[])
        (self.root / "etc").mkdir()
        (self.root / "real-locks").write_text("")
        restore = self.root / "fake-restore"
        take = (
            'while [ -s "$1.lock" ] && p=$(cat "$1.lock") && [ "$p" != $$ ] && kill -0 "$p" 2>/dev/null; do sleep 0.05; done;'
            ' echo $$ > "$1.lock"'
        )
        restore.write_text(
            f"#!/bin/sh\ntake() {{ {take}; }}\n"
            f'take "{self.root}/etc/passwd"\n'
            "sleep 0.3\n"
            f'take "{self.native}/domains/155"\n'
            f'rm -f "{self.native}/domains/155.lock" "{self.root}/etc/passwd.lock"\n'
            f'touch "{self.root}/restore-done"\n'
        )
        restore.chmod(0o755)
        hook = self.root / "while-waiting"
        hook.write_text(
            f'#!/bin/sh\n[ -e "{self.root}/restore-started" ] && exit 0\ntouch "{self.root}/restore-started"\n'
            f'"{restore}" >/dev/null 2>&1 &\n'
            # Long enough for the restore to take the user-database lock when it is free.
            "sleep 0.2\n"
        )
        hook.chmod(0o755)
        started = time.monotonic()
        result = self.run_program("converge", "155", env=SLOW)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.passwd("udbx")[6], "/bin/false")
        deadline = time.monotonic() + 12
        while not (self.root / "restore-done").exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue((self.root / "restore-done").exists(), "the restore never finished")
        self.assertLess(time.monotonic() - started, 15)

    def _script(self, name: str, body: str) -> Path:
        path = self.root / name
        path.write_text("#!/bin/sh\ntake() { while [ -s \"$1.lock\" ] && p=$(cat \"$1.lock\") && [ \"$p\" != $$ ] && kill -0 \"$p\" 2>/dev/null; do sleep 0.05; done; echo $$ > \"$1.lock\"; }\n" + body)
        path.chmod(0o755)
        return path

    def _start_during_vhost_work(self, script: Path) -> None:
        # Starts once, from inside the repair's web lock step: after its idle check, while it works on the vhost.
        self._script("while-waiting", f'[ -e "{self.root}/started" ] && exit 0\ntouch "{self.root}/started"\n"{script}" >/dev/null 2>&1 &\nsleep 0.2\n')

    def _finished(self, marker: str, seconds: float = 8) -> bool:
        deadline = time.monotonic() + seconds
        while not (self.root / marker).exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        return (self.root / marker).exists()

    def test_a_helper_holding_the_domain_and_waiting_for_the_user_database_finishes(self) -> None:
        # PRAHO's recovery helper, like Virtualmin's obtain_lock_unix, takes the domain lock, then the user database.
        self.account("159", "udbk", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/udbk")
        self.vhost("159", dirs=[], scriptalias=[])
        (self.root / "etc").mkdir()
        (self.root / "real-locks").write_text("")
        helper = self._script(
            "fake-helper",
            f'take "{self.native}/domains/159"\nsleep 0.3\ntake "{self.root}/etc/passwd"\n'
            f'rm -f "{self.root}/etc/passwd.lock" "{self.native}/domains/159.lock"\ntouch "{self.root}/helper-done"\n',
        )
        self._start_during_vhost_work(helper)
        started = time.monotonic()
        result = self.run_program("converge", "159", env=SLOW)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.passwd("udbk")[6], "/bin/false")
        self.assertTrue(self._finished("helper-done"), "the helper never finished")
        self.assertLess(time.monotonic() - started, 15)

    def test_a_repair_that_finds_the_domain_held_after_its_vhost_work_waits_holding_nothing(self) -> None:
        # The owner is already converged; only the vhost drifts. The domain is taken the moment the repair lets go of
        # its web locks, so the owner step finds it held: the repair backs off holding nothing, never blocks in
        # lock_domain, and still reports the vhost repair it made before the back-off.
        self.account("160", "udbn", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/udbn")
        vhost = self.vhost("160", dirs=["/home/udbn/cgi-bin"], scriptalias=[])
        (self.root / "real-locks").write_text("")
        holder = self._script(
            "domain-holder",
            f'take "{self.native}/domains/160"\ntouch "{self.root}/domain-taken"\n'
            f'i=0; while [ $i -lt 8 ]; do [ -e "{vhost}.lock" ] && touch "{self.root}/held-vhost-while-waiting"; sleep 0.05; i=$((i+1)); done\n'
            f'rm -f "{self.native}/domains/160.lock"\ntouch "{self.root}/holder-done"\n',
        )
        self._script(
            "after-web-release",
            f'[ -e "{self.root}/started" ] && exit 0\ntouch "{self.root}/started"\n"{holder}" >/dev/null 2>&1 &\n'
            f'while [ ! -e "{self.root}/domain-taken" ]; do sleep 0.01; done\n',
        )
        result = self.run_program("converge", "160", env=SLOW)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self._finished("holder-done"))
        self.assertFalse((self.root / "lock-domain-blocked").exists(), "the repair blocked in lock_domain")
        self.assertFalse((self.root / "held-vhost-while-waiting").exists())
        self.assertRegex(result.stdout, r"PRAHO_TENANT_CONVERGED 160 changed=[1-9]")
        self.assertIn("PRAHO_TENANT_CONVERGED 160 changed=0", self.run_program("converge", "160", env=SLOW).stdout)

    def test_contention_after_a_cgi_repair_leaves_no_pending_reload(self) -> None:
        # CGI is turned off (a pending Apache reload), then the site's domain is taken and kept past the budget: Busy,
        # with the reload already applied, so the node's report never reads the busy account as a broken control.
        self.account("163", "udbp", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/udbp", fake_cgi="fcgiwrap")
        self.vhost("163", dirs=[], scriptalias=[])
        (self.root / "real-locks").write_text("")
        lock = self.native / "domains/163.lock"
        holder = self._script("domain-holder", f'take "{self.native}/domains/163"\nexec sleep 30\n')
        # The CGI change runs under the site's web locks; the native operation takes the domain the moment they are
        # given back.
        self._script(
            "after-web-release",
            f'[ -e "{self.root}/released" ] && exit 0\ntouch "{self.root}/released"\n'
            f'"{holder}" >/dev/null 2>&1 &\nwhile [ ! -s "{lock}" ]; do sleep 0.01; done\n',
        )

        def stop_holder() -> None:
            if lock.exists() and lock.read_text().strip().isdigit():
                with contextlib.suppress(ProcessLookupError):
                    os.kill(int(lock.read_text().strip()), signal.SIGKILL)

        self.addCleanup(stop_holder)
        busy = self.run_program("converge", "163")
        self.assertNotEqual(busy.returncode, 0)
        self.assertIn("Busy", busy.stderr)
        self.assertFalse((self.root / "tenant/apache-reload-pending").exists())
        self.assertIn("reload", (self.root / "reloads").read_text())
        self.assertTrue((self.root / "tenant/failed/163").exists())
    def _kill_holder(self, lock: Path) -> None:
        def stop() -> None:
            if lock.exists() and lock.read_text().strip().isdigit():
                with contextlib.suppress(ProcessLookupError):
                    os.kill(int(lock.read_text().strip()), signal.SIGKILL)

        self.addCleanup(stop)

    def test_a_vhost_lock_taken_after_the_look_ends_the_attempt_and_gives_back_the_domain(self) -> None:
        # A native operation takes the site's vhost in the instant between the repair's look and Virtualmin's
        # obtain_lock_web, which then holds the domain while it waits for the vhost: a circular wait with an
        # operation that holds the vhost (or httpd.conf) and wants the domain. The bounded acquire ends the attempt
        # as Contended and gives the domain back, so the repair never waits inside Webmin.
        self.account("165", "udbv", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/udbv")
        self.vhost("165", dirs=["/home/udbv/cgi-bin"], scriptalias=[])
        (self.root / "real-locks").write_text("")
        vhost_lock = self.root / "vhosts/165-80.json.lock"
        holder = self._script("vhost-holder", f'take "{self.root}/vhosts/165-80.json"\nexec sleep 30\n')
        self._script(
            "while-waiting",
            f'[ -e "{self.root}/started" ] && exit 0\ntouch "{self.root}/started"\n'
            f'"{holder}" >/dev/null 2>&1 &\nwhile [ ! -s "{vhost_lock}" ]; do sleep 0.01; done\n',
        )
        self._kill_holder(vhost_lock)
        started = time.monotonic()
        busy = self.run_program("converge", "165", env={"FAKE_LOCK_TRY": "0.5", "FAKE_IDLE_SECONDS": "2"})
        self.assertLess(time.monotonic() - started, 6, busy.stderr)
        self.assertNotEqual(busy.returncode, 0)
        self.assertIn("Busy", busy.stderr)
        self.assertNotIn("still waiting", busy.stderr)
        # The domain the timed-out acquire had already taken was given back.
        self.assertIn(f"unlock {self.native}/domains/165", (self.root / "locks").read_text())

    def test_a_domain_lock_taken_after_the_look_ends_the_attempt_instead_of_blocking(self) -> None:
        self.account("166", "udbw", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account")
        (self.root / "real-locks").write_text("")
        domain_lock = self.native / "domains/166.lock"
        holder = self._script("domain-holder", f'take "{self.native}/domains/166"\nexec sleep 30\n')
        self._script("before-lock-domain", f'"{holder}" >/dev/null 2>&1 &\nwhile [ ! -s "{domain_lock}" ]; do sleep 0.01; done\n')
        self._kill_holder(domain_lock)
        started = time.monotonic()
        busy = self.run_program("converge", "166", env={"FAKE_LOCK_TRY": "0.5", "FAKE_IDLE_SECONDS": "2"})
        self.assertLess(time.monotonic() - started, 6, busy.stderr)
        self.assertNotEqual(busy.returncode, 0)
        self.assertIn("Busy", busy.stderr)
        self.assertNotIn("still waiting", busy.stderr)
        self.assertEqual(self.passwd("udbw")[6], "/bin/bash")

    def test_an_owner_changed_under_the_web_lock_leaves_the_site_untouched(self) -> None:
        self.account("164", "udbu", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/udbu")
        vhost = self.vhost("164", dirs=["/home/udbu/cgi-bin"], scriptalias=[])
        before = vhost.read_text()
        # Runs inside the web lock step, after the account-wide inspection: the owner's UID changes under its name.
        self._script(
            "while-waiting",
            f'sed "s/^udbu:x:1001:/udbu:x:2002:/" "{self.root}/passwd" > "{self.root}/passwd.new" && mv "{self.root}/passwd.new" "{self.root}/passwd"\n',
        )
        refused = self.run_program("converge", "164")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("owner identity does not match", refused.stderr)
        self.assertEqual(vhost.read_text(), before)

    def test_an_owner_changed_while_the_cgi_locks_are_taken_leaves_cgi_untouched(self) -> None:
        self.account("167", "udbc", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/udbc", fake_cgi="fcgiwrap")
        self.vhost("167", dirs=[], scriptalias=[])
        # Runs inside the web lock step the CGI change takes first: the owner's UID changes under its name.
        self._script(
            "while-waiting",
            f'sed "s/^udbc:x:1001:/udbc:x:2002:/" "{self.root}/passwd" > "{self.root}/passwd.new" && mv "{self.root}/passwd.new" "{self.root}/passwd"\n',
        )
        refused = self.run_program("converge", "167")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("owner identity does not match", refused.stderr)
        # Judged again under the locks, before anything changes: CGI stays as it was and no reload is left pending.
        self.assertEqual(self.domain("167")["fake_cgi"], "fcgiwrap")
        self.assertFalse((self.root / "tenant/apache-reload-pending").exists())

    def test_an_account_record_whose_uid_changed_leaves_the_site_untouched(self) -> None:
        # The account's own record changes identity while passwd still holds the old one: refused before any edit.
        self.account("168", "udbm", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/udbm")
        vhost = self.vhost("168", dirs=["/home/udbm/cgi-bin"], scriptalias=[])
        before = vhost.read_text()
        record = self.native / "domains/168"
        self._script("while-waiting", f'sed "s/^uid=1001$/uid=2002/" "{record}" > "{record}.new" && mv "{record}.new" "{record}"\n')
        refused = self.run_program("converge", "168")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("owner identity does not match", refused.stderr)
        self.assertEqual(vhost.read_text(), before)

    def test_an_account_that_stops_being_a_unix_account_mid_repair_leaves_the_site_untouched(self) -> None:
        self.account("169", "udbz", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/udbz")
        vhost = self.vhost("169", dirs=["/home/udbz/cgi-bin"], scriptalias=[])
        before = vhost.read_text()
        record = self.native / "domains/169"
        self._script("while-waiting", f'sed "s/^unix=1$/unix=0/" "{record}" > "{record}.new" && mv "{record}.new" "{record}"\n')
        refused = self.run_program("converge", "169")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("no longer a top-level Unix account", refused.stderr)
        self.assertEqual(vhost.read_text(), before)

    def test_a_lock_refusal_that_never_ends_is_a_recorded_busy_failure(self) -> None:
        self.account("165", "udbr", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account")
        (self.root / "refuse-always").write_text("")
        started = time.monotonic()
        busy = self.run_program("converge", "165")
        self.assertNotEqual(busy.returncode, 0)
        self.assertIn("Busy", busy.stderr)
        self.assertLess(time.monotonic() - started, 4)
        self.assertTrue((self.root / "tenant/failed/165").exists())

    def test_a_holder_appearing_as_usermod_fails_keeps_usermods_own_reason(self) -> None:
        self.account("166", "udbf", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account")
        (self.root / "etc").mkdir()
        (self.root / "usermod-fails").write_text("")
        (self.root / "holder-at-failure").write_text("")
        self.assertNotEqual(self.run_program("converge", "166").returncode, 0)
        recorded = (self.root / "tenant/failed/166").read_text()
        self.assertIn("(status 9)", recorded)
        self.assertNotIn("Busy", recorded)
    def test_an_owner_changed_while_the_repair_waited_leaves_the_site_untouched(self) -> None:
        # The holder changes the owner's UID before it lets go: the attempt judges the owner after its wait, before
        # any site change.
        self.account("158", "udbo", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/udbo")
        vhost = self.vhost("158", dirs=["/home/udbo/cgi-bin"], scriptalias=[])
        before = vhost.read_text()
        (self.root / "etc").mkdir()
        writer = self._script(
            "uid-writer",
            f'echo $$ > "{self.root}/etc/passwd.lock"\nsleep 0.5\n'
            f'sed "s/^udbo:x:1001:/udbo:x:2002:/" "{self.root}/passwd" > "{self.root}/passwd.new"'
            f' && mv "{self.root}/passwd.new" "{self.root}/passwd"\nrm -f "{self.root}/etc/passwd.lock"\n',
        )
        subprocess.run(["/bin/sh", "-c", f'"{writer}" >/dev/null 2>&1 &'], check=True)  # noqa: S603 -- a script this test wrote
        deadline = time.monotonic() + 2
        while not (self.root / "etc/passwd.lock").exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        refused = self.run_program("converge", "158")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("owner identity does not match", refused.stderr)
        self.assertEqual(vhost.read_text(), before)
        self.assertFalse((self.root / "usermod-calls").exists())
        self.assertTrue((self.root / "tenant/failed/158").exists())

    def test_shadows_lock_refusal_alone_is_retried_not_recorded(self) -> None:
        self.account("161", "udbq", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account")
        (self.root / "refuse-at-usermod").write_text("")
        result = self.run_program("converge", "161")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.passwd("udbq")[6], "/bin/false")
        self.assertFalse((self.root / "tenant/failed/161").exists())

    def test_shadows_lock_refusal_is_recognised_whatever_the_callers_locale(self) -> None:
        self.account("163", "udbl", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account")
        (self.root / "refuse-at-usermod").write_text("")
        romanian = {"LC_ALL": "ro_RO.UTF-8", "LC_MESSAGES": "ro_RO.UTF-8", "LANG": "ro_RO.UTF-8", "LANGUAGE": "ro"}
        result = self.run_program("converge", "163", env=romanian)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.passwd("udbl")[6], "/bin/false")
        self.assertFalse((self.root / "tenant/failed/163").exists())

    def test_a_usermod_failure_records_its_decoded_status_and_words(self) -> None:
        self.account("162", "udbf", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account")
        (self.root / "usermod-fails").write_text("")
        self.assertNotEqual(self.run_program("converge", "162").returncode, 0)
        recorded = (self.root / "tenant/failed/162").read_text()
        self.assertIn("(status 9)", recorded)
        self.assertIn("is currently used by process 1", recorded)

    def test_a_stale_user_database_lock_does_not_stall_the_repair(self) -> None:
        self.account("157", "udbs", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account")
        (self.root / "etc").mkdir()
        gone = subprocess.Popen(["/usr/bin/true"])
        gone.wait()
        (self.root / "etc/passwd.lock").write_text(f"{gone.pid}\n")
        started = time.monotonic()
        result = self.run_program("converge", "157")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertLess(time.monotonic() - started, 1.5)
        self.assertEqual(self.passwd("udbs")[6], "/bin/false")

    def test_a_user_database_lock_holds_the_whole_repair_not_only_usermod(self) -> None:
        # The owner is already converged; only the vhost has work. A restore creating the user still holds the account.
        self.account("154", "udbv", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/udbv")
        vhost = self.vhost("154", dirs=["/home/udbv/cgi-bin"], scriptalias=[])
        before = vhost.read_text()
        (self.root / "etc").mkdir()
        holder = subprocess.Popen(["/bin/sleep", "30"])
        self.addCleanup(holder.kill)
        (self.root / "etc/group.lock").write_text(f"{holder.pid}\n")
        busy = self.run_program("converge", "154")
        self.assertNotEqual(busy.returncode, 0)
        self.assertIn("Busy", busy.stderr)
        self.assertEqual(vhost.read_text(), before)
        self.assertTrue((self.root / "tenant/failed/154").exists())

    def test_a_user_database_lock_that_outlasts_the_wait_is_a_recorded_busy_failure(self) -> None:
        self.account("150", "udbh", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account")
        (self.root / "etc").mkdir()
        holder = subprocess.Popen(["/bin/sleep", "30"])
        self.addCleanup(holder.kill)
        (self.root / "etc/passwd.lock").write_text(f"{holder.pid}\n")
        busy = self.run_program("converge", "150")
        self.assertNotEqual(busy.returncode, 0)
        self.assertIn("Busy", busy.stderr)
        # Still a durable failure: the account stays unconverged and is reported, never silently skipped.
        self.assertEqual(self.passwd("udbh")[6], "/bin/bash")
        self.assertTrue((self.root / "tenant/failed/150").exists())

    def test_a_pending_run_leaves_an_account_it_cannot_finish_in_time_queued_and_untouched(self) -> None:
        # Two accounts, both contended for the whole run: the first spends the run's budget and is a recorded Busy
        # failure; the second is never started and stays queued for the next run, so the run ends inside its unit's
        # timeout instead of being killed in the middle of an account.
        for account_id, user in (("170", "pdla"), ("171", "pdlb")):
            self.account(account_id, user, login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account")
            self.run_program("mark-dirty", env={"VIRTUALSERVER_ID": account_id})
        (self.root / "etc").mkdir()
        holder = subprocess.Popen(["/bin/sleep", "30"])
        self.addCleanup(holder.kill)
        (self.root / "etc/passwd.lock").write_text(f"{holder.pid}\n")
        started = time.monotonic()
        result = self.run_program("converge-pending", env={"FAKE_IDLE_SECONDS": "2", "FAKE_PENDING_SECONDS": "2", "FAKE_PENDING_FLOOR": "0.5"})
        self.assertLess(time.monotonic() - started, 3.5, result.stderr)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((self.root / "tenant/failed/170").exists())
        self.assertFalse((self.root / "tenant/failed/171").exists())
        self.assertTrue((self.root / "tenant/dirty/171").exists())
        self.assertFalse((self.root / "tenant/processing/171").exists())
        self.assertEqual((self.passwd("pdla")[6], self.passwd("pdlb")[6]), ("/bin/bash", "/bin/bash"))

    def test_a_home_outside_the_owner_never_becomes_an_open_basedir(self) -> None:
        self.account("145", "kapb", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/kapb", pool=False)
        self.vhost("145", dirs=[], scriptalias=[])
        (self.native / "domains/146").write_text("id=146\ndom=sub.kapb.test\nparent=145\nuser=kapb\nweb=1\nhome=\n")
        self.pool("145", "/home/kapb")
        child = self.pool("146", "/srv/elsewhere", pm="dynamic")
        before = child.read_text()
        self.vhost("146", dirs=[], scriptalias=[])
        self.assertEqual(self.check()["accounts"]["drift"], ["145:php_pool"])
        refused = self.run_program("converge", "145")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("outside the account", refused.stderr)
        # No directive was derived from the empty home: the child pool is untouched.
        self.assertEqual(child.read_text(), before)

    def test_a_failed_fpm_reload_stays_pending_until_a_later_run_reloads(self) -> None:
        self.account("147", "lamb", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/lamb")
        self.vhost("147", dirs=[], scriptalias=[])
        self.pool("147", "/home/lamb", pm="dynamic")
        (self.root / "fpm-fails").write_text("")
        self.assertNotEqual(self.run_program("converge", "147").returncode, 0)
        self.assertTrue((self.root / "tenant/fpm-reload-pending-8.2").exists())
        # The file already holds the repair; until FPM loads it, the pool is still drift.
        self.assertEqual(self.check()["accounts"]["drift"], ["147:php_pool"])
        (self.root / "fpm-fails").unlink()
        self.assertEqual(self.run_program("converge", "147").returncode, 0)
        self.assertFalse((self.root / "tenant/fpm-reload-pending-8.2").exists())
        self.assertEqual(self.check()["accounts"]["drift"], [])

    def test_a_pool_fpm_refuses_is_restored_without_touching_the_running_fpm(self) -> None:
        self.account("148", "mub", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/mub")
        self.vhost("148", dirs=[], scriptalias=[])
        path = self.pool("148", "/home/mub", pm="dynamic")
        before = path.read_text()
        (self.root / "fpm-refuses").write_text("")
        self.assertNotEqual(self.run_program("converge", "148").returncode, 0)
        self.assertEqual(path.read_text(), before)
        self.assertFalse((self.root / "fpm-reloads").exists())
        self.assertFalse((self.root / "tenant/fpm-reload-pending-8.2").exists())

    def test_no_pool_changes_without_a_validator(self) -> None:
        self.account("149", "nub", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/nub")
        self.vhost("149", dirs=[], scriptalias=[])
        path = self.pool("149", "/home/nub", pm="dynamic")
        before = path.read_text()
        (self.root / "php-fpm8.2").unlink()
        refused = self.run_program("converge", "149")
        self.assertIn("validator unavailable", refused.stderr)
        self.assertEqual(path.read_text(), before)

    def test_an_unreadable_fence_directory_counts_as_an_active_fence(self) -> None:
        self.account("150", "xib", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/xib")
        self.vhost("150", dirs=[], scriptalias=[])
        self.pool("150", "/home/xib", pm="dynamic")
        (self.root / "fences").write_text("not a directory")
        deferred = self.run_program("converge", "150")
        self.assertNotEqual(deferred.returncode, 0)
        self.assertFalse((self.root / "fpm-reloads").exists())

    def test_adjacent_quoted_words_are_separate_as_in_apache(self) -> None:
        self.write_config({**self.config(), "apache_config": 'AllowOverride "AuthConfig""FileInfo"'})
        self.assertEqual(self.run_program("apply-templates").returncode, 0)
        self.assertEqual(self.config()["apache_config"], 'AllowOverride "AuthConfig""FileInfo"')
        self.account("151", "omib", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/omib")
        self.vhost("151", dirs=["/home/omib/public_html"], scriptalias=[], options={"/home/omib/public_html": ['"+FollowSymLinks""-Indexes"']})
        self.assertEqual(self.check()["accounts"]["drift"], ["151:htaccess"])

    def test_the_legacy_php_fpm_flag_is_dropped_and_unknown_entries_are_refused(self) -> None:
        self.write_config({**self.config(), "php_fpm": "1"})
        self.assertEqual(self.run_program("apply-templates").returncode, 0)
        self.assertNotIn("\t1\t", "\t" + self.config()["php_fpm"] + "\t")
        self.assertTrue(self.config()["php_fpm"].startswith("php_admin_value[open_basedir]"))
        self.write_config({**self.config(), "php_fpm": "not a directive"})
        refused = self.run_program("apply-templates")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("pool directive", refused.stderr)

    def test_a_custom_template_with_its_own_process_manager_is_converged(self) -> None:
        (self.native / "templates/7").write_text("php_fpm=none\nphp_fpmtype=dynamic\n")
        self.assertEqual(self.run_program("apply-templates").returncode, 0)
        self.assertEqual((self.native / "templates/7").read_text(), "php_fpm=none\nphp_fpmtype=ondemand\n")

    def test_a_rejected_repair_keeps_an_earlier_reload_obligation(self) -> None:
        self.account("152", "pib", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/pib")
        self.account("153", "rhob", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/rhob")
        for identity in ("152", "153"):
            self.vhost(identity, dirs=[], scriptalias=[])
        self.pool("152", "/home/pib", pm="dynamic")
        self.pool("153", "/home/rhob", pm="dynamic")
        (self.root / "fpm-fails").write_text("")
        self.assertNotEqual(self.run_program("converge", "152").returncode, 0)
        (self.root / "fpm-fails").unlink()
        (self.root / "fpm-refuses").write_text("")
        self.assertNotEqual(self.run_program("converge", "153").returncode, 0)
        self.assertTrue((self.root / "tenant/fpm-reload-pending-8.2").exists())
        (self.root / "fpm-refuses").unlink()
        self.assertEqual(self.run_program("converge", "152").returncode, 0)
        self.assertEqual((self.root / "fpm-reloads").read_text().count("reload"), 2)

    def test_a_home_with_a_path_separator_is_refused(self) -> None:
        self.account("154", "sigb", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/sigb", pool=False)
        self.vhost("154", dirs=[], scriptalias=[])
        (self.native / "domains/155").write_text("id=155\ndom=sub.sigb.test\nparent=154\nuser=sigb\nweb=1\nhome=/home/sigb/sub:/:x\n")
        self.vhost("155", dirs=[], scriptalias=[])
        self.pool("154", "/home/sigb")
        child = self.pool("155", "/home/sigb/sub", pm="dynamic")
        before = child.read_text()
        self.assertEqual(self.check()["accounts"]["drift"], ["154:php_pool"])
        refused = self.run_program("converge", "154")
        self.assertIn("character", refused.stderr)
        self.assertEqual(child.read_text(), before)

    def test_a_home_below_a_symlink_is_not_canonical(self) -> None:
        base = self.root / "realhomes/taub"
        base.mkdir(parents=True)
        outside = self.root / "elsewhere"
        outside.mkdir()
        (base / "link").symlink_to(outside)
        self.account("156", "taub", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home=str(base), pool=False)
        self.vhost("156", dirs=[], scriptalias=[])
        (self.native / "domains/157").write_text(f"id=157\ndom=sub.taub.test\nparent=156\nuser=taub\nweb=1\nhome={base}/link\n")
        self.vhost("157", dirs=[], scriptalias=[])
        self.pool("156", str(base))
        child = self.pool("157", f"{base}/link", pm="dynamic")
        before = child.read_text()
        refused = self.run_program("converge", "156", env={"PRAHO_REAL_PATHS": "1"})
        self.assertIn("not canonical", refused.stderr)
        self.assertEqual(child.read_text(), before)

    def test_a_released_journal_needs_the_exact_schema(self) -> None:
        self.account("158", "upsb", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/upsb")
        self.vhost("158", dirs=[], scriptalias=[])
        self.pool("158", "/home/upsb", pm="dynamic")
        (self.root / "fences").mkdir()
        (self.root / "fences/7.json").write_text('{"schema": "2broken", "phase": "released"}')
        self.assertNotEqual(self.run_program("converge", "158").returncode, 0)
        self.assertFalse((self.root / "fpm-reloads").exists())

    def node_files(self) -> None:
        for name, mode in (("home", 0o711), ("var-log", 0o755), ("logs", 0o751)):
            path = self.root / name
            path.mkdir(exist_ok=True)
            # BSD temp directories hand new entries the parent's group; the program expects the test's own group.
            os.chown(path, -1, os.getegid())
            path.chmod(mode)
        (self.root / "apache-umask").write_text("0027\n")
        (self.root / "umask.conf").write_text("[Service]\nUMask=0027\n")
        (self.root / "home-tmpfiles.conf").write_text("# managed\nQ /home 0711 root root -\nq /srv 0755 - - -\n")
        (self.root / "home-tmpfiles.conf").chmod(0o644)
        (self.root / "proc/4242").mkdir(parents=True, exist_ok=True)
        (self.root / "proc/4242/status").write_text("Name:\tapache2\nUmask:\t0027\nState:\tS\n")

    def test_node_files_pass_only_with_every_mode_and_the_apache_umask(self) -> None:
        self.node_files()
        self.assertEqual(self.check()["controls"]["files"], "pass")
        for breaks in ("home", "logs", "umask", "dropin", "running", "tmpfiles", "tmpfiles-0755", "tmpfiles-writable", "tmpfiles-quoted", "tmpfiles-slash", "tmpfiles-single"):
            with self.subTest(breaks=breaks):
                self.node_files()
                if breaks == "tmpfiles":
                    # Without the override, systemd-tmpfiles sets /home back to 0755 at the next boot.
                    (self.root / "home-tmpfiles.conf").unlink()
                elif breaks == "tmpfiles-0755":
                    (self.root / "home-tmpfiles.conf").write_text("Q /home 0711 root root -\nd /home 0755 - - -\n")
                elif breaks in ("tmpfiles-quoted", "tmpfiles-slash", "tmpfiles-single"):
                    # tmpfiles reads a quoted path, or one with trailing slashes, as /home itself.
                    other = {"tmpfiles-quoted": 'z "/home" 0755 root root -', "tmpfiles-slash": "d /home// 0755 - - -",
                             "tmpfiles-single": "z '/home/' 0755 root root -"}[breaks]
                    (self.root / "home-tmpfiles.conf").write_text(f"Q /home 0711 root root -\n{other}\n")
                elif breaks == "tmpfiles-writable":
                    (self.root / "home-tmpfiles.conf").chmod(0o666)
                elif breaks == "umask":
                    (self.root / "apache-umask").write_text("0022\n")
                elif breaks == "dropin":
                    (self.root / "umask.conf").unlink()
                elif breaks == "running":
                    # The unit says 0027, but the Apache parent was started before the drop-in landed.
                    (self.root / "proc/4242/status").write_text("Name:\tapache2\nUmask:\t0022\n")
                else:
                    (self.root / breaks).chmod(0o755)
                self.assertEqual(self.check()["controls"]["files"], "fail")

    def files_control(self, *, root_gid: int, syslog_gid: int) -> object:
        env = {"FAKE_ROOT_GID": str(root_gid), "FAKE_SYSLOG_GID": str(syslog_gid)}
        return json.loads(self.run_program("check", env=env).stdout)["controls"]["files"]

    def test_var_log_keeps_the_distributions_owner_and_mode_but_never_world_writable(self) -> None:
        # The directory's group stands for root or for syslog, depending on which gid the program is told is which.
        self.node_files()
        group, other = os.getegid(), os.getegid() + 4242
        (self.root / "var-log").chmod(0o775)
        self.assertEqual(self.files_control(root_gid=other, syslog_gid=group), "pass")  # Ubuntu: root:syslog 0775
        self.assertEqual(self.files_control(root_gid=group, syslog_gid=other), "fail")  # root:root 0775
        (self.root / "var-log").chmod(0o755)
        self.assertEqual(self.files_control(root_gid=group, syslog_gid=other), "pass")  # root:root 0755
        self.assertEqual(self.files_control(root_gid=other, syslog_gid=group), "fail")  # root:syslog 0755
        (self.root / "var-log").chmod(0o777)
        self.assertEqual(self.files_control(root_gid=other, syslog_gid=group), "fail")
        self.assertEqual(self.files_control(root_gid=group, syslog_gid=other), "fail")

    def test_a_log_apache_recreated_is_drift_queued_by_the_timer_and_handed_back(self) -> None:
        self.account("160", "chib", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/chib")
        self.vhost("160", dirs=[], scriptalias=[], **self.logs("chib.test"))
        access = self.root / "logs/chib.test_access_log"
        access.write_text("")
        os.chown(access, -1, os.getegid())
        access.chmod(0o640)
        error = self.root / "logs/chib.test_error_log"
        self.assertEqual(self.check()["controls"]["logs"], "pass")
        # Apache recreates a deleted log as root under its umask: 0640 but the wrong group, or 0644 without it.
        error.write_text("")
        error.chmod(0o644)
        self.assertEqual(self.check()["accounts"]["drift"], ["160:logs"])
        self.assertIn("logs=1", self.run_program("retry-failed").stdout)
        self.assertTrue((self.root / "tenant/dirty/160").exists())
        self.assertEqual(self.run_program("converge-pending").returncode, 0)
        self.assertEqual(error.stat().st_mode & 0o7777, 0o640)
        self.assertEqual(self.check()["controls"]["logs"], "pass")
        self.assertIn("logs=0", self.run_program("retry-failed").stdout)

    def test_no_log_is_granted_without_affirmative_owner_and_group_records(self) -> None:
        self.account("190", "aff", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/aff")
        self.vhost("190", dirs=[], scriptalias=[], **self.logs("aff.test"))
        access = self.root / "logs/aff.test_access_log"
        access.write_text("")
        access.chmod(0o644)
        group = (self.root / "group").read_text()
        for case, content in (("group missing", ""), ("group twice", group + group)):
            with self.subTest(case=case):
                (self.root / "group").write_text(content)
                refused = self.run_program("converge", "190")
                self.assertNotEqual(refused.returncode, 0)
                self.assertEqual(access.stat().st_mode & 0o7777, 0o644)
        (self.root / "group").write_text(group)
        self.assertEqual(self.run_program("converge", "190").returncode, 0)
        self.assertEqual(access.stat().st_mode & 0o7777, 0o640)
        # Shared afterwards: a log already private to this account is drift again.
        (self.root / "group").write_text(group.replace("www-data", "www-data,other"))
        self.assertIn("190:logs", self.check()["accounts"]["drift"])

    def test_no_log_is_granted_to_a_group_another_account_shares(self) -> None:
        self.account("182", "rhoc", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/rhoc")
        self.vhost("182", dirs=[], scriptalias=[], **self.logs("rhoc.test"))
        access = self.root / "logs/rhoc.test_access_log"
        for case, passwd_extra, group_line, granted in (
            ("apache only", "", "rhoc:x:2182:www-data\n", True),
            ("another primary", passwd_record("other", 1500, 2182, "", "/home/other", "/bin/false"), "rhoc:x:2182:\n", False),
            ("another member", "", "rhoc:x:2182:www-data,other\n", False),
        ):
            with self.subTest(case=case):
                access.write_text("")
                access.chmod(0o644)
                base = (self.root / "passwd").read_text().split("other:x:")[0]
                (self.root / "passwd").write_text(base + passwd_extra)
                (self.root / "group").write_text(group_line)
                result = self.run_program("converge", "182")
                self.assertEqual(result.returncode == 0, granted, result.stderr)
                self.assertEqual(access.stat().st_mode & 0o7777, 0o640 if granted else 0o644)
                if not granted:
                    self.assertIn("group is shared", result.stderr)
                    self.assertIn("182:logs", self.check()["accounts"]["drift"])

    def test_a_log_symlink_is_never_followed(self) -> None:
        self.account(
            "161", "psib", login_shell="/bin/bash", gecos="PRAHO=seed", owner="PRAHO=seed", web="1", home="/home/psib"
        )
        self.vhost("161", dirs=[], scriptalias=[], **self.logs("psib.test"))
        pool = self.pool("161", "/home/psib", pm="dynamic")
        target = self.root / "shadow"
        target.write_text("secret")
        target.chmod(0o600)
        (self.root / "logs/psib.test_access_log").symlink_to(target)
        self.assertEqual(self.check()["accounts"]["drift"], ["161:shell", "161:gecos", "161:php_pool", "161:logs"])
        refused = self.run_program("converge", "161")
        self.assertNotEqual(refused.returncode, 0)
        self.assertRegex(refused.stderr, "cannot be opened safely|cannot be identified")
        self.assertEqual(target.stat().st_mode & 0o7777, 0o600)
        # The other repairs did not wait for the refused log.
        self.assertEqual(self.passwd("psib")[6], "/bin/false")
        self.assertEqual(self.passwd("psib")[4], "Hosting account")
        self.assertIn("pm = ondemand", pool.read_text())

    def test_root_never_resolves_a_log_destination_through_a_linked_ancestor(self) -> None:
        # An account whose own logs are private.
        self.account("189", "priv", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/priv")
        self.vhost("189", dirs=[], scriptalias=[], **self.logs("priv.test"))
        self.assertEqual(self.run_program("converge", "189").returncode, 0)
        self.assertEqual(self.check()["controls"]["logs"], "pass")
        # Another account writes through a directory link into a tree root does not protect.
        self.account("188", "anc", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/anc")
        outside = self.root / "customer-tree"
        outside.mkdir()
        (outside / "anc.test_access_log").write_text("")
        (outside / "anc.test_access_log").chmod(0o644)
        linked = self.root / "linked-logs"
        linked.symlink_to(outside)
        self.vhost("188", dirs=[], scriptalias=[], customlog=[f"{linked}/anc.test_access_log combined"])
        report = self.check()
        # Unidentified, so no account's logs can be shown to be its own: the node verdict and the account fail closed.
        self.assertEqual(report["controls"]["logs"], "fail")
        self.assertIn("189:logs", report["accounts"]["drift"])
        self.assertEqual((outside / "anc.test_access_log").stat().st_mode & 0o7777, 0o644)

    def test_logs_outside_the_account_log_directory_are_not_managed(self) -> None:
        self.account("162", "omgb", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/omgb")
        self.vhost("162", dirs=[], scriptalias=[], customlog=["/srv/elsewhere/omgb.test combined", '"|/usr/bin/logger" x'])
        self.assertEqual(self.check()["accounts"]["drift"], [])

    def test_every_log_directive_is_managed_and_a_log_named_for_another_site_is_refused(self) -> None:
        self.account("163", "phib", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/phib")
        second = self.root / "logs/phib.test_extra_log"
        second.write_text("")
        second.chmod(0o644)
        self.vhost("163", dirs=[], scriptalias=[], **self.logs("phib.test", extra=[f"{second} combined"]))
        self.assertEqual(self.check()["accounts"]["drift"], ["163:logs"])
        self.assertEqual(self.run_program("converge", "163").returncode, 0)
        self.assertEqual(second.stat().st_mode & 0o7777, 0o640)
        foreign = self.root / "logs/other.test_access_log"
        foreign.write_text("")
        foreign.chmod(0o600)
        self.vhost("163", dirs=[], scriptalias=[], **self.logs("phib.test", extra=[f"{foreign} combined"]))
        self.assertEqual(self.check()["accounts"]["drift"], ["163:logs"])
        refused = self.run_program("converge", "163")
        self.assertIn("not named for its site", refused.stderr)
        self.assertEqual(foreign.stat().st_mode & 0o7777, 0o600)

    def test_a_correctly_named_log_another_account_also_writes_is_never_handed_over(self) -> None:
        for identity, user in (("166", "alfa"), ("167", "zulu")):
            self.account(identity, user, login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home=f"/home/{user}")
        shared = self.root / "logs/alfa.test_access_log"
        shared.write_text("")
        shared.chmod(0o600)
        self.vhost("166", dirs=[], scriptalias=[], **self.logs("alfa.test"))
        self.vhost("167", dirs=[], scriptalias=[], customlog=[f"{shared} combined"])
        drift = self.check()["accounts"]["drift"]
        self.assertIn("166:logs", drift)
        self.assertIn("167:logs", drift)
        refused = self.run_program("converge", "166")
        self.assertIn("shared with another account", refused.stderr)
        self.assertEqual(shared.stat().st_mode & 0o7777, 0o600)

    def test_a_refused_log_never_stops_the_sites_other_logs(self) -> None:
        self.account("168", "zeta", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/zeta")
        foreign = self.root / "logs/aaa.test_access_log"
        foreign.write_text("")
        error = self.root / "logs/zeta.test_error_log"
        error.write_text("")
        error.chmod(0o644)
        self.vhost("168", dirs=[], scriptalias=[], customlog=[f"{foreign} combined"], errorlog=[str(error)])
        refused = self.run_program("converge", "168")
        self.assertIn("not named for its site", refused.stderr)
        self.assertEqual(error.stat().st_mode & 0o7777, 0o640)

    def test_equivalent_spellings_of_a_log_path_are_managed(self) -> None:
        self.account("169", "etab2", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/etab2")
        log = self.root / "logs/etab2.test_access_log"
        log.write_text("")
        log.chmod(0o644)
        self.vhost("169", dirs=[], scriptalias=[], transferlog=[f"{self.root}/logs/./etab2.test_access_log"], errorlog=[f"{self.root}/logs//etab2.test_error_log"])
        self.assertEqual(self.check()["accounts"]["drift"], ["169:logs"])
        self.assertEqual(self.run_program("converge", "169").returncode, 0)
        self.assertEqual(log.stat().st_mode & 0o7777, 0o640)
        self.vhost("169", dirs=[], scriptalias=[], errorlog=[f"{self.root}/logs/sub/../etab2.test_error_log"])
        self.assertEqual(self.check()["accounts"]["drift"], ["169:logs"])

    def shared_log_pair(self) -> Path:
        for identity, user in (("170", "aone"), ("171", "ztwo")):
            self.account(identity, user, login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home=f"/home/{user}")
        shared = self.root / "logs/aone.test_access_log"
        shared.write_text("")
        shared.chmod(0o600)
        self.vhost("170", dirs=[], scriptalias=[], **self.logs("aone.test"))
        return shared

    def test_a_second_writer_through_a_symlink_or_another_spelling_is_still_a_second_writer(self) -> None:
        shared = self.shared_log_pair()
        alias = self.root / "logs/ztwo.test_access_log"
        alias.symlink_to(shared)
        parent_spelling = f"{self.root}/logs/../logs/aone.test_access_log"
        for destination in (str(alias), parent_spelling, f"/srv/../{str(shared).lstrip('/')}"):
            with self.subTest(destination=destination):
                self.vhost("171", dirs=[], scriptalias=[], customlog=[f"{destination} combined"])
                refused = self.run_program("converge", "170")
                # A link is never resolved as root, so it cannot be shown to be private: refused either way.
                self.assertRegex(refused.stderr, "shared with another account|exclusivity cannot be established")
                self.assertEqual(shared.stat().st_mode & 0o7777, 0o600)

    def test_no_log_is_handed_over_while_another_sites_logs_cannot_be_read(self) -> None:
        shared = self.shared_log_pair()
        # Account 171's web site has no resolvable vhost, so it could be writing anywhere.
        refused = self.run_program("converge", "170")
        self.assertIn("exclusivity cannot be established", refused.stderr)
        self.assertEqual(shared.stat().st_mode & 0o7777, 0o600)

    def test_a_relative_destination_blocks_grants_and_a_known_conflict_still_shows(self) -> None:
        shared = self.shared_log_pair()
        self.vhost("171", dirs=[], scriptalias=[], customlog=["../../logs/aone.test_access_log combined"])
        refused = self.run_program("converge", "170")
        self.assertIn("exclusivity cannot be established", refused.stderr)
        self.assertEqual(shared.stat().st_mode & 0o7777, 0o600)
        # A correctly permissioned log written by two accounts is drift even while a third site is unreadable.
        os.chown(shared, -1, os.getegid())
        shared.chmod(0o640)
        self.vhost("171", dirs=[], scriptalias=[], customlog=[f"{shared} combined"])
        self.account("173", "thrc", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/thrc")
        self.assertIn("170:logs", self.check()["accounts"]["drift"])

    def test_a_destination_that_cannot_be_identified_fails_the_logs_control(self) -> None:
        shared = self.shared_log_pair()
        os.chown(shared, -1, os.getegid())
        shared.chmod(0o640)
        # A symlink loop cannot be resolved by anyone, root included: stat fails with ELOOP, not ENOENT.
        loop = self.root / "loop"
        loop.symlink_to(loop)
        self.vhost("171", dirs=[], scriptalias=[], customlog=[f"{self.root}/elsewhere.log combined"])
        self.assertEqual(self.check()["controls"]["logs"], "pass")
        self.vhost("171", dirs=[], scriptalias=[], customlog=[f"{loop} combined"])
        self.assertEqual(self.check()["controls"]["logs"], "fail")

    def test_syslog_is_a_relative_file_name_for_access_logs(self) -> None:
        shared = self.shared_log_pair()
        self.vhost("171", dirs=[], scriptalias=[], customlog=["syslog combined"], errorlog=["syslog:local1"])
        refused = self.run_program("converge", "170")
        self.assertIn("exclusivity cannot be established", refused.stderr)
        self.assertEqual(shared.stat().st_mode & 0o7777, 0o600)
        self.vhost("171", dirs=[], scriptalias=[], errorlog=["syslog:local1"])
        self.assertEqual(self.run_program("converge", "170").returncode, 0)

    def test_an_ambiguous_directive_never_stops_the_sites_other_logs(self) -> None:
        self.account("172", "kapc", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/kapc")
        error = self.root / "logs/kapc.test_error_log"
        error.write_text("")
        error.chmod(0o644)
        self.vhost("172", dirs=[], scriptalias=[], customlog=[f"{self.root}/logs/sub/kapc.test_access_log combined"], errorlog=[str(error)])
        refused = self.run_program("converge", "172")
        self.assertIn("Ambiguous account log path", refused.stderr)
        self.assertEqual(error.stat().st_mode & 0o7777, 0o640)

    def test_a_reload_pending_for_another_fpm_service_is_not_this_sites_drift(self) -> None:
        self.account("164", "chib2", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/chib2")
        self.vhost("164", dirs=[], scriptalias=[])
        (self.root / "tenant").mkdir(exist_ok=True)
        (self.root / "tenant/fpm-reload-pending-8.5").write_text("1\n")
        self.assertEqual(self.check()["accounts"]["drift"], [])

    def test_a_string_schema_is_not_a_released_journal(self) -> None:
        self.account("165", "upsc", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", home="/home/upsc")
        self.vhost("165", dirs=[], scriptalias=[])
        self.pool("165", "/home/upsc", pm="dynamic")
        (self.root / "fences").mkdir()
        (self.root / "fences/7.json").write_text('{"schema": "2", "phase": "released"}')
        self.assertNotEqual(self.run_program("converge", "165").returncode, 0)
        self.assertFalse((self.root / "fpm-reloads").exists())
        (self.root / "fences/7.json").write_text('{"schema": 2, "phase": "released"}')
        self.assertEqual(self.run_program("converge", "165").returncode, 0)

    def test_the_named_suid_binaries_pass_only_without_the_bits_and_with_a_statoverride(self) -> None:
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        chfn = bin_dir / "chfn"
        chfn.write_text("")
        db = self.root / "statoverride"
        # No database at all cannot prove anything.
        self.assertEqual(self.check()["controls"]["suid"], "fail")
        db.write_text("root messagebus 4754 /usr/lib/dbus-1.0/dbus-daemon-launch-helper\n")
        chfn.chmod(0o4755)
        self.assertEqual(self.check()["controls"]["suid"], "fail")
        # The bit is off, but nothing keeps a package upgrade from restoring it.
        chfn.chmod(0o755)
        self.assertEqual(self.check()["controls"]["suid"], "fail")
        db.write_text(f"root root 4755 {chfn}\n")
        self.assertEqual(self.check()["controls"]["suid"], "fail")
        db.write_text(f"root messagebus 4754 /usr/lib/dbus-1.0/dbus-daemon-launch-helper\nroot root 755 {chfn}\n")
        # The absent at binary needs nothing.
        self.assertEqual(self.check()["controls"]["suid"], "pass")

    KERNEL_VALUES: ClassVar[dict[str, str]] = {
        "kernel/yama/ptrace_scope": "2", "kernel/dmesg_restrict": "1", "kernel/kptr_restrict": "2",
        "fs/suid_dumpable": "0", "vm/unprivileged_userfaultfd": "0", "kernel/perf_event_paranoid": "3",
        "kernel/unprivileged_bpf_disabled": "1", "fs/protected_fifos": "2", "fs/protected_regular": "2",
        "kernel/unprivileged_userns_clone": "0",
    }

    def kernel_host(self) -> None:
        for name, value in self.KERNEL_VALUES.items():
            path = self.root / "proc/sys" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"{value}\n")
        (self.root / "proc/mounts").write_text("sysfs /sys sysfs rw 0 0\nproc /proc proc rw,nosuid,nodev,noexec,relatime,gid=990,hidepid=invisible 0 0\n")
        (self.root / "fstab").write_text("# static\nproc /proc proc defaults,hidepid=invisible,gid=proc 0 0\n")
        persisted = {name.replace("/", "."): value for name, value in self.KERNEL_VALUES.items()}
        (self.root / "99-praho-kernel.conf").write_text("# managed\n" + "".join(f"{k} = {v}\n" for k, v in persisted.items()))
        (self.root / "99-praho-kernel.conf").chmod(0o644)
        (self.root / "group").write_text("root:x:0:\nproc:x:990:\nusers:x:100:\n")
        # The kernel tests define no hosting accounts; each fixture starts from the same account list.
        (self.root / "passwd").write_text("")
        # The crash reporter is purged and its unit masked.
        (self.root / "status-apport").unlink(missing_ok=True)
        (self.root / "enabled-apport.service").write_text("masked\n")
        for marker in ("detect-odd",):
            (self.root / marker).unlink(missing_ok=True)

    def test_the_kernel_tier_is_skipped_only_inside_a_container(self) -> None:
        (self.root / "container").write_text("")
        self.assertEqual(self.check()["controls"]["kernel"], "skipped")

    def test_the_kernel_tier_passes_only_with_every_value_live_and_persistent(self) -> None:
        self.kernel_host()
        self.assertEqual(self.check()["controls"]["kernel"], "pass")
        breaks = {
            "sysctl": lambda: (self.root / "proc/sys/kernel/kptr_restrict").write_text("1\n"),
            "userns": lambda: (self.root / "proc/sys/kernel/unprivileged_userns_clone").write_text("1\n"),
            "hidepid": lambda: (self.root / "proc/mounts").write_text("proc /proc proc rw,relatime 0 0\n"),
            "gid": lambda: (self.root / "proc/mounts").write_text("proc /proc proc rw,gid=4,hidepid=invisible 0 0\n"),
            "fstab": lambda: (self.root / "fstab").write_text("# proc /proc proc defaults,hidepid=invisible,gid=proc 0 0\n"),
            "dropin": (self.root / "99-praho-kernel.conf").unlink,
            "dropin-truncated": lambda: (self.root / "99-praho-kernel.conf").write_text("kernel.dmesg_restrict = 1\n"),
            "dropin-wrong": lambda: self.replace_in("99-praho-kernel.conf", "fs.suid_dumpable = 0", "fs.suid_dumpable = 2"),
            "proc-primary": lambda: self.append(
                "passwd", passwd_record("tenant", 2001, 990, "Hosting account", "/home/tenant", "/bin/false")
            ),
            "proc-twin": lambda: self.append("group", "twin:x:990:tenant\n"),
            "proc-twin-empty": lambda: self.append("group", "twin:x:990:\n"),
            "dropin-writable": lambda: (self.root / "99-praho-kernel.conf").chmod(0o666),
            "detector": lambda: (self.root / "detect-odd").write_text(""),
            # apport.service sets fs.suid_dumpable back to 2 at boot, after systemd-sysctl.
            "apport-installed": lambda: (self.root / "status-apport").write_text("install ok installed"),
            "apport-unmasked": (self.root / "enabled-apport.service").unlink,
            "apport-enabled": lambda: (self.root / "enabled-apport.service").write_text("enabled\n"),
        }
        for name, apply in breaks.items():
            with self.subTest(breaks=name):
                self.kernel_host()
                self.assertEqual(self.check()["controls"]["kernel"], "pass")
                apply()
                self.assertEqual(self.check()["controls"]["kernel"], "fail")

    def append(self, name: str, text: str) -> None:
        path = self.root / name
        path.write_text(path.read_text() + text)

    def replace_in(self, name: str, old: str, new: str) -> None:
        path = self.root / name
        path.write_text(path.read_text().replace(old, new))

    def test_a_proc_group_with_members_is_not_an_exemption(self) -> None:
        self.kernel_host()
        result = self.run_program("check", env={"PROC_MEMBERS": "alice"})
        self.assertEqual(json.loads(result.stdout)["controls"]["kernel"], "fail")

    def test_an_apparmor_kernel_needs_its_own_user_namespace_switch(self) -> None:
        self.kernel_host()
        (self.root / "proc/sys/kernel/unprivileged_userns_clone").unlink()
        self.replace_in("99-praho-kernel.conf", "kernel.unprivileged_userns_clone = 0", "kernel.apparmor_restrict_unprivileged_userns = 1")
        apparmor = self.root / "proc/sys/kernel/apparmor_restrict_unprivileged_userns"
        apparmor.write_text("0\n")
        self.assertEqual(self.check()["controls"]["kernel"], "fail")
        apparmor.write_text("1\n")
        self.assertEqual(self.check()["controls"]["kernel"], "pass")

    def update_host(self) -> None:
        (self.root / "apt-blacklist").write_text(
            'Unattended-Upgrade::Package-Blacklist "";\nUnattended-Upgrade::Package-Blacklist:: "webmin";\n'
        )
        (self.root / "enabled-apt-daily-upgrade.timer").write_text("enabled\n")
        (self.root / "active-apt-daily-upgrade.timer").write_text("")

    def test_update_safety_needs_the_kernel_unheld_and_the_upgrade_timer_running(self) -> None:
        self.update_host()
        self.assertEqual(self.check()["controls"]["update_safety"], "pass")
        breaks = {
            "kernel-held": lambda: self.append("apt-blacklist", 'Unattended-Upgrade::Package-Blacklist:: "linux-image-amd64";\n'),
            "disabled": lambda: (self.root / "enabled-apt-daily-upgrade.timer").write_text("disabled\n"),
            "stopped": (self.root / "active-apt-daily-upgrade.timer").unlink,
            "apt-config": lambda: (self.root / "apt-config-fails").write_text(""),
        }
        for name, apply in breaks.items():
            with self.subTest(breaks=name):
                self.update_host()
                (self.root / "apt-config-fails").unlink(missing_ok=True)
                self.assertEqual(self.check()["controls"]["update_safety"], "pass")
                apply()
                self.assertEqual(self.check()["controls"]["update_safety"], "fail")

    def test_a_failed_resume_stays_visible_until_a_later_resume_succeeds(self) -> None:
        self.update_host()
        self.assertEqual(self.check()["controls"]["update_safety"], "pass")
        (self.root / "resume-failed").write_text("systemctl start failed\n")
        self.assertEqual(self.check()["controls"]["update_safety"], "fail")

    def test_only_the_templates_reviewed_packages_may_be_held_back(self) -> None:
        for entry, verdict in (
            ("virtualmin", "pass"),
            ("usermin", "pass"),
            # Entries are regular expressions; none but the reviewed names can be shown to leave the kernel alone.
            ("util-linux", "fail"),
            ("linux-image-7", "fail"),
            ("linux-image-(?!6[.]8[.])[0-9].*-generic$", "fail"),
            (".*", "fail"),
        ):
            with self.subTest(entry=entry):
                self.update_host()
                self.append("apt-blacklist", f'Unattended-Upgrade::Package-Blacklist:: "{entry}";\n')
                self.assertEqual(self.check()["controls"]["update_safety"], verdict)

    def test_a_paused_upgrade_timer_passes_only_with_its_own_resume_recorded_and_armed(self) -> None:
        self.update_host()
        (self.root / "active-apt-daily-upgrade.timer").unlink()
        self.assertEqual(self.check()["controls"]["update_safety"], "fail")
        record = self.root / "apt-pause-timers"
        record.write_text("1766000000000000000\napt-daily.timer\napt-daily-upgrade.timer\n")
        self.assertEqual(self.check()["controls"]["update_safety"], "fail")
        # A resume bound to another pause cannot restore this one.
        (self.root / "active-praho-apt-resume-17.timer").write_text("")
        self.assertEqual(self.check()["controls"]["update_safety"], "fail")
        (self.root / "active-praho-apt-resume-1766000000000000000.timer").write_text("")
        self.assertEqual(self.check()["controls"]["update_safety"], "pass")
        record.write_text("1766000000000000000\napt-daily.timer\n")
        self.assertEqual(self.check()["controls"]["update_safety"], "fail")
        record.write_text("apt-daily.timer\napt-daily-upgrade.timer\n")
        self.assertEqual(self.check()["controls"]["update_safety"], "fail")
        # The armed resume compares the header exactly; one it would ignore never counts as armed.
        for header in ("1766000000000000000 \n", "1766000000000000000\r\n"):
            record.write_text(header + "apt-daily-upgrade.timer\n")
            self.assertEqual(self.check()["controls"]["update_safety"], "fail", repr(header))

    def test_unreadable_repair_state_or_a_stopped_trigger_blocks_the_report(self) -> None:
        self.assertEqual(self.check()["controls"]["dispatcher"], "pass")
        for breaks in ("file", "missing", "open", "timer", "service", "empty service", "masked service", "no owner write"):
            with self.subTest(breaks=breaks):
                processing = self.root / "tenant/processing"
                if breaks == "file":
                    processing.rmdir()
                    processing.write_text("not a directory")
                elif breaks == "missing":
                    processing.rmdir()
                elif breaks == "open":
                    processing.chmod(0o755)
                elif breaks == "timer":
                    (self.root / "active-praho-tenant-retry.timer").unlink()
                elif breaks == "service":
                    (self.root / "retry.service").unlink()
                elif breaks == "empty service":
                    (self.root / "retry.service").write_text("")
                elif breaks == "masked service":
                    (self.root / "load-retry.service").write_text("masked\n")
                else:
                    processing.chmod(0o500)
                report = self.check()
                if breaks in ("file", "missing", "open", "no owner write"):
                    # Unknown state is never an empty queue: it counts as dirty and failed.
                    self.assertGreaterEqual(report["accounts"]["dirty"], 1)
                    self.assertGreaterEqual(report["accounts"]["failed"], 1)
                self.assertEqual(report["controls"]["dispatcher"], "fail")
                if processing.is_file():
                    processing.unlink()
                processing.mkdir(exist_ok=True)
                processing.chmod(0o700)
                (self.root / "active-praho-tenant-retry.timer").write_text("")
                (self.root / "retry.service").write_text("[Service]\n")
                (self.root / "load-retry.service").unlink(missing_ok=True)

    NODE = "ab" * 32

    def verify(self, identity: str, operation: str = "op-1") -> tuple[int, dict[str, object]]:
        # PRAHO names the account by its domain; the node resolves the id.
        result = self.run_program("verify", self.domain(identity)["dom"], operation, self.NODE)
        lines = [line for line in result.stdout.splitlines() if line.startswith("PRAHO_TENANT_VERIFY ")]
        self.assertEqual(len(lines), 1, result.stderr)
        return result.returncode, json.loads(lines[0].partition(" ")[2])

    def test_verify_binds_its_evidence_to_the_account_and_the_operation(self) -> None:
        self.account("176", "nub2", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/nub2", field_praho_seed="PRAHO=x")
        self.vhost("176", dirs=[], scriptalias=[])
        code, evidence = self.verify("176", "restore-9")
        self.assertEqual(code, 0, evidence)
        self.assertEqual(
            {key: evidence[key] for key in ("identity", "operation", "domain", "domain_id", "owner", "home", "sites", "drift", "verified")},
            {
                "identity": self.NODE, "operation": "restore-9", "domain": "nub2.test", "domain_id": "176", "owner": "nub2",
                "home": "/home/nub2", "sites": ["176"], "drift": [], "verified": True,
            },
        )
        # Distinct ids, so the evidence cannot pass by naming one number twice.
        self.assertEqual((evidence["uid"], evidence["gid"]), (1001, 2176))
        # The repair happened inside the gate.
        self.assertEqual(self.passwd("nub2")[6], "/bin/false")
        # Platform accepts this exact output, and only for this node, account and operation.
        from apps.provisioning.tenant_verification import receipt_refusal  # noqa: PLC0415

        # The node-wide verdicts it carries are exactly what `check` reports for the node.
        self.assertEqual(evidence["node"], self.check()["controls"])
        healthy = {**evidence, "node": dict.fromkeys(evidence["node"], "pass")}
        refuse = {"identity": self.NODE, "domain": "nub2.test", "profile": "virtualmin-web-only-v3"}
        self.assertIsNone(receipt_refusal(healthy, operation="restore-9", **refuse))
        self.assertIsNotNone(receipt_refusal(healthy, operation="restore-8", **refuse))

    def test_verify_waits_for_the_repair_its_own_step_fired_where_a_repair_gives_up(self) -> None:
        # The step's own post_command queued a repair that holds the tenant lock; verify waits it out (scaled down here
        # from 30 s and 300 s), while an ordinary repair still gives up at its own bound.
        import fcntl  # noqa: PLC0415
        import threading  # noqa: PLC0415

        source = self.program.read_text()
        self.assertIn("my $lock_seconds = 30;", source)
        self.assertIn("my $verify_lock_seconds = 300;", source)
        self.program.write_text(
            source.replace("my $lock_seconds = 30;", "my $lock_seconds = 1;").replace(
                "my $verify_lock_seconds = 300;", "my $verify_lock_seconds = 8;"
            )
        )
        self.account("188", "waited", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/waited", field_praho_seed="PRAHO=x")
        self.vhost("188", dirs=[], scriptalias=[])
        (self.root / "tenant").mkdir(exist_ok=True)
        lock = (self.root / "tenant/lock").open("a")
        fcntl.flock(lock, fcntl.LOCK_EX)
        threading.Timer(3, lambda: (fcntl.flock(lock, fcntl.LOCK_UN), lock.close())).start()
        busy = self.run_program("converge", "188")
        self.assertIn("Lock busy", busy.stderr)
        code, evidence = self.verify("188")
        self.assertEqual(code, 0, evidence)
        self.assertIs(evidence["verified"], True)

    def test_verify_waits_for_both_locks_within_one_shared_deadline(self) -> None:
        # Each lock alone is held for less than the bound, both together for more: one deadline covers every wait,
        # so Platform's own bound always covers the node's (scaled down from 300 s).
        import fcntl  # noqa: PLC0415
        import threading  # noqa: PLC0415

        source = self.program.read_text()
        self.program.write_text(source.replace("my $verify_lock_seconds = 300;", "my $verify_lock_seconds = 3;"))
        self.account("189", "twolocks", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/twolocks", field_praho_seed="PRAHO=x")
        self.vhost("189", dirs=[], scriptalias=[])
        (self.root / "tenant").mkdir(exist_ok=True)
        (self.root / "usage").mkdir(exist_ok=True)
        usage = (self.root / "usage/lock").open("a")
        tenant = (self.root / "tenant/lock").open("a")
        fcntl.flock(usage, fcntl.LOCK_EX)
        fcntl.flock(tenant, fcntl.LOCK_EX)
        threading.Timer(2, lambda: (fcntl.flock(usage, fcntl.LOCK_UN), usage.close())).start()
        threading.Timer(4.5, lambda: (fcntl.flock(tenant, fcntl.LOCK_UN), tenant.close())).start()
        result = self.run_program("verify", self.domain("189")["dom"], "op-1", self.NODE)
        self.assertNotEqual(result.returncode, 0)
        # Still a receipt, naming the busy lock, so Platform retries instead of reading a refusal.
        receipt = json.loads(next(line for line in result.stdout.splitlines() if line.startswith("PRAHO_TENANT_VERIFY ")).partition(" ")[2])
        self.assertTrue(receipt["error"].startswith("Lock busy: "), receipt)
        self.assertIs(receipt["verified"], False)

    def test_platforms_transient_errors_are_the_programs_own_words(self) -> None:
        from apps.provisioning.tenant_verification import _TRANSIENT_ERRORS  # noqa: PLC0415

        source = self.program.read_text()
        for prefix in _TRANSIENT_ERRORS:
            with self.subTest(prefix=prefix):
                self.assertIn(prefix.rstrip(": ").split(": ")[0], source)
        self.assertIn('die "Lock busy: ', source)
        self.assertIn('die "Busy: a native operation still holds', source)
        self.assertIn("'a component fence is being changed'", source)
        self.assertIn('die "Held by a component move: $reason', source)

    def test_check_account_judges_without_repairing_or_recording(self) -> None:
        self.account("187", "judged", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/judged", field_praho_seed="PRAHO=x")
        self.vhost("187", dirs=[], scriptalias=[])
        result = self.run_program("check-account", "judged.test", "op-c", self.NODE)
        evidence = json.loads(next(line for line in result.stdout.splitlines() if line.startswith("PRAHO_TENANT_VERIFY ")).partition(" ")[2])
        self.assertNotEqual(result.returncode, 0)
        self.assertIs(evidence["verified"], False)
        self.assertTrue(evidence["drift"], evidence)
        # Nothing was repaired, claimed or recorded: the shell is still the drifted one.
        self.assertEqual(self.passwd("judged")[6], "/bin/bash")
        self.assertFalse((self.root / "tenant/failed/187").exists())
        self.assertFalse((self.root / "tenant/processing/187").exists())
        # After a real verify (which converges), the same read-only check passes.
        self.assertEqual(self.verify("187")[0], 0)
        self.assertEqual(self.run_program("check-account", "judged.test", "op-c", self.NODE).returncode, 0)

    def test_check_account_refuses_restored_content_a_converge_would_refuse(self) -> None:
        home = self.root / "homes/restored"
        (home / "public_html/blog").mkdir(parents=True)
        self.account("189", "restored", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home=str(home), field_praho_seed="PRAHO=x")
        self.vhost("189", dirs=[f"{home}/public_html"], scriptalias=[])
        self.assertEqual(self.verify("189")[0], 0)
        # The vhost is compliant; only the restored content asks for more than the baseline allows.
        (home / "public_html/blog/.htaccess").write_text("Options +ExecCGI\n")
        result = self.run_program("check-account", self.domain("189")["dom"], "op-c", self.NODE)
        evidence = json.loads(next(line for line in result.stdout.splitlines() if line.startswith("PRAHO_TENANT_VERIFY ")).partition(" ")[2])
        self.assertIs(evidence["verified"], False)
        # Named apart from a wide vhost override: no converge can repair restored content, so Platform never tries one.
        self.assertEqual(evidence["drift"], ["htaccess_content"])
        self.assertEqual(evidence["schema"], 2)
        self.assertFalse((self.root / "tenant/failed/189").exists())

    def test_check_account_reports_a_pending_reload_and_leaves_it_for_a_repair(self) -> None:
        self.account("191", "pending", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/pending", field_praho_seed="PRAHO=x")
        self.vhost("191", dirs=[], scriptalias=[])
        self.assertEqual(self.verify("191")[0], 0)
        (self.root / "tenant/apache-reload-pending").write_text("1\n")
        result = self.run_program("check-account", self.domain("191")["dom"], "op-c", self.NODE)
        evidence = json.loads(next(line for line in result.stdout.splitlines() if line.startswith("PRAHO_TENANT_VERIFY ")).partition(" ")[2])
        # Judged, never repaired: the obligation stays and the node verdicts carry it.
        self.assertTrue((self.root / "tenant/apache-reload-pending").exists())
        self.assertEqual(evidence["node"]["htaccess"], "fail")

    def test_the_node_verdicts_leave_out_one_accounts_drift_and_keep_the_nodes_own(self) -> None:
        self.account("190", "drifted", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/drifted", field_praho_seed="PRAHO=x")
        self.vhost("190", dirs=[], scriptalias=[])
        self.assertEqual(self.check()["controls"]["shell"], "fail")
        node = self.run_program("check-node")
        self.assertEqual(node.returncode, 0, node.stderr)
        self.assertEqual(json.loads(node.stdout)["controls"]["shell"], "pass")
        self.assertEqual(json.loads(node.stdout)["accounts"]["drift"], [])
        # An Apache reload still pending is the node's own: it fails htaccess in the node verdicts too.
        (self.root / "tenant").mkdir(exist_ok=True)
        (self.root / "tenant/apache-reload-pending").write_text("1\n")
        self.assertEqual(json.loads(self.run_program("check-node").stdout)["controls"]["htaccess"], "fail")

    def test_verify_refuses_a_praho_account_that_lost_hosting_features(self) -> None:
        for missing in ("unix", "web", "dir"):
            with self.subTest(missing=missing):
                fields = {"web": "1", "dir": "1", "unix": "1", missing: "0"}
                identity = str(177 + ("unix", "web", "dir").index(missing))
                self.account(identity, f"lost{missing}", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", home=f"/home/lost{missing}", field_praho_seed="PRAHO=x", **{k: v for k, v in fields.items() if k != "unix"})
                if missing == "unix":
                    (self.native / f"domains/{identity}").write_text((self.native / f"domains/{identity}").read_text().replace("unix=1", "unix=0"))
                self.vhost(identity, dirs=[], scriptalias=[])
                code, evidence = self.verify(identity)
                self.assertNotEqual(code, 0)
                self.assertIs(evidence["verified"], False)
                self.assertIn("required hosting features", evidence["error"])
                self.assertIn(f"{identity}:scope", self.check()["accounts"]["drift"])

    def test_verify_accepts_the_domains_platform_accepts_and_refuses_an_ambiguous_name(self) -> None:
        # Platform's rule allows 63-byte labels anywhere; one byte more is refused before any work.
        label = "a" * 63
        accepted = self.run_program("verify", f"host.{label}.test", "op-1", self.NODE)
        self.assertIn("PRAHO_TENANT_VERIFY ", accepted.stdout)
        self.assertIn('"error":"Unknown account"', accepted.stdout)
        too_long = self.run_program("verify", f"host.{label}a.test", "op-1", self.NODE)
        self.assertNotEqual(too_long.returncode, 0)
        self.assertNotIn("PRAHO_TENANT_VERIFY ", too_long.stdout)
        # Two top-level accounts claiming one name: neither is verified.
        self.account("190", "twin", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/twin")
        self.account("191", "twin2", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/twin2", dom="twin.test")
        ambiguous = self.run_program("verify", "twin.test", "op-1", self.NODE)
        self.assertNotEqual(ambiguous.returncode, 0)
        self.assertIn('"error":"Unknown account"', ambiguous.stdout)

    def test_verify_refuses_an_unseeded_incomplete_account(self) -> None:
        self.account("183", "unseeded", login_shell="/bin/false", gecos="Hosting account", owner="Hosting account")
        code, evidence = self.verify("183")
        self.assertNotEqual(code, 0)
        self.assertIs(evidence["verified"], False)
        self.assertIn("required hosting features", evidence["error"])
        # Argument shape: the node identity is required and must be a digest.
        self.assertNotEqual(self.run_program("verify", "unseeded.test", "op-1").returncode, 0)
        self.assertNotEqual(self.run_program("verify", "unseeded.test", "op-1", "not-a-digest").returncode, 0)
        # A name no account holds is refused with evidence that says so.
        missing = self.run_program("verify", "nobody-here.test", "op-1", self.NODE)
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn('"error":"Unknown account"', missing.stdout)
        # Platform reads both refusals as refusals, with the node's reason.
        from apps.provisioning.tenant_verification import receipt_refusal  # noqa: PLC0415

        unknown = json.loads(missing.stdout.partition(" ")[2])
        passing = dict.fromkeys(evidence["node"], "pass")
        unknown = {**unknown, "node": passing}
        refused = {**evidence, "node": passing}
        profile = "virtualmin-web-only-v3"
        self.assertIn("Unknown account", receipt_refusal(unknown, identity=self.NODE, domain="nobody-here.test", operation="op-1", profile=profile) or "")
        self.assertIn("required hosting features", receipt_refusal(refused, identity=self.NODE, domain="unseeded.test", operation="op-1", profile=profile) or "")

    def test_converge_all_records_one_accounts_failure_and_still_converges_the_others(self) -> None:
        self.account("192", "broken", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/broken", field_praho_seed="PRAHO=x")
        (self.native / "domains/192").write_text((self.native / "domains/192").read_text().replace("unix=1", "unix=0"))
        self.account("193", "healthy", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/healthy", field_praho_seed="PRAHO=x")
        self.vhost("193", dirs=[], scriptalias=[])
        result = self.run_program("converge-all")
        # One customer's account (rc 1) is not the node's failure (rc 2): the play goes on, the report decides.
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("errors=1 reload_pending=0", result.stdout)
        self.assertTrue((self.root / "tenant/failed/192").exists())
        self.assertEqual(self.passwd("healthy")[6], "/bin/false")
        self.assertIn("192:scope", self.check()["accounts"]["drift"])

    def test_bulk_repairs_refuse_a_seeded_account_that_lost_unix_and_still_fix_its_shell(self) -> None:
        self.account("184", "lostunix", login_shell="/bin/bash", gecos="Hosting account", owner="Hosting account", web="1", dir="1", home="/home/lostunix", field_praho_seed="PRAHO=x")
        (self.native / "domains/184").write_text((self.native / "domains/184").read_text().replace("unix=1", "unix=0"))
        self.assertNotEqual(self.run_program("converge-all").returncode, 0)
        self.assertTrue((self.root / "tenant/failed/184").exists())
        (self.root / "tenant/failed/184").unlink()
        (self.root / "tenant/dirty/all").write_text("")
        self.assertNotEqual(self.run_program("converge-pending").returncode, 0)
        self.assertTrue((self.root / "tenant/failed/184").exists())

    def test_a_seeded_account_missing_web_is_refused_but_its_owner_is_still_repaired(self) -> None:
        self.account("185", "noweb", login_shell="/bin/bash", gecos="PRAHO=abc|CID=7", owner="PRAHO=abc|CID=7", dir="1", home="/home/noweb")
        result = self.run_program("converge", "185")
        self.assertNotEqual(result.returncode, 0)
        # The older seed moved into place on this run; the account is judged as it is afterwards.
        self.assertIn("required hosting features", result.stderr)
        self.assertEqual(self.domain("185")["field_praho_seed"], "PRAHO=abc|CID=7")
        self.assertEqual(self.passwd("noweb")[6], "/bin/false")

    def test_a_native_record_without_a_praho_seed_is_not_judged_for_scope(self) -> None:
        self.account("180", "nativeonly", login_shell="/bin/false", gecos="x", owner="x")
        (self.native / "domains/180").write_text((self.native / "domains/180").read_text().replace("unix=1", "unix=0"))
        # An operator naming it is told it is not a hosting account, and nothing is recorded against admission.
        named = self.run_program("converge", "180")
        self.assertNotEqual(named.returncode, 0)
        self.assertIn("PRAHO_TENANT_NOT_HOSTING 180", named.stdout)
        self.assertFalse((self.root / "tenant/failed/180").exists())
        self.assertNotIn("180:scope", self.check()["accounts"]["drift"])
        # The same record with PRAHO's seed is judged: the seed, not the missing feature, decides.
        self.account("186", "seededtoo", login_shell="/bin/false", gecos="x", owner="x", field_praho_seed="PRAHO=y")
        (self.native / "domains/186").write_text((self.native / "domains/186").read_text().replace("unix=1", "unix=0"))
        self.assertNotEqual(self.run_program("converge", "186").returncode, 0)
        self.assertIn("186:scope", self.check()["accounts"]["drift"])

    def test_htaccess_fails_without_the_home_guard_in_force(self) -> None:
        self.assertEqual(self.check()["controls"]["htaccess"], "pass")
        cases = (
            "unloaded", "disabled", "edited", "enabled again by hand", "never reloaded",
            "another file", "suffix listing", "partial dump", "group-writable",
        )
        for breaks in cases:
            with self.subTest(breaks=breaks):
                if breaks == "unloaded":
                    (self.root / "guard-unloaded").write_text("")
                elif breaks == "disabled":
                    (self.root / "guard-enabled").unlink()
                elif breaks == "enabled again by hand":
                    # a2disconf then a2enconf without a hardening reload: on disk, but not known to be loaded.
                    (self.root / "guard-enabled").unlink()
                    (self.root / "guard-spacer").symlink_to(self.root / "guard-available")
                    (self.root / "guard-enabled").symlink_to(self.root / "guard-available")
                    (self.root / "guard-spacer").unlink()
                elif breaks == "never reloaded":
                    (self.root / "guard-loaded").unlink()
                elif breaks == "another file":
                    # conf-enabled points at another file beside the reviewed one, which itself stays intact.
                    (self.root / "other.conf").write_text("# not the guard\n")
                    (self.root / "guard-enabled").unlink()
                    (self.root / "guard-enabled").symlink_to(self.root / "other.conf")
                    self.mark_guard_loaded()
                elif breaks == "suffix listing":
                    (self.root / "guard-suffix").write_text("")
                elif breaks == "partial dump":
                    (self.root / "dump-fails").write_text("")
                elif breaks == "group-writable":
                    (self.root / "guard-available").chmod(0o664)
                else:
                    (self.root / "guard-available").write_text("<Directory /home>\n    Options +FollowSymLinks\n</Directory>\n")
                self.assertEqual(self.check()["controls"]["htaccess"], "fail")
                for flag in ("guard-unloaded", "guard-suffix", "dump-fails"):
                    (self.root / flag).unlink(missing_ok=True)
                if (self.root / "guard-enabled").is_symlink():
                    (self.root / "guard-enabled").unlink()
                (self.root / "guard-enabled").symlink_to(self.root / "guard-available")
                (self.root / "guard-available").chmod(0o644)
                (self.root / "guard-available").write_bytes((FILES / "praho-home-symlinks.conf").read_bytes())
                self.mark_guard_loaded()
                self.assertEqual(self.check()["controls"]["htaccess"], "pass")

    def test_the_pinned_home_guard_digest_is_the_shipped_file(self) -> None:
        digest = hashlib.sha256((FILES / "praho-home-symlinks.conf").read_bytes()).hexdigest()
        self.assertIn(f"my $home_guard_sha256 = '{digest}';", SOURCE.read_text())

    def test_unknown_operations_and_ids_are_refused(self) -> None:
        for arguments in (("converge",), ("converge", "1x"), ("check", "extra"), ("nothing",)):
            with self.subTest(arguments=arguments):
                self.assertNotEqual(self.run_program(*arguments).returncode, 0)


class DispatcherHookTests(SimpleTestCase):
    """The tenant line never changes whether Virtualmin sees the previous hook succeed or fail."""

    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        source = HOOK.read_text()
        self.tenant = self.root / "tenant-policy"
        self.usage = self.root / "usage.pl"
        self.usage.write_text("exit 0;\n")
        self.previous = self.root / "previous-hook"
        for original, replacement in {
            "/usr/local/libexec/praho-usage-metadata.pl": str(self.usage),
            "/usr/local/libexec/praho-tenant-policy": str(self.tenant),
            "/var/lib/praho/usage/previous-hook": str(self.previous),
        }.items():
            self.assertIn(original, source)
            source = source.replace(original, replacement)
        self.hook = self.root / "hook"
        self.hook.write_text(source)

    def run_hook(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 -- fixed shell and a hook written into this test's directory
            ["/bin/sh", str(self.hook)], capture_output=True, text=True, timeout=10, check=False
        )

    def install_tenant(self, body: str) -> None:
        self.tenant.write_text(body)
        self.tenant.chmod(0o700)

    def test_the_previous_hook_still_decides_the_exit_status(self) -> None:
        self.install_tenant(f"open(my $f, '>', '{self.root}/marked'); exit 0;\n")
        self.previous.write_text("exit 7")
        self.assertEqual(self.run_hook().returncode, 7)
        self.assertTrue((self.root / "marked").exists())
        self.previous.write_text("true")
        self.assertEqual(self.run_hook().returncode, 0)

    def test_a_failing_tenant_marker_is_reported_but_never_fails_the_hook(self) -> None:
        self.install_tenant("exit 3;\n")
        result = self.run_hook()
        self.assertEqual(result.returncode, 0)
        self.assertIn("PRAHO tenant repair could not be queued", result.stderr)

    def test_a_node_without_the_tenant_program_keeps_the_old_behaviour(self) -> None:
        self.previous.write_text("exit 4")
        result = self.run_hook()
        self.assertEqual(result.returncode, 4)
        self.assertNotIn("tenant", result.stderr)
