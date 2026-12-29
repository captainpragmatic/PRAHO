#!/usr/bin/perl
# The tenant isolation baseline on a Virtualmin node (ADR-0078).
#
#   apply-templates   set PRAHO's raw template keys and node declarations (every hardening run)
#   converge ID       bring one top-level account to the baseline (PRAHO lifecycle steps, repair)
#   converge-pending  converge every account the dispatcher marked dirty (path unit)
#   converge-all      converge every top-level account (hardening runs)
#   apply-modules     disable the script and userdir modules, record the reload, validate and reload Apache, all under
#                     the tenant lock, so no repair can reload in between and clear the record early
#   apply-reload      validate and reload Apache if an earlier change is still pending
#   retry-failed      queue every account whose last repair failed, e.g. after a fence is released, every account
#                     whose deferred repair is no longer under a fence or seal, and every account whose log Apache
#                     or logrotate recreated (timer; no native event marks those)
#   check-account DOMAIN OP IDENTITY
#                     the same receipt as verify from a read-only judgement: no converge, no lock, nothing recorded
#   verify DOMAIN OP IDENTITY
#                     a PRAHO lifecycle step's gate: converge the top-level account DOMAIN names (PRAHO knows the
#                     name, the node knows the id), then print evidence bound to the account, its domain id, the
#                     operation OP and Platform's connection IDENTITY for this node (echoed, so a receipt from another
#                     node or run cannot be replayed); exits non-zero unless the account is a complete hosting account
#                     with no drift
#   check             one JSON report for the inspector and the health poll; changes nothing
#   check-node        the same report with no account's drift folded in: the node's own verdicts
#   mark-dirty        the dispatcher's only work: record which account changed; never waits
#
# Lock order, everywhere: the usage lock, then the tenant lock, then Virtualmin's own file locks.
# Converge never calls a native command, so it never re-enters the dispatcher.
use strict;
use warnings;
use B ();
use Cwd ();
use Digest::SHA ();
use Fcntl ();
use File::Basename ();
use File::Temp ();
use JSON::PP ();
use POSIX ();
use Time::HiRes ();

package virtual_server;
our ($first_print, $second_print, $indent_print, $outdent_print);
our ($module_config_directory, $templates_dir, $custom_fields_file, $domains_dir, @list_templates_cache, %config);

my $state_root = '/var/lib/praho/tenant';
my $usage_lock_path = '/var/lib/praho/usage/lock';
my $dispatcher = '/usr/local/libexec/praho-usage-hook';
my $owner_shell = '/bin/false';
# A disabled account's live shell must still refuse logins; native disable uses the configured no-login shell.
my %no_login_shells = map { $_ => 1 } ('/bin/false', '/dev/null', '/usr/sbin/nologin', '/sbin/nologin');
# The exact dispatcher this program ships with (files/praho-usage-hook); tests bind the two.
my $dispatcher_sha256 = 'b8039ccd39e3dc431dd8f3285aa9c4664506816cdc3e19e76a06844cf9e88bcc';
my $repair_trigger = 'praho-tenant-repair.path';
# Both triggers must run: the path unit for native changes, the timer for retries and recreated logs.
my @repair_units = ('praho-tenant-repair.path', 'praho-tenant-retry.timer');
my @repair_services = ('/etc/systemd/system/praho-tenant-repair.service', '/etc/systemd/system/praho-tenant-retry.service');
my $systemctl = '/usr/bin/systemctl';
my $neutral_description = 'Hosting account';
my $seed_field = 'praho_seed';
# name:type:opts:desc:show:visible. Not listed (show 0), hidden from domain owners (visible 2).
my $seed_declaration = "$seed_field:0::PRAHO recovery seed:0:2";
my $lock_seconds = 30;
# A lifecycle verify queues behind the repair its own step fired (post_command marks the account dirty and the
# repair unit can hold the locks for its 300 s TimeoutStartSec); Platform's call allows for this wait.
my $verify_lock_seconds = 300;
# A native operation (a restore, say) can hold an account's vhost while it waits for the domain lock. A repair
# that took the domain lock first would deadlock with it, so a repair starts only once the account is idle.
my $idle_seconds = 180;
# One budget for a whole converge-pending run, below the repair unit's TimeoutStartSec (300 s) by a margin for the
# writes, test and reload of the account a wait ends in: every account's waits share it, and an account that cannot
# start with $pending_floor seconds left goes back to the queue. The margin is not a hard bound on native work; a run
# the unit stops anyway is redone from its claims by the next run.
my $pending_seconds = 240;
my $pending_floor = 10;
# Webmin's lock_file has no non-blocking form and waits up to five minutes. Each native lock the repair takes after
# its look is bounded by this many seconds; past it the attempt is Contended and gives back what it took.
my $lock_try_seconds = 3;
# Webmin's user-database locks (useradmin's lock_user_files), which a restore holds while it creates or modifies the
# owner. shadow's usermod refuses to run while one of them names a live process, this program's own included.
my $user_db_dir = '/etc';
my @user_db_files = map { "$user_db_dir/$_" } qw(passwd shadow group gshadow);
# Changes every attempt of the current account repair made: an attempt that ends Contended keeps what it did.
my $tenant_changes = 0;
# In verify mode every wait (the usage lock, the tenant lock, an idle account) shares one deadline, so Platform's
# bound (TENANT_VERIFY_TIMEOUT) covers the waits, one converge and the SSH around it with margin. A converge-pending
# run shares one deadline the same way ($pending_seconds), so the repair unit's timeout never stops it mid-account.
my $wait_deadline;
# CGI runs nothing on a PRAHO node: no per-account fcgiwrap, no suexec, no module that executes scripts.
my @cgi_modules = qw(cgi cgid fcgid suexec userdir);
my @cgi_packages = qw(fcgiwrap apache2-suexec-custom apache2-suexec-pristine);
my $mods_enabled = '/etc/apache2/mods-enabled';
my $a2dismod = '/usr/sbin/a2dismod';
# .htaccess may set auth, rewrites (WordPress permalinks), access limits and directory indexes (DirectoryIndex,
# IndexIgnore), and only these three Options. Every override class but Options is granted, so the Options line is the
# only one the narrowing can refuse. Indexes is allowed on purpose (a deviation from the issue's acceptance 4):
# "Options -Indexes" is a step customers take to harden their own site, and a listing shows only the account's own
# files.
my $allow_override = 'AuthConfig FileInfo Indexes Limit Options=Indexes,MultiViews,SymLinksIfOwnerMatch';
# The override earlier PRAHO versions wrote: migrated to the current one, unlike a narrower operator choice.
my %previous_overrides = map { $_ => 1 } ('authconfig fileinfo limit options=multiviews,symlinksifownermatch');
# Apache reads override names case-insensitively; so does this comparison.
my %override_classes = map { lc($_) => 1 } qw(AuthConfig FileInfo Indexes Limit None);
my %override_options = map { lc($_) => 1 } qw(Indexes MultiViews SymLinksIfOwnerMatch None);
# An .htaccess that asks for more makes Apache answer 500; the site is flagged and the override still narrows.
# The /home guard (files/praho-home-symlinks.conf): without it Debian's <Directory /> FollowSymLinks reaches every
# home, and a link in one account can serve another account's files. Its sha256 pins the reviewed content.
my $home_guard_available = '/etc/apache2/conf-available/praho-home-symlinks.conf';
my $home_guard_enabled = '/etc/apache2/conf-enabled/praho-home-symlinks.conf';
my $home_guard_sha256 = 'bce955dd73c0bb7e1c46f909087d5d1d668524e08aa7c6c2b97606e2cd5c3f61';
# Written by hardening only after Apache reloaded with the guard: "<sha1 of the guard> <inode of the enabling link>".
# A guard enabled again by hand gets a new link, so it counts as loaded only once hardening has reloaded it.
my $home_guard_loaded = '/etc/apache2/.praho-web-root-guard-loaded';
my $htaccess_limit_files = 20000;
my $htaccess_limit_bytes = 65536;
# Every account's PHP-FPM pool. ${HOME} is the account home, as Virtualmin substitutes it in new pools.
my @pool_directives = (
    ['php_admin_value[open_basedir]', '${HOME}/:/usr/share/php/'],
    ['php_admin_value[disable_functions]', 'exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,pcntl_fork,dl,putenv'],
    ['php_admin_flag[allow_url_include]', 'Off'],
    ['php_admin_flag[expose_php]', 'Off'],
    ['php_admin_value[sys_temp_dir]', '${HOME}/tmp'],
    ['security.limit_extensions', '.php'],
    ['rlimit_core', '0'],
    ['request_terminate_timeout', '120'],
    ['pm', 'ondemand'],
);
my $fence_dir = '/var/lib/praho/component-fences';
# Component (website) migration targets, one journal per operation; until activation the restored vhost is sealed.
my $component_targets = '/var/lib/praho/component-targets';
# A component move's web ingress hold, a component journal (schema 1) per website; applied first, released last.
my $web_fence_dir = '/var/lib/praho/component-web-fences';
my %web_hold_over = map { $_ => 1 } qw(released retired);
my %target_unsealed = map { $_ => 1 } qw(active policy_changing removed);
# Node paths: account names stay unlisted, account logs stay private to their owner.
my %node_modes = ('/home' => 0711, '/var/log/virtualmin' => 0751);
# /var/log keeps its distribution owner and mode, which PRAHO never changes: root:root 0755, or Ubuntu's
# root:syslog 0775 (rsyslog creates its files there, 00rsyslog.conf). Never world-writable; accounts traverse it.
my $system_logs = '/var/log';
# Same name as the distribution's rule, so it replaces it: systemd-tmpfiles sets /home back to 0755 at boot.
my $home_tmpfiles = '/etc/tmpfiles.d/home.conf';
my $account_logs = '/var/log/virtualmin';
my $apache_umask_dropin = '/etc/systemd/system/apache2.service.d/praho-umask.conf';
my $proc_root = '/proc';
# The issue's named SUID/SGID list. Each present binary keeps a dpkg statoverride without the bits, so a package
# upgrade or reinstall cannot bring them back.
my @suid_stripped = qw(/usr/bin/chfn /usr/bin/chsh /usr/bin/newgrp /usr/bin/gpasswd /usr/bin/wall /usr/bin/at
    /usr/lib/apache2/suexec-custom);
my $statoverride_db = '/var/lib/dpkg/statoverride';
# Kernel tier (real hosts only).
my $detect_virt = '/usr/bin/systemd-detect-virt';
my $kernel_dropin = '/etc/sysctl.d/99-praho-kernel.conf';
my $fstab = '/etc/fstab';
# Update safety.
my $apt_config = '/usr/bin/apt-config';
my $apt_pause_state = '/var/lib/praho/apt-pause/timers';
my $apt_resume_failed = '/var/lib/praho/apt-pause/resume-failed';
# The only packages PRAHO's unattended-upgrades template holds back (the panel updates through Platform). Any other
# entry is drift: entries are regular expressions, so no other entry can be shown to leave the kernel alone.
my %held_back_allowed = map { $_ => 1 } ('', 'webmin', 'virtualmin', 'usermin');
my %kernel_sysctls = (
    'kernel.yama.ptrace_scope' => 2, 'kernel.dmesg_restrict' => 1, 'kernel.kptr_restrict' => 2, 'fs.suid_dumpable' => 0,
    'vm.unprivileged_userfaultfd' => 0, 'kernel.perf_event_paranoid' => 3, 'kernel.unprivileged_bpf_disabled' => 1,
    'fs.protected_fifos' => 2, 'fs.protected_regular' => 2,
);
# One obligation per PHP-FPM service version, so reloading one service never discharges another's.
sub tenant_fpm_marker { my ($conf) = @_; return "$state_root/fpm-reload-pending-$conf->{'shortversion'}"; }

my $apachectl = '/usr/sbin/apache2ctl';
my $dpkg_query = '/usr/bin/dpkg-query';
# Set before any Apache change and cleared only after a successful reload, so an interrupted or failed reload
# is redone by the next run instead of leaving the old configuration serving.
my $reload_pending = "$state_root/apache-reload-pending";
my @controls = qw(templates shell gecos cgi htaccess php_pool files logs suid kernel update_safety dispatcher);

die "Root required\n" unless $> == 0;
my $mode = $ARGV[0] // '';
if ($mode eq 'mark-dirty') {
    # Virtualmin waits for its post-command: write one marker, load nothing else.
    die "Unsupported tenant operation\n" if @ARGV != 1;
    exit(0) if ($ENV{'PRAHO_TENANT_CONVERGING'} // '') eq '1';
    my $id = $ENV{'PARENT_VIRTUALSERVER_ID'} || $ENV{'VIRTUALSERVER_ID'} || 'all';
    $id = 'all' unless $id =~ /\A[0-9]{1,20}\z/;
    tenant_private_write("$state_root/dirty/$id", time()."\n");
    exit(0);
}
die "Unsupported tenant operation\n"
    unless ($mode =~ /\A(?:apply-templates|converge-pending|converge-all|apply-reload|retry-failed|check|check-node)\z/
            && @ARGV == 1)
        || ($mode eq 'converge' && @ARGV == 2 && $ARGV[1] =~ /\A[0-9]{1,20}\z/)
        || ($mode eq 'apply-modules' && @ARGV == 1)
        # The domain rule Platform validates with (VirtualminValidator.DOMAIN_PATTERN, lowercased): 63-byte labels.
        || (($mode eq 'verify' || $mode eq 'check-account') && @ARGV == 4
            && $ARGV[1] =~ /\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\z/
            && length($ARGV[1]) <= 253 && $ARGV[2] =~ /\A[A-Za-z0-9-]{1,64}\z/
            && $ARGV[3] =~ /\A[0-9a-f]{64}\z/);

$ENV{'WEBMIN_CONFIG'} = '/etc/webmin';
$ENV{'WEBMIN_VAR'} = '/var/webmin';
# Native code called below must never reach the dispatcher on PRAHO's own repairs.
$ENV{'PRAHO_TENANT_CONVERGING'} = '1';
$main::no_acl_check = 1;
$0 = '/usr/share/webmin/virtual-server/praho-tenant-policy.pl';
chdir('/usr/share/webmin/virtual-server') or die "Virtualmin unavailable\n";
require './virtual-server-lib.pl';
$first_print = $second_print = $indent_print = $outdent_print = sub {};
# A native &error must reach this program's own failure handling instead of exiting mid-repair.
$main::error_must_die = 1;

sub tenant_private_write {
    my ($path, $contents) = @_;
    my $directory = File::Basename::dirname($path);
    for my $dir ($state_root, $directory) {
        next if -d $dir && !-l $dir;
        mkdir($dir, 0700) or die "Tenant state cannot be created\n";
    }
    my ($file, $scratch) = File::Temp::tempfile('.tenant-XXXXXXXX', DIR => $directory, UNLINK => 0);
    my $ok = eval {
        chmod(0600, $scratch) or die;
        print $file $contents or die;
        close($file) or die;
        rename($scratch, $path) or die;
        1;
    };
    unless ($ok) { close($file); unlink($scratch); die "Tenant state cannot be saved\n"; }
}

sub tenant_lock {
    my ($path) = @_;
    sysopen(my $handle, $path, Fcntl::O_CREAT() | Fcntl::O_RDWR() | Fcntl::O_NOFOLLOW(), 0600)
        or die "Lock unavailable: $path\n";
    my $until = Time::HiRes::time() + $lock_seconds;
    $until = $wait_deadline if defined($wait_deadline) && $wait_deadline < $until;
    until (flock($handle, Fcntl::LOCK_EX() | Fcntl::LOCK_NB())) {
        die "Lock busy: $path\n" if Time::HiRes::time() >= $until;
        Time::HiRes::sleep(0.05);
    }
    return $handle;
}

sub tenant_locks {
    # The usage reconciler snapshots and rolls back the same templates and vhosts; hold its lock first.
    my @held;
    push @held, tenant_lock($usage_lock_path) if -d File::Basename::dirname($usage_lock_path);
    for my $dir ($state_root, "$state_root/dirty", "$state_root/processing", "$state_root/failed", "$state_root/deferred") {
        mkdir($dir, 0700) or die "Tenant state cannot be created\n" unless -d $dir;
    }
    push @held, tenant_lock("$state_root/lock");
    return @held;
}

sub tenant_template_paths {
    my @paths = ("$module_config_directory/config");
    if (opendir(my $dir, $templates_dir)) {
        push @paths, map { "$templates_dir/$_" } sort grep { /\A[0-9]+\z/ } readdir($dir);
        closedir($dir);
    }
    return @paths;
}

# Template 0 lives in the module config under its own key names; custom templates use template keys.
sub tenant_template_keys {
    my ($path) = @_;
    return $path eq "$module_config_directory/config"
        ? {shell => 'defushell', cgi => 'cgimode', web => ['apache_config', 'apache_ssl_config'], fpm => 'php_fpm',
           fpmtype => 'php_fpmtype'}
        : {shell => 'ushell', cgi => 'web_cgimode', web => ['web', 'web_ssl'], fpm => 'php_fpm', fpmtype => 'php_fpmtype'};
}

# The Apache directives a template copies into every new vhost, without CGI: no ScriptAlias and no cgi-bin
# directory block. Other lines, including the usage reconciler's CustomLog, are left exactly as they are.
# A ScriptAlias whose URL is /cgi-bin, quoted or not, with or without its trailing slash.
# Its descendants too (/cgi-bin/app), never a longer name (/cgi-binary).
sub tenant_cgi_alias {
    my ($arguments) = @_;
    return $arguments =~ m{\A\s*(["']?)/cgi-bin(?:/[^\s"']*)?\1(?:\s|\z)}i ? 1 : 0;
}

# True when an AllowOverride value grants nothing beyond the reviewed set.
# Apache's own word splitting: double quotes group, and are not part of the word.
# Apache's ap_getword_conf: a word that opens with a quote runs to the matching quote (a backslash escapes it,
# an unmatched quote runs to the end); any other word runs to whitespace. Adjacent quoted words stay separate.
sub tenant_words {
    my ($value) = @_;
    my @words;
    my $text = $value // '';
    while (1) {
        $text =~ s/\A\s+//;
        last if $text eq '';
        if ($text =~ s/\A(["'])//) {
            my $quote = $1;
            my $word = '';
            while ($text ne '') {
                if ($text =~ s/\A\\(.)//s) { $word .= $1 eq $quote ? $1 : "\\$1"; next; }
                last if $text =~ s/\A\Q$quote\E//;
                $text =~ s/\A(.)//s;
                $word .= $1;
            }
            push @words, $word;
        }
        else {
            $text =~ s/\A(\S+)//;
            push @words, $1;
        }
    }
    return @words;
}

sub tenant_override_ok {
    my ($value) = @_;
    my @tokens = tenant_words($value);
    return 0 unless @tokens;
    return 0 if $previous_overrides{lc(join(' ', @tokens))};
    for my $token (@tokens) {
        if ($token =~ /\AOptions=(.*)\z/i) {
            return 0 if grep { !$override_options{lc($_)} } split(/,/, $1);
        }
        elsif (!$override_classes{lc($token)}) { return 0; }
    }
    return 1;
}

# The template's pool directives with PRAHO's set in place: other directives keep their order and value.
sub tenant_fpm_value {
    my ($value) = @_;
    my %ours = map { $_->[0] => $_->[1] } @pool_directives;
    my (@output, %seen);
    for my $line (grep { length } split(/\t/, (defined($value) && $value ne 'none') ? $value : '')) {
        # Earlier PRAHO versions stored a bare "1" here; it was never a pool directive.
        next if $line =~ /\A\s*1\s*\z/;
        my ($name) = $line =~ /\A\s*(\S+)\s*=/;
        return undef unless defined($name);
        if (exists $ours{$name}) {
            next if $seen{$name}++;
            push @output, "$name = $ours{$name}";
        }
        else { push @output, $line; }
    }
    push @output, map { "$_->[0] = $_->[1]" } grep { !$seen{$_->[0]} } @pool_directives;
    return join("\t", @output);
}

# undef when a cgi-bin block never closes: the template is refused rather than truncated.
sub tenant_web_value {
    my ($value) = @_;
    return $value if !defined($value) || $value eq '' || $value eq 'none';
    my ($skipping, @output) = (0);
    for my $line (split(/\t/, $value, -1)) {
        if ($skipping) {
            # Another block opening inside an unclosed cgi-bin block: the structure cannot be judged, so it is refused.
            return undef if $line =~ m{\A\s*<Directory}i;
            $skipping = 0 if $line =~ m{\A\s*</Directory>\s*\z}i;
            next;
        }
        if ($line =~ m{\A\s*<Directory\s+(["']?)\$\{HOME\}/cgi-bin/?\1\s*>}i) { $skipping = 1; next; }
        next if $line =~ m{\A\s*ScriptAlias\s+(.*)\z}i && tenant_cgi_alias($1);
        $line = "$1AllowOverride $allow_override" if $line =~ m{\A(\s*)AllowOverride\s+(.*?)\s*\z}i && !tenant_override_ok($2);
        push @output, $line;
    }
    return $skipping ? undef : join("\t", @output);
}

sub tenant_template_wanted {
    my ($path, $values) = @_;
    my $keys = tenant_template_keys($path);
    my $main = $path eq "$module_config_directory/config";
    my %wanted;
    # A custom template that inherits ("none" or absent) follows template 0.
    my $inherits = sub { my $value = $values->{$_[0]}; return !defined($value) || $value eq '' || $value eq 'none'; };
    $wanted{$keys->{'shell'}} = $owner_shell if $main || !$inherits->($keys->{'shell'});
    $wanted{$keys->{'cgi'}} = 'none' if $main || !$inherits->($keys->{'cgi'});
    for my $key (@{$keys->{'web'}}) {
        $wanted{$key} = tenant_web_value($values->{$key}) unless $inherits->($key);
    }
    $wanted{$keys->{'fpm'}} = tenant_fpm_value($values->{$keys->{'fpm'}}) if $main || !$inherits->($keys->{'fpm'});
    $wanted{$keys->{'fpmtype'}} = 'ondemand' if $main || !$inherits->($keys->{'fpmtype'});
    return \%wanted;
}

sub tenant_template_drift {
    my @drift;
    for my $path (tenant_template_paths()) {
        my %values;
        &read_file($path, \%values) or return ('unreadable template');
        my $wanted = tenant_template_wanted($path, \%values);
        for my $key (sort keys %$wanted) {
            push @drift, "$path:$key" if !defined($wanted->{$key}) || ($values{$key} // '') ne $wanted->{$key};
        }
    }
    my %main;
    &read_file("$module_config_directory/config", \%main);
    push @drift, 'hashpass' unless ($main{'hashpass'} // '') eq '1';
    my @fields = grep { $_->{'name'} eq $seed_field } &list_custom_fields();
    push @drift, 'seed field' unless @fields == 1 && $fields[0]->{'show'} eq '0' && $fields[0]->{'visible'} eq '2'
        && $fields[0]->{'type'} eq '0';
    return @drift;
}

sub tenant_apply_templates {
    my %main;
    &read_file("$module_config_directory/config", \%main) or die "Native configuration unavailable\n";
    # Hashed domain passwords give every account its own MySQL password; never change it here.
    die "Virtualmin must store hashed passwords (hashpass=1)\n" unless ($main{'hashpass'} // '') eq '1';
    my $changed = 0;
    for my $path (tenant_template_paths()) {
        &lock_file($path);
        my $ok = eval {
            my %fresh;
            &read_file($path, \%fresh) or die "Native template unavailable\n";
            my $wanted = tenant_template_wanted($path, \%fresh);
            die "Unsupported CGI block or pool directive in template $path\n" if grep { !defined($wanted->{$_}) } keys %$wanted;
            my $edits = 0;
            for my $key (keys %$wanted) {
                next if ($fresh{$key} // '') eq $wanted->{$key};
                $fresh{$key} = $wanted->{$key};
                $edits++;
            }
            if ($edits) {
                # Raw keys only: native save_template() rewrites notification files and normalizes IDs 0 and 1.
                if ($path eq "$module_config_directory/config") { &save_module_config(\%fresh, 'virtual-server'); }
                else { &write_file($path, \%fresh); }
                $changed += $edits;
            }
            1;
        };
        my $failure = $@;
        &unlock_file($path);
        die $failure unless $ok;
    }
    @list_templates_cache = ();
    my @fields = &list_custom_fields();
    my @mine = grep { $_->{'name'} eq $seed_field } @fields;
    unless (@mine == 1 && $mine[0]->{'show'} eq '0' && $mine[0]->{'visible'} eq '2' && $mine[0]->{'type'} eq '0') {
        my ($name, $type, $opts, $desc, $show, $visible) = split(/:/, $seed_declaration, 6);
        @fields = ((grep { $_->{'name'} ne $seed_field } @fields),
            {name => $name, type => $type, opts => $opts, desc => $desc, show => $show, visible => $visible});
        &save_custom_fields(\@fields);
        chmod(0600, $custom_fields_file) or die "Custom fields cannot be protected\n";
        $changed++;
    }
    return $changed;
}

sub tenant_top_domains { return grep { !$_->{'parent'} && !$_->{'alias'} && $_->{'unix'} } &list_domains(); }

sub tenant_disabled_unix {
    my ($domain) = @_;
    return grep { $_ eq 'unix' } split(/,/, $domain->{'disabled'} // '');
}

sub tenant_user { my ($domain) = @_; return [getpwnam($domain->{'user'})]; }

# Root changes a Unix account by name, so the name must still belong to this domain's own unprivileged owner.
sub tenant_owner_matches {
    my ($domain, $user) = @_;
    return 0 unless @$user && ($domain->{'uid'} // '') =~ /\A[0-9]+\z/;
    my $gid = $domain->{'ugid'} // $domain->{'gid'} // '';
    return $user->[2] == $domain->{'uid'} && $gid =~ /\A[0-9]+\z/ && $user->[3] == $gid && $user->[2] > 0 && $user->[3] > 0
        ? 1 : 0;
}

# Each account-level control: an empty list means the account meets it.
sub tenant_account_drift {
    my ($domain) = @_;
    my $user = tenant_user($domain);
    return ('shell', 'gecos', 'cgi', 'htaccess', 'php_pool', 'logs') unless tenant_owner_matches($domain, $user);
    my @drift;
    my $shell = $user->[8] // '';
    if (tenant_disabled_unix($domain)) {
        # Native disable swaps in the no-login shell and saves the old one for enable to restore.
        push @drift, 'shell' unless $no_login_shells{$shell}
            && ($domain->{'disabled_shell'} // $owner_shell) eq $owner_shell;
    }
    else {
        push @drift, 'shell' unless $shell eq $owner_shell && !$domain->{'disabled_shell'};
    }
    push @drift, 'gecos' unless ($user->[6] // '') eq $neutral_description
        && ($domain->{'owner'} // '') eq $neutral_description;
    my %web;
    for my $site (tenant_web_domains($domain)) {
        my %issues = tenant_vhost_issues($site);
        $web{$_}++ for keys %issues;
        $web{'php_pool'}++ if eval { tenant_pool_drift($site, $domain) } // 1;
        $web{'logs'}++ if tenant_logs_drift($site, $user, $domain->{'id'});
    }
    push @drift, grep { $web{$_} } qw(cgi htaccess php_pool logs);
    return @drift;
}

# A top-level account and its own sub-servers share the owner, and each has its own vhosts.
# Virtualmin's own host-default domain (create_default_hostname_domain): the installer's panel and hostname server,
# not a tenant account. It is recognised as Virtualmin records it, never by its name alone: both default markers, the
# name Virtualmin keeps as defaultdomain_name, the node's FQDN, top-level, and never a PRAHO account. A record that
# only partly matches stays an ordinary account and is judged as one (fails closed).
sub tenant_host_default {
    my ($domain) = @_;
    return 0 unless $domain && !$domain->{'parent'} && !$domain->{'alias'};
    return 0 unless ($domain->{'defaultdomain'} // '') eq '1' && ($domain->{'defaulthostdomain'} // '') eq '1';
    # A PRAHO account, by its seed field or a seed still in its description from before the field existed.
    return 0 if tenant_praho_managed($domain) || ($domain->{'owner'} // '') =~ /\APRAHO[=:]/;
    my $name = lc($domain->{'dom'} // '');
    return 0 unless $name ne '' && $name eq lc($config{'defaultdomain_name'} // '');
    # As Virtualmin names it: the system hostname, or its fully qualified form when that has no dot.
    my $fqdn = eval { &get_system_hostname() } // '';
    $fqdn = eval { &get_system_hostname(0, 1) } // '' unless $fqdn =~ /\./;
    return $name eq lc($fqdn) ? 1 : 0;
}

# Every website a top-level account owns. The host-default domain's own site is left out: its vhost is the panel's, so
# the site controls (vhost, pool, logs) are not applied to it. Any sub-server of it is still a website and is judged;
# its owner rules and the node-wide controls still apply.
sub tenant_web_domains {
    my ($top) = @_;
    my $panel = tenant_host_default($top);
    return grep {
        (($_->{'id'} eq $top->{'id'} && !$panel) || ($_->{'parent'} // '') eq $top->{'id'}) && !$_->{'alias'}
            && ($_->{'web'} || $_->{'ssl'})
    } &list_domains();
}

# Every site whose log destinations take part in exclusivity, the panel's own included: a destination the panel
# writes is never handed to an account, even though the panel's logs are not repaired.
sub tenant_claim_sites {
    my ($top) = @_;
    my @sites = tenant_web_domains($top);
    unshift @sites, $top if tenant_host_default($top) && ($top->{'web'} || $top->{'ssl'});
    return @sites;
}

# Every expected HTTP and HTTPS vhost; a route that cannot be resolved can be neither verified nor repaired.
sub tenant_vhosts {
    my ($domain) = @_;
    &require_apache();
    my @found;
    my %seen;
    for my $port ($domain->{'web'} ? ($domain->{'web_port'} || 80) : (), $domain->{'ssl'} ? ($domain->{'web_sslport'} || 443) : ()) {
        my ($virt, $vconf) = &get_apache_virtual($domain->{'dom'}, $port);
        die "Missing hosting route for $domain->{'dom'}:$port\n" unless $virt;
        next if $seen{"$virt->{'file'}:$virt->{'line'}"}++;
        push @found, [$virt, $vconf];
    }
    return @found;
}

# Each live vhost problem this program repairs, by control.
sub tenant_vhost_issues {
    my ($domain) = @_;
    my %issues;
    $issues{'cgi'}++ if &get_domain_cgi_mode($domain);
    my @vhosts = eval { tenant_vhosts($domain) };
    # A route that cannot be evaluated proves neither control.
    return (cgi => 1, htaccess => 1) if $@;
    for my $pair (@vhosts) {
        my ($virt, $vconf) = @$pair;
        $issues{'cgi'}++ if grep { $_->{'words'}->[0] =~ m{\A\Q$domain->{'home'}\E/cgi-bin/?\z} }
            &apache::find_directive_struct('Directory', $vconf);
        $issues{'cgi'}++ if grep { tenant_cgi_alias($_) } &apache::find_directive('ScriptAlias', $vconf);
        for my $dir (&apache::find_directive_struct('Directory', $vconf)) {
            $issues{'htaccess'}++ if grep { !tenant_override_ok($_) } &apache::find_directive('AllowOverride', $dir->{'members'});
            $issues{'htaccess'}++ if grep { tenant_options_follow($_) } &apache::find_directive('Options', $dir->{'members'});
        }
    }
    return %issues;
}

sub tenant_snapshot {
    my ($snapshots, $path) = @_;
    return if exists $snapshots->{$path};
    tenant_private_write($reload_pending, time()."\n");
    my $contents = &read_file_contents($path);
    die "Native configuration cannot be read\n" unless defined($contents);
    $snapshots->{$path} = $contents;
}

# Repair one web domain's vhosts. Every edited file is restored if Apache would refuse the result.
# $keep_override: the site's .htaccess asks for more than the narrowed override, so narrowing it now would make
# Apache answer 500 for a site that serves today. Its override stays as it is, and the account is reported failed.
# The site, and the owner it is judged as, both read now. No user-database lock is held, so the account's record and
# its passwd entry are read again at every site step: the account must keep the identity the attempt started with,
# and the owner returned is the one just validated (the caller inspects as exactly that owner).
sub tenant_site_of {
    my ($id, $top) = @_;
    my $account = &get_domain($top->{'id'}, undef, 1) or die "Account disappeared\n";
    die "Account owner identity does not match its domain\n"
        unless ($account->{'user'} // '') eq $top->{'user'} && ($account->{'uid'} // '') eq ($top->{'uid'} // '')
            && ($account->{'ugid'} // $account->{'gid'} // '') eq ($top->{'ugid'} // $top->{'gid'} // '');
    die "Account is no longer a top-level Unix account\n" if $account->{'parent'} || $account->{'alias'} || !$account->{'unix'};
    my $owner = tenant_user($account);
    die "Account owner identity does not match its domain\n" unless tenant_owner_matches($account, $owner);
    # The account's own site is the record just validated, never a second read of it.
    my $domain = $id eq $top->{'id'} ? $account : (&get_domain($id, undef, 1) or die "Site disappeared\n");
    die "Site no longer belongs to the account\n"
        unless ($domain->{'id'} eq $top->{'id'} || ($domain->{'parent'} // '') eq $top->{'id'}) && !$domain->{'alias'}
            && ($domain->{'user'} // '') eq $top->{'user'};
    return wantarray ? ($domain, $owner) : $domain;
}

sub tenant_converge_vhosts {
    my ($site, $top, $keep_override, $late_refusals) = @_;
    my $changes = 0;
    # Re-read first: the site must still belong to this account before anything changes.
    my $domain = tenant_site_of($site->{'id'}, $top);
    # Native web changes take the site's domain, vhost and httpd.conf locks: free now, or Contended.
    tenant_try_lock_free(tenant_web_lock_files($domain));
    if (&get_domain_cgi_mode($domain)) {
        # Native call: it stops and removes the account's fcgiwrap service and its handlers. Its locks are taken
        # first, bounded, so its own lock calls find them held and never wait inside Webmin.
        tenant_bounded_lock("the web locks of $domain->{'dom'}", sub { &obtain_lock_web($domain) });
        # Everything after the locks are taken runs under this eval, so they are always given back.
        my $ok = eval {
            # Judged again under the locks: the owner may have changed while they were taken.
            my $fresh = tenant_site_of($site->{'id'}, $top);
            if (&get_domain_cgi_mode($fresh)) {
                tenant_private_write($reload_pending, time()."\n");
                my $error = &save_domain_cgi_mode($fresh, '');
                die "CGI could not be turned off: $error\n" if $error;
                # Counted for the whole repair at once: a later lock in this site may still end the attempt Contended.
                $tenant_changes++;
            }
            1;
        };
        my $failure = $@;
        &unlock_domain($domain);
        &release_lock_web($domain);
        die $failure unless $ok;
    }
    tenant_try_lock_free(tenant_web_lock_files($domain));
    tenant_bounded_lock("the web locks of $domain->{'dom'}", sub { &obtain_lock_web($domain) });
    my %snapshots;
    my $ok = eval {
        # Judged again under the web lock: ownership may have moved, and the site's .htaccess may have changed since
        # the account-wide inspection. A site that now needs more keeps its override and is reported.
        ($domain, my $owner) = tenant_site_of($site->{'id'}, $top);
        unless ($keep_override) {
            my @again = eval { tenant_htaccess_refusals($domain, $owner) };
            chomp(my $error = $@ // '');
            if ($error || @again) {
                push @$late_refusals, "$domain->{'dom'}: ".($error || "@again[0 .. ($#again < 2 ? $#again : 2)]");
                $keep_override = 1;
            }
        }
        my $conf = &apache::get_config();
        for my $pair (tenant_vhosts($domain)) {
            my ($virt, $vconf) = @$pair;
            my $edits = 0;
            for my $dir (&apache::find_directive_struct('Directory', $vconf)) {
                next unless $dir->{'words'}->[0] =~ m{\A\Q$domain->{'home'}\E/cgi-bin/?\z};
                tenant_snapshot(\%snapshots, $virt->{'file'});
                &apache::save_directive_struct($dir, undef, $vconf, $conf);
                $edits++;
            }
            for my $dir ($keep_override ? () : &apache::find_directive_struct('Directory', $vconf)) {
                my @overrides = &apache::find_directive('AllowOverride', $dir->{'members'});
                next unless grep { !tenant_override_ok($_) } @overrides;
                tenant_snapshot(\%snapshots, $virt->{'file'});
                # Each directive on its own: a narrower operator line keeps its place, so the last one (which Apache
                # applies) is never widened.
                my @narrowed = map { tenant_override_ok($_) ? $_ : $allow_override } @overrides;
                &apache::save_directive('AllowOverride', \@narrowed, $dir->{'members'}, $conf);
                $edits++;
            }
            my @aliases = &apache::find_directive('ScriptAlias', $vconf);
            my @kept = grep { !tenant_cgi_alias($_) } @aliases;
            if (@kept != @aliases) {
                tenant_snapshot(\%snapshots, $virt->{'file'});
                &apache::save_directive('ScriptAlias', \@kept, $vconf, $conf);
                $edits++;
            }
            &flush_file_lines($virt->{'file'}) if $edits;
            $changes += $edits;
        }
        if (%snapshots) {
            my $error = &apache::test_config();
            die "Apache refused the repaired vhost\n" if defined($error);
        }
        1;
    };
    my $failure = $@;
    if (!$ok) {
        &write_file_contents($_, $snapshots{$_}) for keys %snapshots;
        &apache::flush_config_cache() if defined(&apache::flush_config_cache);
    }
    &release_lock_web($domain);
    die $failure unless $ok;
    return $changes;
}

# True when an .htaccess Options line names any option outside the override, with or without a sign:
# Apache answers 500 for "Options -Includes" under the override just as for "+Includes".
sub tenant_options_forbidden {
    my ($arguments) = @_;
    for my $token (tenant_words($arguments)) {
        (my $option = $token) =~ s/\A[+-]//;
        return 1 unless $override_options{lc($option)};
    }
    return 0;
}

# True when an Options directive in a vhost turns FollowSymLinks on, directly or through All.
sub tenant_options_follow {
    my ($arguments) = @_;
    my $follows = 0;
    for my $token (tenant_words($arguments)) {
        if ($token =~ /\A-(?:FollowSymLinks|All)\z/i) { $follows = 0; }
        elsif ($token =~ /\A\+?(?:FollowSymLinks|All)\z/i) { $follows = 1; }
    }
    return $follows;
}

# Apache's logical lines: a trailing backslash continues the directive on the next physical line.
sub tenant_logical_lines {
    my ($contents) = @_;
    my (@lines, $pending) = ();
    for my $line (split(/\r?\n/, $contents, -1)) {
        $line = ($pending // '') . $line;
        # Apache drops the backslash and joins the next line as written, adding nothing.
        if ($line =~ s/\\\z//) { $pending = $line; next; }
        push @lines, $line;
        $pending = undef;
    }
    push @lines, $pending if defined($pending);
    return @lines;
}

# The walk itself, in a child that has become the account owner: a symlink or a directory swapped during
# the walk can then only show what the owner could read anyway. Any inspection error fails the walk.
sub tenant_htaccess_walk {
    my ($root) = @_;
    my @refused;
    my @dirs = ($root);
    my $entries = 0;
    my %visited;
    while (defined(my $dir = shift @dirs)) {
        # A directory reached twice (a link loop, or a link to a directory already walked) is read once.
        my @here = stat($dir);
        die "Web root cannot be read: $dir\n" unless @here;
        next if $visited{"$here[0]:$here[1]"}++;
        opendir(my $handle, $dir) or die "Web root cannot be read: $dir\n";
        while (1) {
            $! = 0;
            my $name = readdir($handle);
            unless (defined($name)) { die "Web root cannot be read: $dir\n" if $! != 0; last; }
            next if $name eq '.' || $name eq '..';
            die "Web root too large to inspect: $root\n" if ++$entries > $htaccess_limit_files;
            my $path = "$dir/$name";
            my @info = lstat($path);
            unless (@info) { next if $!{ENOENT}; die "Web root entry cannot be read: $path\n"; }
            if (Fcntl::S_ISDIR($info[2])) { push @dirs, $path; next; }
            # Apache follows a directory link whose owner matches its target (SymLinksIfOwnerMatch), and reads the
            # .htaccess files it finds there: the walk follows the same links.
            if (Fcntl::S_ISLNK($info[2]) && $name ne '.htaccess') {
                my @target = stat($path);
                push @dirs, $path if @target && Fcntl::S_ISDIR($target[2]) && $target[4] == $info[4];
                next;
            }
            next unless $name eq '.htaccess';
            # Apache reads a symlinked .htaccess through the link, so it is read the same way here. This walk runs
            # as the account owner, so a link can only lead to what the owner itself may read; anything else is
            # reported as unreadable rather than passed.
            my $linked = Fcntl::S_ISLNK($info[2]);
            next unless $linked || Fcntl::S_ISREG($info[2]);
            my $file;
            my $flags = Fcntl::O_RDONLY() | Fcntl::O_NONBLOCK() | ($linked ? 0 : Fcntl::O_NOFOLLOW());
            unless (sysopen($file, $path, $flags)) {
                # Apache skips an .htaccess that is not there, dangling link included.
                next if $!{ENOENT};
                die "An .htaccess cannot be read: $path\n";
            }
            my @opened = stat($file);
            die "An .htaccess changed type: $path\n" unless @opened && Fcntl::S_ISREG($opened[2]);
            my ($contents, $total) = ('', 0);
            while (1) {
                my $read = sysread($file, my $chunk, 8192);
                die "An .htaccess cannot be read: $path\n" unless defined($read);
                last if $read == 0;
                $total += $read;
                die "Oversized .htaccess: $path\n" if $total > $htaccess_limit_bytes;
                $contents .= $chunk;
            }
            close($file);
            push @refused, substr($path, length($root) + 1)
                if grep { /\A\s*Options\s+(.*)\z/i && tenant_options_forbidden($1) } tenant_logical_lines($contents);
        }
        closedir($handle);
    }
    return @refused;
}

sub tenant_become_owner {
    my ($owner) = @_;
    my ($uid, $gid) = @$owner[2, 3];
    die "No unprivileged owner identity\n" unless defined($uid) && defined($gid) && $uid =~ /\A[1-9][0-9]*\z/
        && $gid =~ /\A[1-9][0-9]*\z/;
    POSIX::setgid($owner->[3]) or die "setgid\n";
    $) = "$owner->[3] $owner->[3]";
    POSIX::setuid($owner->[2]) or die "setuid\n";
    die "privileges kept\n" unless $< == $uid && $> == $uid && $( == $gid && $) eq "$gid $gid";
}

# Run $code as the validated account owner in a child process and return its JSON-able result. Every lookup of a
# path below an account's home goes through here: root never resolves a component the customer can swap.
sub tenant_as_owner {
    my ($owner, $code) = @_;
    pipe(my $reader, my $writer) or die "Owner process pipe unavailable\n";
    my $pid = fork();
    die "Owner process unavailable\n" unless defined($pid);
    if (!$pid) {
        close($reader);
        my $value;
        my $ok = eval { tenant_become_owner($owner); $value = $code->(); 1 };
        print $writer JSON::PP->new->allow_nonref->encode($ok ? {value => $value} : {error => substr($@, 0, 200)});
        close($writer);
        POSIX::_exit(0);
    }
    close($writer);
    my $output = do { local $/; <$reader> } // '';
    close($reader);
    waitpid($pid, 0);
    my $result = eval { JSON::PP::decode_json($output) };
    die "Owner process failed\n" unless ref($result) eq 'HASH';
    die $result->{'error'} if defined($result->{'error'});
    return $result->{'value'};
}

# Each .htaccess under a site's web root that asks for an option the narrowed override refuses.
sub tenant_htaccess_refusals {
    my ($domain, $owner) = @_;
    my $root = &public_html_dir($domain);
    return () unless defined($root);
    my $refused = tenant_as_owner($owner, sub {
        # As the owner: a swapped ancestor leads only where the owner itself may go.
        my @root_info = lstat($root);
        unless (@root_info) { return [] if $!{ENOENT}; die "Web root cannot be read: $root\n"; }
        die "Web root is not a directory: $root\n" unless Fcntl::S_ISDIR($root_info[2]);
        return [tenant_htaccess_walk($root)];
    });
    return @$refused;
}

# The guard is in place with its reviewed content, enabled, and part of the configuration Apache reads.
sub tenant_home_guard_ok {
    my @available = lstat($home_guard_available);
    return 0 unless @available && Fcntl::S_ISREG($available[2]) && $available[4] == 0 && !($available[2] & 022);
    my $content = &read_file_contents($home_guard_available);
    return 0 unless defined($content) && Digest::SHA::sha256_hex($content) eq $home_guard_sha256;
    # The link must name exactly the reviewed file: a link to another file in conf-available loads other content.
    my $target = readlink($home_guard_enabled);
    my $relative = '../conf-available/'.File::Basename::basename($home_guard_available);
    return 0 unless defined($target) && ($target eq $relative || $target eq $home_guard_available);
    # Apache's own include list, read in full: an exact path entry, and a dump that completed.
    open(my $includes, '-|', $apachectl, '-t', '-D', 'DUMP_INCLUDES') or return 0;
    my $listed = grep { /\A\s*\(\d+\)\s+(\S+)\s*\z/ && ($1 eq $home_guard_enabled || $1 eq $home_guard_available) } <$includes>;
    close($includes) or return 0;
    return 0 unless $listed;
    my @link = lstat($home_guard_enabled);
    my @marker = lstat($home_guard_loaded);
    return 0 unless @link && @marker && Fcntl::S_ISREG($marker[2]) && $marker[4] == 0 && !($marker[2] & 022);
    my $loaded = &read_file_contents($home_guard_loaded) // '';
    return $loaded eq Digest::SHA::sha1_hex($content)." $link[1]\n" ? 1 : 0;
}

# Apply a pending Apache change: the marker goes only after Apache has reloaded.
sub tenant_apply_reload {
    return 0 unless -e $reload_pending;
    my $error = &apache::test_config();
    die "Apache refused the repaired configuration\n" if defined($error);
    &restart_apache() or die "Apache reload failed\n";
    unlink($reload_pending) or die "Apache reload state cannot be cleared\n";
    return 1;
}

sub tenant_unit_masked {
    my ($unit) = @_;
    open(my $state, '-|', $systemctl, 'is-enabled', $unit) or return 0;
    my $answer = do { local $/; <$state> } // '';
    close($state);
    return $answer =~ /\Amasked\s*\z/ ? 1 : 0;
}

# Absent only when dpkg says so: an unknown package, or not-installed / config-files. Anything else counts.
sub tenant_package_absent {
    my ($name) = @_;
    open(my $query, '-|', $dpkg_query, '-W', '-f=${Status}', $name) or return 0;
    my $status = do { local $/; <$query> } // '';
    close($query);
    my $exit = $? >> 8;
    return 1 if $exit == 1 && $status eq '';
    return 0 if $exit != 0;
    my (undef, undef, $state) = split(/ /, $status);
    return defined($state) && ($state eq 'not-installed' || $state eq 'config-files') ? 1 : 0;
}

# The modules Apache's effective configuration loads, wherever a LoadModule line lives.
sub tenant_cgi_node_ok {
    return 0 if -e $reload_pending;
    open(my $modules, '-|', $apachectl, '-M') or return 0;
    my $listing = do { local $/; <$modules> } // '';
    close($modules);
    return 0 if $? != 0 || $listing !~ /Loaded Modules:/;
    my %loaded = map { $_ => 1 } $listing =~ /^\s*(\w+)_module\b/mg;
    return 0 if grep { $loaded{$_} } @cgi_modules;
    return 0 if grep { !tenant_package_absent($_) } @cgi_packages;
    return 1;
}

# The pool directives one site must carry, with the home substituted as Virtualmin substitutes it.
# The home a pool directive confines PHP to: the owner's own home or a directory inside it, never a guess.
sub tenant_site_home {
    my ($domain, $top) = @_;
    my $owner = tenant_user($top);
    my $home = $domain->{'home'} // '';
    my $base = $owner->[7] // '';
    # A colon separates open_basedir entries, and whitespace or control characters end a pool directive.
    for my $path ($home, $base) {
        die "Account home holds a character a pool directive cannot carry\n" if $path =~ /[:;\s[:cntrl:]]/;
    }
    die "Account home is not the owner's home\n" unless $base =~ m{\A/[^\0]*[^/]\z} && ($top->{'home'} // '') eq $base;
    die "Site home is outside the account\n"
        unless $home eq $base || ($home =~ m{\A\Q$base\E/[^\0]+\z} && $home !~ m{(?:\A|/)\.\.?(?:/|\z)});
    # Containment is checked on canonical paths: no component of either may be a symlink. Everything below the
    # account's home is resolved as the owner, so root never follows a link the customer planted or swapped in.
    my $resolved = tenant_as_owner($owner, sub {
        my %result;
        for my $path ($home, $base) {
            my $canonical = Cwd::realpath($path);
            $result{$path} = defined($canonical) && $canonical eq $path ? 1 : 0;
        }
        my @info = lstat($home);
        $result{'directory'} = @info && Fcntl::S_ISDIR($info[2]) && $info[4] == $owner->[2] ? 1 : 0;
        return \%result;
    });
    die "Account home is not canonical\n" unless $resolved->{$home} && $resolved->{$base};
    die "Site home is not a directory\n" unless $resolved->{'directory'};
    return $home;
}

sub tenant_pool_wanted {
    my ($domain, $top) = @_;
    my $home = tenant_site_home($domain, $top);
    my @wanted;
    for my $directive (@pool_directives) {
        my $value = $directive->[1];
        $value =~ s/\$\{HOME\}/$home/g;
        push @wanted, [$directive->[0], $value];
    }
    return @wanted;
}

sub tenant_group_name { my ($gid) = @_; my $name = getgrgid($gid); return $name; }

# The pool is this site's own and runs as the account: one [<site id>] section, user and group the owner's. A pool
# with every directive in place but another identity would run the site's PHP as someone else.
sub tenant_pool_identity_ok {
    my ($domain, $top, $file) = @_;
    my $owner = tenant_user($top);
    my $group = defined($owner->[3]) ? tenant_group_name($owner->[3]) : undef;
    return 0 unless defined($owner->[0]) && defined($group);
    my @info = lstat($file);
    return 0 unless @info && Fcntl::S_ISREG($info[2]);
    my $content = &read_file_contents($file);
    return 0 unless defined($content);
    # Read as PHP-FPM reads it, and refuse whatever this cannot judge: any line that opens a section, any include,
    # and any identity line not in Virtualmin's plain form. Each identity key appears exactly once.
    my (@sections, %values);
    for my $line (split(/\n/, $content)) {
        next if $line =~ /\A\s*(?:[;#].*)?\z/;
        if ($line =~ /\A\s*\[/) {
            return 0 unless $line =~ /\A\s*\[([^\]\s]+)\]\s*\z/;
            push @sections, $1;
            next;
        }
        return 0 if $line =~ /\A\s*include\b/i;
        my ($key) = $line =~ /\A\s*([^=\s]+)\s*=/;
        next unless defined($key) && $key =~ /\A(?:user|group)\z/i;
        return 0 unless $line =~ /\A\s*(user|group)\s*=\s*([a-z_][a-z0-9_.-]*)\s*\z/ && !exists($values{$1});
        $values{$1} = $2;
    }
    return 0 unless @sections == 1 && $sections[0] eq $domain->{'id'};
    return ($values{'user'} // '') eq $owner->[0] && ($values{'group'} // '') eq $group ? 1 : 0;
}

sub tenant_pool_drift {
    my ($domain, $top) = @_;
    return 1 unless (&get_domain_php_mode($domain) // '') eq 'fpm';
    my $conf = &get_php_fpm_config($domain) or return 1;
    return 1 if -e tenant_fpm_marker($conf);
    return 1 unless -f "$conf->{'dir'}/$domain->{'id'}.conf";
    return 1 unless tenant_pool_identity_ok($domain, $top, "$conf->{'dir'}/$domain->{'id'}.conf");
    for my $pair (tenant_pool_wanted($domain, $top)) {
        return 1 unless (&get_php_fpm_config_value($domain, $pair->[0]) // '') eq $pair->[1];
    }
    return 0;
}

# A component fence holds a site's PHP writers still; reloading FPM restarts every pool, so it waits for all.
# A decoded JSON integer, as the fence tool writes it; the string "2" is not schema 2.
sub tenant_json_integer {
    my ($value, $wanted) = @_;
    return 0 unless defined($value) && !ref($value);
    my $flags = B::svref_2object(\$value)->FLAGS;
    return ($flags & B::SVf_IOK()) && !($flags & B::SVf_POK()) && $value == $wanted ? 1 : 0;
}

# Unreadable fence state counts as an active fence.
sub tenant_fence_active {
    my $dir;
    unless (opendir($dir, $fence_dir)) { return $!{ENOENT} ? 0 : 1; }
    my @journals;
    while (1) {
        $! = 0;
        my $name = readdir($dir);
        unless (defined($name)) { if ($! != 0) { closedir($dir); return 1; } last; }
        push @journals, $name if $name =~ /\A[0-9]{1,30}\.json\z/;
    }
    closedir($dir) or return 1;
    for my $name (@journals) {
        my $text = &read_file_contents("$fence_dir/$name");
        my $state = defined($text) ? eval { JSON::PP::decode_json($text) } : undef;
        return 1 unless ref($state) eq 'HASH' && tenant_json_integer($state->{'schema'}, 2)
            && ($state->{'phase'} // '') eq 'released';
    }
    return 0;
}

# The accounts a component move holds still: an ingress fence not yet released, or a target whose restored vhost is
# sealed until activation. A converge would rewrite those bytes and strand the forward-only move (ADR-0078 section 5).
# State that cannot be read holds everything: (\%ids, 1).
sub tenant_held_ids {
    my (%ids, $unknown);
    my $read = sub {
        my ($path) = @_;
        my $text = &read_file_contents($path);
        my $state = defined($text) ? eval { JSON::PP::decode_json($text) } : undef;
        return ref($state) eq 'HASH' ? $state : undef;
    };
    if (opendir(my $dir, $fence_dir)) {
        for my $name (readdir($dir)) {
            next unless $name =~ /\A([0-9]{1,30})\.json\z/;
            my $id = $1;
            my $state = $read->("$fence_dir/$name");
            $ids{$id} = 1 unless $state && tenant_json_integer($state->{'schema'}, 2)
                && ($state->{'phase'} // '') eq 'released';
        }
        closedir($dir);
    }
    elsif (!$!{ENOENT}) { $unknown = 1; }
    if (opendir(my $dir, $web_fence_dir)) {
        for my $name (readdir($dir)) {
            next unless $name =~ /\A([0-9]{1,30})\.json\z/;
            my $id = $1;
            my $state = $read->("$web_fence_dir/$name");
            # Applying (an interrupted apply), held, releasing and retiring all still need the original vhost.
            $ids{$id} = 1 unless $state && tenant_json_integer($state->{'schema'}, 1)
                && $web_hold_over{$state->{'phase'} // ''};
        }
        closedir($dir);
    }
    elsif (!$!{ENOENT}) { $unknown = 1; }
    if (opendir(my $operations, $component_targets)) {
        for my $operation (readdir($operations)) {
            next if $operation =~ /\A\./;
            my $path = "$component_targets/$operation";
            next unless -d $path;
            opendir(my $journals, $path) or do { $unknown = 1; next };
            for my $name (readdir($journals)) {
                next unless $name =~ /\A[0-9]{1,30}\.json\z/;
                my $state = $read->("$path/$name") or do { $unknown = 1; next };
                my $phase = $state->{'phase'} // '';
                next if $target_unsealed{$phase};
                my $target = $state->{'target_domain_id'};
                if (defined($target) && !ref($target) && $target =~ /\A[0-9]{1,30}\z/) { $ids{$target} = 1; }
                # Before creation names its target there is no account of it to protect.
                elsif ($phase ne 'creating') { $unknown = 1; }
            }
            closedir($journals);
        }
        closedir($operations);
    }
    elsif (!$!{ENOENT}) { $unknown = 1; }
    return (\%ids, $unknown);
}

# The top-level account and every website it owns: a component move can hold any of them.
sub tenant_account_ids {
    my ($id) = @_;
    my $domain = &get_domain($id, undef, 1);
    my %ids = map { $_ => 1 } ($id, $domain ? map { $_->{'id'} } tenant_web_domains($domain) : ());
    return sort keys %ids;
}

# Why an async repair of this top-level account must wait, or undef when it may run.
sub tenant_deferral {
    my ($id, $held, $unknown) = @_;
    return 'component state cannot be read' if $unknown;
    return grep({ $held->{$_} } tenant_account_ids($id)) ? 'a component fence or seal is active' : undef;
}

# Take each website's fence journal locks without waiting, then judge again under them. A component move publishes
# and releases its holds under these locks, so one that begins after the first scan is seen here, and it waits for
# this repair to finish instead of racing it. A busy lock is a hold being changed: the repair waits too. The tenant
# program never blocks on a component lock, so no lock cycle can form. Returns (reason, handles).
sub tenant_hold_still {
    my ($id) = @_;
    my @handles;
    for my $dir ($fence_dir, $web_fence_dir) {
        unless (-d $dir) { mkdir($dir, 0700) or return ('component state cannot be read', []) unless -d $dir; }
        for my $site (tenant_account_ids($id)) {
            sysopen(my $handle, "$dir/$site.lock", Fcntl::O_CREAT() | Fcntl::O_RDWR() | Fcntl::O_NOFOLLOW(), 0600)
                or return ('component state cannot be read', []);
            flock($handle, Fcntl::LOCK_EX() | Fcntl::LOCK_NB()) or return ('a component fence is being changed', []);
            push @handles, $handle;
        }
    }
    my ($held, $unknown) = tenant_held_ids();
    my $reason = tenant_deferral($id, $held, $unknown);
    return $reason ? ($reason, []) : (undef, \@handles);
}

# An explicit repair or a lifecycle verify never rewrites an account a component move holds still: judged under the
# fence locks, which it keeps (return them) until its converge is done, as the async repair does.
sub tenant_refuse_held {
    my ($id) = @_;
    my ($held, $unknown) = tenant_held_ids();
    my ($reason, $still) = tenant_deferral($id, $held, $unknown);
    ($reason, $still) = tenant_hold_still($id) unless $reason;
    die "Held by a component move: $reason\n" if $reason;
    return $still;
}

# Park the repair in deferred/, outside the queue the path unit watches: left in dirty/ it would re-trigger the unit
# in a loop. The retry timer queues it again once nothing holds the account.
sub tenant_defer {
    my ($id, $reason) = @_;
    tenant_private_write("$state_root/deferred/$id", time()."\n");
    print STDERR "PRAHO tenant repair deferred: account $id ($reason)\n";
}

# The component fence publishes a new fence only under this lock; a reload holds it from its check to its end.
sub tenant_fpm_lock {
    unless (-d $fence_dir) { mkdir($fence_dir, 0700) or die "Component fence state cannot be created\n"; }
    return tenant_lock("$fence_dir/fpm.lock");
}

# Validate and reload one FPM service. A pending reload survives every failure, so a later run redoes it.
sub tenant_fpm_reload {
    my ($conf) = @_;
    my $binary = "/usr/sbin/php-fpm$conf->{'shortversion'}";
    die "PHP-FPM validator unavailable: $binary\n" unless -x $binary;
    system($binary, '-t') == 0 or die "PHP-FPM refused its configuration\n";
    &restart_php_fpm_server($conf) or die "PHP-FPM reload failed\n";
    my $marker = tenant_fpm_marker($conf);
    unlink($marker) or die "PHP-FPM reload state cannot be cleared\n" if -e $marker;
}

# Bring one site's pool to the baseline. The pool file is restored if FPM refuses it; a reload that fails after
# a valid change stays pending and is redone, so nothing passes until FPM serves the repaired pool.
sub tenant_converge_pool {
    my ($domain, $top) = @_;
    die "PHP must run through PHP-FPM for $domain->{'dom'}\n" unless (&get_domain_php_mode($domain) // '') eq 'fpm';
    my $conf = &get_php_fpm_config($domain) or die "PHP-FPM is not configured for $domain->{'dom'}\n";
    my $file = "$conf->{'dir'}/$domain->{'id'}.conf";
    die "Missing PHP-FPM pool for $domain->{'dom'}\n" unless -f $file && !-l $file;
    # Never repaired by editing: a pool running as someone else needs review, not new directives.
    die "PHP-FPM pool identity does not match the account for $domain->{'dom'}\n"
        unless tenant_pool_identity_ok($domain, $top, $file);
    my $binary = "/usr/sbin/php-fpm$conf->{'shortversion'}";
    die "PHP-FPM validator unavailable: $binary\n" unless -x $binary;
    my @edits;
    for my $pair (tenant_pool_wanted($domain, $top)) {
        push @edits, $pair if (&get_php_fpm_config_value($domain, $pair->[0]) // '') ne $pair->[1];
    }
    my $marker = tenant_fpm_marker($conf);
    return 0 unless @edits || -e $marker;
    my $lock = tenant_fpm_lock();
    die "Deferred: a component fence is active on this node\n" if tenant_fence_active();
    # Judged again under the lock: the pool may have been replaced while this waited.
    die "PHP-FPM pool identity does not match the account for $domain->{'dom'}\n"
        unless -f $file && !-l $file && tenant_pool_identity_ok($domain, $top, $file);
    if (@edits) {
        my $before = &read_file_contents($file);
        die "PHP-FPM pool cannot be read\n" unless defined($before);
        # An obligation an earlier repair left behind survives this one's rollback.
        my $earlier = -e $marker;
        tenant_private_write($marker, time()."\n");
        # Each native save writes the pool file itself.
        for my $pair (@edits) { &save_php_fpm_config_value($domain, $pair->[0], $pair->[1]); }
        if (system($binary, '-t') != 0) {
            # Nothing was activated: put the file back and leave the running FPM alone.
            &write_file_contents($file, $before);
            &unflush_file_lines($file) if defined(&unflush_file_lines);
            unlink($marker) unless $earlier;
            die "PHP-FPM refused the repaired pool\n";
        }
    }
    tenant_fpm_reload($conf);
    close($lock);
    return scalar(@edits);
}

# A path as Apache opens it, resolved lexically: "//", "/./" and "/../" never change which file is meant.
sub tenant_lexical_path {
    my ($path) = @_;
    my @parts;
    for my $part (split(m{/+}, $path)) {
        next if $part eq '' || $part eq '.';
        if ($part eq '..') { pop(@parts); next; }
        push @parts, $part;
    }
    return '/'.join('/', @parts);
}

# Every file a site's vhosts log to, as (managed logs under /var/log/virtualmin, every file destination, errors).
# Discovery never stops at the first problem: what it found is still checked, and what it could not read is
# reported.
sub tenant_site_log_discovery {
    my ($domain) = @_;
    my (%managed, %all, @errors);
    my @vhosts = eval { tenant_vhosts($domain) };
    if ($@) { chomp(my $error = $@); push @errors, $error; }
    for my $pair (@vhosts) {
        for my $name (qw(CustomLog TransferLog ErrorLog)) {
            my @values = eval { &apache::find_directive($name, $pair->[1]) };
            if ($@) { chomp(my $error = $@); push @errors, "Log directives cannot be read: $error"; next; }
            for my $value (@values) {
                my ($raw) = tenant_words($value);
                next unless defined($raw);
                # Piped and syslog destinations are not files; a relative one is resolved against a ServerRoot
                # this program does not model, so it cannot be judged.
                next if $raw =~ /\A\|/;
                # Only ErrorLog has a syslog provider; for access logs "syslog" is a relative file name.
                next if $name eq 'ErrorLog' && $raw =~ /\Asyslog(?::|\z)/;
                if ($raw !~ m{\A/}) { push @errors, "Relative log destination: $raw"; next; }
                my $path = tenant_lexical_path($raw);
                # Claims stat the destination as written, so the kernel, not this parser, says which file it is.
                $all{$raw}++;
                next unless index($path, "$account_logs/") == 0;
                # "//" and "/./" name the same file; a ".." component may not, once symlinks are involved.
                if ($raw =~ m{(?:\A|/)\.\.(?:/|\z)} || $path !~ m{\A\Q$account_logs\E/[^/]+\z}) {
                    push @errors, "Ambiguous account log path: $raw";
                    next;
                }
                $managed{$path}++;
            }
        }
    }
    return ([sort keys %managed], [sort keys %all], \@errors);
}

# A site's logs carry its own name, so no account is ever handed a log another site writes to.
sub tenant_log_named_for {
    my ($domain, $path) = @_;
    return File::Basename::basename($path) =~ /\A\Q$domain->{'dom'}\E_/ ? 1 : 0;
}

# The identities a log path stands for: its own path and, when it exists, the file it reaches (through any
# symlink: claims are read-only, every change goes through O_NOFOLLOW).
# A destination whose file cannot be identified (other than by being absent) yields undef: exclusivity unknown.
sub tenant_log_keys {
    my ($path, $owner) = @_;
    my @keys = ("path:".tenant_lexical_path($path));
    # Only protected roots are resolved as root; a destination below a home is resolved as its account's owner.
    if (tenant_lexical_path($path) =~ m{\A/home/}) {
        return unless $owner && @$owner;
        my $identity = eval {
            tenant_as_owner($owner, sub {
                my @info = stat($path);
                return @info ? "$info[0]:$info[1]" : ($!{ENOENT} ? '' : undef);
            });
        };
        return unless defined($identity);
        push @keys, "file:$identity" if length($identity);
        return @keys;
    }
    # Elsewhere root looks only inside protected roots: every ancestor root-owned, not writable by others and not a
    # link, and the destination itself never a link. Anything else cannot be identified, which fails closed.
    my $lexical = tenant_lexical_path($path);
    my @parts = grep { length } split(m{/}, $lexical);
    my $walk = '';
    for my $part (@parts[0 .. $#parts - 1]) {
        $walk .= "/$part";
        my @dir = lstat($walk);
        unless (@dir) { return $!{ENOENT} ? @keys : (); }
        return unless tenant_protected_dir($walk, @dir);
    }
    my @info = lstat($lexical);
    if (@info) {
        return if Fcntl::S_ISLNK($info[2]);
        push @keys, "file:$info[0]:$info[1]";
    }
    elsif (!$!{ENOENT}) { return; }
    return @keys;
}

# A directory root may look through for a log: root's, not a link, and writable by root alone. /var/log itself may
# also be Ubuntu's root:syslog 0775 (rsyslog creates its files there; the files control holds that exact state).
sub tenant_protected_dir {
    my ($path, @dir) = @_;
    return 0 unless @dir && Fcntl::S_ISDIR($dir[2]) && $dir[4] == 0 && !($dir[2] & 02);
    return 1 unless $dir[2] & 020;
    my $syslog_gid = getgrnam('syslog');
    return $path eq $system_logs && defined($syslog_gid) && $dir[5] == $syslog_gid ? 1 : 0;
}

# Why a log may not be handed to this account, if it may not.
sub tenant_log_refusal {
    my ($domain, $path, $account, $claims) = @_;
    return "Log is not named for its site: $path" unless tenant_log_named_for($domain, $path);
    my @keys = tenant_log_keys($path);
    return "Log exclusivity cannot be established: $path cannot be identified" unless @keys;
    # A known second writer is reported as such even while other discovery is incomplete.
    for my $key (@keys) {
        return "Log is shared with another account: $path" if grep { $_ ne $account } keys %{$claims->{'by'}{$key} || {}};
    }
    return "Log exclusivity cannot be established: a site's logs cannot be read" if $claims->{'incomplete'};
    return undef;
}

# Whether any of a site's logs is not as it must be (or cannot be evaluated). One node-wide claim map per run.
my $log_claims;
sub tenant_logs_drift {
    my ($site, $owner, $account) = @_;
    my ($logs, undef, $errors) = tenant_site_log_discovery($site);
    return 1 if @$errors;
    $log_claims //= tenant_log_claims();
    # A destination nobody could identify might be this account's log under another name: nothing is proven private.
    return 1 if @$logs && $log_claims->{'unidentified'};
    return 1 if @$logs && !tenant_group_exclusive($owner);
    for my $path (@$logs) {
        return 1 unless tenant_log_ok($path, tenant_log_gid($owner));
        my $refusal = tenant_log_refusal($site, $path, $account, $log_claims);
        # A shared log already private to this account still exposes another account's traffic.
        return 1 if defined($refusal) && $refusal !~ /exclusivity cannot be established/;
    }
    return 0;
}

# Who may share an account's group besides its owner: Apache, which serves the account's files through it.
my %group_service_members = map { $_ => 1 } ('www-data');

# The owner's primary group belongs to that account alone: no other account has it as its primary group, and its
# members are the owner and the service identities above. Logs granted to a shared group would be read by others.
sub tenant_group_exclusive {
    my ($owner) = @_;
    return 0 unless @$owner && defined($owner->[3]);
    my $gid = $owner->[3];
    # Affirmative evidence first: the owner and its group must both resolve, or nothing below proves anything.
    my @named = getpwnam($owner->[0]);
    my @group = getgrgid($gid);
    return 0 unless @named && $named[2] == $owner->[2] && $named[3] == $gid && @group && $group[2] == $gid;
    my ($owner_seen, $group_seen) = (0, 0);
    setpwent();
    while (my @user = getpwent()) {
        $owner_seen = 1 if $user[0] eq $owner->[0];
        if ($user[3] == $gid && $user[0] ne $owner->[0]) { endpwent(); return 0; }
    }
    endpwent();
    setgrent();
    while (my @group = getgrent()) {
        next unless $group[2] == $gid;
        $group_seen++;
        for my $member (split(/[\s,]+/, $group[3] // '')) {
            next if $member eq '' || $member eq $owner->[0] || $group_service_members{$member};
            endgrent();
            return 0;
        }
    }
    endgrent();
    # An enumeration that never reached the owner or its group record was cut short: nothing is proven.
    return $owner_seen && $group_seen == 1 ? 1 : 0;
}

# The group an account's logs belong to: the owner's primary group.
sub tenant_log_gid { my ($owner) = @_; return $owner->[3]; }

# A log is right when it is a plain file, root:<owner group>, 0640; a missing log is created by Apache later.
sub tenant_log_ok {
    my ($path, $gid) = @_;
    my @info = lstat($path);
    return 1 if !@info && $!{ENOENT};
    return 0 unless @info && Fcntl::S_ISREG($info[2]);
    return $info[4] == 0 && $info[5] == $gid && ($info[2] & 07777) == 0640 ? 1 : 0;
}

# Which accounts each log destination is written for, node-wide, by path and by the file it reaches. Any file
# destination counts, inside /var/log/virtualmin or not, so no spelling or symlink hides a second writer.
sub tenant_log_claims {
    my %claims = (by => {}, incomplete => 0);
    for my $top (tenant_top_domains()) {
        for my $site (tenant_claim_sites($top)) {
            my (undef, $all, $errors) = tenant_site_log_discovery($site);
            # A vhost that cannot be read could write to any log: no grant can be proven exclusive meanwhile.
            $claims{'incomplete'} = 1 if grep { !/\AAmbiguous account log path/ } @$errors;
            my $owner = tenant_user($top);
            # The panel's own site is exclusion-only: its destinations are never handed to an account, but they need
            # not be identifiable themselves. One that is not is claimed by its path and never fails the node; since
            # it could reach any file (a link to an account's log), no grant can be proven exclusive meanwhile.
            my $panel = tenant_host_default($top) && $site->{'id'} eq $top->{'id'};
            for my $path (@$all) {
                my @keys = tenant_log_keys($path, tenant_owner_matches($top, $owner) ? $owner : undef);
                if (!@keys && $panel) {
                    @keys = ('path:'.tenant_lexical_path($path));
                    $claims{'incomplete'} = 1;
                }
                $claims{'incomplete'} = $claims{'unidentified'} = 1 unless @keys;
                $claims{'by'}{$_}{$top->{'id'}}++ for @keys;
            }
        }
    }
    return \%claims;
}

sub tenant_converge_logs {
    my ($domain, $owner, $account, $claims) = @_;
    my ($logs, undef, $discovery_errors) = tenant_site_log_discovery($domain);
    my ($changes, @errors) = (0, @$discovery_errors);
    for my $path (@$logs) {
        my $ok = eval {
            return 1 if tenant_log_ok($path, tenant_log_gid($owner));
            my $refusal = tenant_log_refusal($domain, $path, $account, $claims);
            die "$refusal\n" if defined($refusal);
            die "Account group is shared with another account: $path\n" unless tenant_group_exclusive($owner);
            my @info = lstat($path);
            # O_NOFOLLOW: a log path must never lead root to change another file.
            sysopen(my $file, $path, Fcntl::O_RDONLY() | Fcntl::O_NOFOLLOW() | Fcntl::O_NONBLOCK())
                or die "Account log cannot be opened safely: $path\n";
            my @opened = stat($file);
            die "Account log is not a plain file: $path\n" unless @opened && Fcntl::S_ISREG($opened[2]);
            die "Account log changed while it was checked: $path\n" if @info && "$opened[0]:$opened[1]" ne "$info[0]:$info[1]";
            # The file actually opened is the one judged: a replacement claimed by another account is refused.
            die "Log is shared with another account: $path\n"
                if grep { $_ ne $account } keys %{$claims->{'by'}{"file:$opened[0]:$opened[1]"} || {}};
            chown(0, tenant_log_gid($owner), $file) or die "Account log ownership cannot be set: $path\n";
            chmod(0640, $file) or die "Account log mode cannot be set: $path\n";
            close($file);
            $changes++;
            1;
        };
        unless ($ok) { chomp(my $error = $@); push @errors, $error; }
    }
    # Every other log of the site is repaired before a refused one is reported.
    die join('; ', @errors)."\n" if @errors;
    return $changes;
}

sub tenant_sysctl {
    my ($name) = @_;
    (my $path = $name) =~ tr{.}{/};
    open(my $file, '<', "$proc_root/sys/$path") or return undef;
    my $value = <$file>;
    close($file);
    return defined($value) && $value =~ /\A\s*(-?[0-9]+)\s*\z/ ? $1 : undef;
}

# pass, fail, or skipped inside a container (only the lab profile accepts skipped).
sub tenant_kernel_verdict {
    open(my $detect, '-|', $detect_virt, '--container') or return 'fail';
    my $kind = do { local $/; <$detect> } // '';
    close($detect);
    my $status = $?;
    $kind =~ s/\s+\z//;
    # Only two answers are trusted: a named container (exit 0), or exactly "none" (exit 1).
    return 'fail' if $status & 127;
    return 'skipped' if $status >> 8 == 0 && $kind ne '' && $kind ne 'none';
    return 'fail' unless $status >> 8 == 1 && $kind eq 'none';
    # apport.service runs after systemd-sysctl and sets fs.suid_dumpable back to 2: the crash reporter is purged,
    # and its unit masked so a reinstalled package cannot run it.
    return 'fail' unless tenant_package_absent('apport') && tenant_unit_masked('apport.service');
    my %wanted = %kernel_sysctls;
    # The kernel offers one of the two unprivileged user namespace switches.
    if (defined(tenant_sysctl('kernel.apparmor_restrict_unprivileged_userns'))) {
        $wanted{'kernel.apparmor_restrict_unprivileged_userns'} = 1;
    }
    else { $wanted{'kernel.unprivileged_userns_clone'} = 0; }
    for my $name (sort keys %wanted) {
        my $value = tenant_sysctl($name);
        return 'fail' unless defined($value) && $value == $wanted{$name};
    }
    # Values that last past a reboot: every one of them in the drop-in, and the fstab line.
    my @dropin = lstat($kernel_dropin);
    return 'fail' unless @dropin && Fcntl::S_ISREG($dropin[2]) && $dropin[4] == 0 && !($dropin[2] & 022);
    open(my $persisted, '<', $kernel_dropin) or return 'fail';
    my %persisted;
    while (my $line = <$persisted>) {
        next if $line =~ /\A\s*(?:[#;]|\z)/;
        return 'fail' unless $line =~ /\A\s*-?\s*([a-z0-9_.]+)\s*=\s*(-?[0-9]+)\s*\z/;
        $persisted{$1} = $2;
    }
    close($persisted);
    for my $name (keys %wanted) { return 'fail' unless defined($persisted{$name}) && $persisted{$name} == $wanted{$name}; }
    # The group exempt from hidepid is PRAHO's alone: a system group with no members that no account uses.
    my (undef, undef, $proc_gid, $proc_members) = getgrnam('proc');
    return 'fail' unless defined($proc_gid) && $proc_gid < 1000 && ($proc_members // '') eq '';
    return 'fail' if tenant_gid_has_accounts($proc_gid);
    my $live = 0;
    open(my $mounts, '<', "$proc_root/mounts") or return 'fail';
    while (my $line = <$mounts>) {
        my (undef, $target, $type, $options) = split(' ', $line);
        next unless defined($options) && $target eq '/proc' && $type eq 'proc';
        my %option = map { /\A([^=]+)(?:=(.*))?\z/ ? ($1 => $2 // '') : () } split(/,/, $options);
        $live = ($option{'hidepid'} // '') =~ /\A(?:invisible|2)\z/ && ($option{'gid'} // '') eq $proc_gid ? 1 : 0;
    }
    close($mounts);
    return 'fail' unless $live;
    open(my $table, '<', $fstab) or return 'fail';
    my $persistent = 0;
    while (my $line = <$table>) {
        next if $line =~ /\A\s*#/;
        my (undef, $target, $type, $options) = split(' ', $line);
        $persistent = 1 if defined($options) && $target eq '/proc' && $type eq 'proc'
            && $options =~ /(?:\A|,)hidepid=invisible(?:,|\z)/ && $options =~ /(?:\A|,)gid=proc(?:,|\z)/;
    }
    close($table);
    return $persistent ? 'pass' : 'fail';
}

# Whether any account holds the gid: as its primary group, or through any group record (of any name) with members.
sub tenant_gid_has_accounts {
    my ($gid) = @_;
    setpwent();
    while (my @user = getpwent()) { if ($user[3] == $gid) { endpwent(); return 1; } }
    endpwent();
    my $records = 0;
    setgrent();
    while (my @group = getgrent()) {
        next unless $group[2] == $gid;
        $records++;
        if (($group[3] // '') ne '') { endgrent(); return 1; }
    }
    endgrent();
    # A second group record with the same gid is not PRAHO's reservation.
    return $records == 1 ? 0 : 1;
}

# Security updates keep flowing: the kernel is never held back, and the upgrade timer is enabled and running,
# unless a PRAHO run paused it with a recorded resume.
sub tenant_update_safety_ok {
    open(my $dump, '-|', $apt_config, 'dump', 'Unattended-Upgrade::Package-Blacklist') or return 0;
    my @held = map { /\A\S+\s+"(.*)";\s*\z/ ? $1 : () } <$dump>;
    close($dump);
    return 0 unless $? == 0;
    return 0 if grep { !$held_back_allowed{$_} } @held;
    # A resume that failed after a run's work completed stays visible until a later resume succeeds.
    return 0 if -e $apt_resume_failed || -l $apt_resume_failed;
    open(my $enabled, '-|', $systemctl, 'is-enabled', 'apt-daily-upgrade.timer') or return 0;
    my $state = do { local $/; <$enabled> } // '';
    close($enabled);
    return 0 unless $state =~ /\Aenabled\s*\z/;
    return 1 if system($systemctl, 'is-active', '--quiet', 'apt-daily-upgrade.timer') == 0;
    open(my $paused, '<', $apt_pause_state) or return 0;
    my ($generation, @timers) = <$paused>;
    close($paused);
    # Exactly as the armed resume compares it: digits, then only the newline.
    return 0 unless defined($generation) && $generation =~ /\A([0-9]{1,30})\n\z/;
    my $owner = "praho-apt-resume-$1.timer";
    return 0 unless grep { $_ eq "apt-daily-upgrade.timer\n" || $_ eq 'apt-daily-upgrade.timer' } @timers;
    # The armed resume must be the one bound to this record's generation: any other would leave it untouched.
    return system($systemctl, 'is-active', '--quiet', $owner) == 0 ? 1 : 0;
}

sub tenant_suid_ok {
    my %override;
    open(my $db, '<', $statoverride_db) or return 0;
    while (my $line = <$db>) {
        my ($owner, $group, $mode, $path) = split(' ', $line, 4);
        next unless defined($path);
        chomp($path);
        $override{$path} = $mode;
    }
    close($db) or return 0;
    for my $path (@suid_stripped) {
        my @info = lstat($path);
        if (!@info) { return 0 unless $!{ENOENT}; next; }
        return 0 unless Fcntl::S_ISREG($info[2]) && !($info[2] & 06000);
        return 0 unless defined($override{$path}) && $override{$path} =~ /\A[0-7]{1,4}\z/ && !(oct($override{$path}) & 06000);
    }
    return 1;
}

sub tenant_files_node_ok {
    for my $path (sort keys %node_modes) {
        my @info = lstat($path);
        return 0 unless @info && Fcntl::S_ISDIR($info[2]) && $info[4] == 0 && $info[5] == 0 && ($info[2] & 07777) == $node_modes{$path};
    }
    my @log = lstat($system_logs);
    my $syslog_gid = getgrnam('syslog');
    return 0 unless @log && Fcntl::S_ISDIR($log[2]) && $log[4] == 0 && !($log[2] & 02);
    my $log_mode = $log[2] & 07777;
    return 0 unless ($log[5] == 0 && $log_mode == 0755)
        || (defined($syslog_gid) && $log[5] == $syslog_gid && $log_mode == 0775);
    return 0 unless tenant_home_tmpfiles_ok();
    # Apache recreates a removed log on reload; its umask keeps that file unreadable to other accounts.
    open(my $umask, '-|', $systemctl, 'show', 'apache2.service', '-p', 'UMask', '--value') or return 0;
    my $value = do { local $/; <$umask> } // '';
    close($umask);
    return 0 unless $? == 0 && $value =~ /\A0?027\s*\z/ && -f $apache_umask_dropin;
    # The unit's setting reaches Apache only at its next start: the running parent must have it too.
    return tenant_apache_umask() eq '0027' ? 1 : 0;
}

# /home stays 0711 past a reboot: the override exists, is root's, and every /home line in it keeps 0711.
sub tenant_home_tmpfiles_ok {
    my @info = lstat($home_tmpfiles);
    return 0 unless @info && Fcntl::S_ISREG($info[2]) && $info[4] == 0 && !($info[2] & 022);
    open(my $conf, '<', $home_tmpfiles) or return 0;
    my $kept = 0;
    while (my $line = <$conf>) {
        my ($type, $path, $mode, $user, $group) = split(' ', $line);
        next unless defined($path) && $type !~ /\A#/;
        # tmpfiles reads a quoted path and trailing slashes as the same directory.
        (my $plain = $path) =~ s/\A(["'])(.*)\1\z/$2/;
        $plain =~ s{/+\z}{};
        next unless $plain eq '/home';
        return 0 unless ($mode // '') eq '0711' && ($user // '') =~ /\A(?:root|-)\z/ && ($group // '') =~ /\A(?:root|-)\z/;
        $kept = 1;
    }
    close($conf);
    return $kept;
}

sub tenant_apache_umask {
    open(my $show, '-|', $systemctl, 'show', 'apache2.service', '-p', 'MainPID', '--value') or return '';
    my $pid = do { local $/; <$show> } // '';
    close($show);
    return '' unless $? == 0 && $pid =~ /\A([1-9][0-9]*)\s*\z/;
    open(my $status, '<', "$proc_root/$1/status") or return '';
    while (my $line = <$status>) { return $1 if $line =~ /\AUmask:\s*([0-7]{4})\s*\z/; }
    return '';
}

# Sleep at most what is left of the budget, so a wait never ends after its deadline without being judged there.
sub tenant_nap { my ($until, $step) = @_; my $left = $until - Time::HiRes::time(); Time::HiRes::sleep($left < $step ? ($left > 0.01 ? $left : 0.01) : $step); }

sub tenant_user_db_holder { my @busy = grep { my $pid = &test_lock($_); $pid && $pid != $$ } @user_db_files; return $busy[0]; }

# One idle budget per account repair: every attempt and wait in it shares it, and a native lock that outlasts it is
# recorded as Busy. It never runs past the run's own deadline ($wait_deadline): a verify's, or a converge-pending
# run's, which is what keeps the repair unit inside its TimeoutStartSec.
sub tenant_idle_deadline {
    my $until = Time::HiRes::time() + $idle_seconds;
    return defined($wait_deadline) && $wait_deadline < $until ? $wait_deadline : $until;
}

# No hold-and-wait (ADR-0078 section 1). Virtualmin takes an account's domain lock and the user-database locks in both
# orders: obtain_lock_unix() takes the domain first (via obtain_lock_anything), a restore creating the owner takes the
# user database first. So no lock order is safe, and the repair never waits for a native lock while it holds another:
# - its only blocking waits are taken holding nothing (the idle wait below);
# - every later native lock is a try-lock: the holder is looked for first (test_lock), and a live one is Contended;
# - a Contended attempt releases everything it holds, backs off with jitter, and starts again from a fresh read.
# Webmin's lock_file has no non-blocking form, so a lock taken between the look and lock_file still blocks inside
# Webmin; that window is the native protocol's own and is as narrow as its read-then-write lock file.
sub tenant_holder { my @busy = grep { defined && length && do { my $pid = &test_lock($_); $pid && $pid != $$ } } @_; return $busy[0]; }

sub tenant_try_lock_free { my $holder = tenant_holder(@_); die "Contended: $holder\n" if defined($holder); }

# Run a native lock call (lock_domain, obtain_lock_web) for at most $lock_try_seconds. The look before it leaves a
# window in which a native operation can take one of its locks; obtain_lock_web then holds the domain while it waits
# for the vhost and httpd.conf, a circular wait with an operation that holds those and wants the domain. Past the bound
# the attempt is Contended, and whatever the call had already taken is given back, with Virtualmin's own web-lock
# counts as they were, so nothing this attempt holds outlives it.
sub tenant_bounded_lock {
    my ($what, $code) = @_;
    my %held = %main::locked_file_list;
    my %web_file = %main::got_lock_web_file;
    my %web_path = %main::got_lock_web_path;
    my $web_conf = $main::got_lock_web_conf;
    my $ok = eval {
        local $SIG{'ALRM'} = sub { die "Contended: $what\n" };
        Time::HiRes::alarm($lock_try_seconds);
        $code->();
        Time::HiRes::alarm(0);
        1;
    };
    Time::HiRes::alarm(0);
    return if $ok;
    my $error = $@;
    if ($error =~ /\AContended: /) {
        &unlock_file($_) for grep { !exists($held{$_}) } keys %main::locked_file_list;
        %main::got_lock_web_file = %web_file;
        %main::got_lock_web_path = %web_path;
        $main::got_lock_web_conf = $web_conf;
    }
    die $error;
}

sub tenant_web_lock_files {
    my ($domain) = @_;
    &require_apache();
    my ($httpd) = &apache::find_httpd_conf();
    return ("$domains_dir/$domain->{'id'}", &get_website_file($domain), $httpd);
}

sub tenant_converge_domain {
    my ($domain) = @_;
    my $until = tenant_idle_deadline();
    $tenant_changes = 0;
    while (1) {
        return $tenant_changes if eval { tenant_converge_attempt($domain, $until); 1 };
        my $error = $@;
        # Whatever ended the attempt, a vhost it already repaired is applied now, holding nothing: a pending reload left
        # behind would read in the node's report as a broken control. A reload that fails stays pending, as before.
        eval { &run_post_actions(); tenant_apply_reload(); 1 } or print STDERR "PRAHO tenant reload pending: $@";
        die $error unless $error =~ /\AContended: (.*)\n\z/;
        my $holder = $1;
        die "Busy: a native operation still holds $holder\n" if Time::HiRes::time() >= $until;
        # Jitter, so a repair and a native operation never retry in step.
        tenant_nap($until, 0.2 + rand(0.8));
        die "Busy: a native operation still holds $holder\n" if Time::HiRes::time() >= $until;
    }
}

# usermod for the owner, under the domain lock. shadow takes its own user-database lock; one already held by a live
# process (Webmin's lock_file, a restore creating the owner) refuses at once, which is contention, not a failure.
sub tenant_usermod {
    my ($domain, @args) = @_;
    my $usermod = '/usr/sbin/usermod';
    tenant_try_lock_free(@user_db_files);
    my $pid = open(my $output, '-|') // die "Native account change failed: $usermod could not start\n";
    if (!$pid) {
        open(STDERR, '>&', \*STDOUT) or POSIX::_exit(127);
        # shadow translates its words to the caller's locale; the refusal below is read in English, so ask for it.
        $ENV{'LC_ALL'} = 'C';
        delete $ENV{'LANGUAGE'};
        exec({$usermod} $usermod, @args, $domain->{'user'}) or POSIX::_exit(127);
    }
    my $said = do { local $/; <$output> } // '';
    close($output);
    my $status = $?;
    return if $status == 0;
    # Only usermod's own words: a holder that appears after it failed for another reason must not hide that reason.
    die "Contended: the user database (usermod)\n" if $status >> 8 == 1 && $said =~ /cannot lock/;
    my $decoded = $status & 127 ? 'signal ' . ($status & 127) : 'status ' . ($status >> 8);
    $said =~ s/\s+/ /g;
    die "Native account change failed: $usermod ($decoded): " . substr($said, 0, 120) . "\n";
}

# Wait until no other live process holds a Virtualmin lock on the account's domain records, vhosts, httpd.conf or the
# user database. Taken holding nothing: the one blocking wait of an attempt.
sub tenant_wait_idle {
    my ($until, @sites) = @_;
    &require_apache();
    my ($httpd) = &apache::find_httpd_conf();
    my @files = grep { defined && length }
        ((map { ("$domains_dir/$_->{'id'}", &get_website_file($_)) } @sites), $httpd, @user_db_files);
    while (1) {
        my @busy = grep { my $pid = &test_lock($_); $pid && $pid != $$ } @files;
        return unless @busy;
        die "Busy: a native operation still holds $busy[0]\n" if Time::HiRes::time() >= $until;
        tenant_nap($until, 0.5);
    }
}

# One attempt, from a fresh read: the owner is judged after the idle wait, before any change.
sub tenant_converge_attempt {
    my ($domain, $until) = @_;
    my $first = &get_domain($domain->{'id'}, undef, 1) or die "Account disappeared\n";
    tenant_wait_idle($until, $first, tenant_web_domains($first));
    # Nothing changes for an account whose name no longer belongs to its own owner.
    my $current = &get_domain($domain->{'id'}, undef, 1) or die "Account disappeared\n";
    die "Account is no longer a top-level Unix account\n" if $current->{'parent'} || $current->{'alias'} || !$current->{'unix'};
    my $owner = tenant_user($current);
    die "Account owner identity does not match its domain\n" unless tenant_owner_matches($current, $owner);
    # Every site's .htaccess is inspected before any vhost changes, as the owner validated above. A site that asks for
    # more than the narrowed override keeps serving under its old override and is reported after the other repairs.
    my (@refusals, %incompatible);
    for my $site (tenant_web_domains($current)) {
        my @refused = eval { tenant_htaccess_refusals($site, $owner) };
        if ($@) { chomp(my $error = $@); push @refusals, "$site->{'dom'}: $error"; $incompatible{$site->{'id'}}++; next; }
        next unless @refused;
        push @refusals, "$site->{'dom'}: @refused[0 .. ($#refused < 2 ? $#refused : 2)]";
        $incompatible{$site->{'id'}}++;
    }
    # Native web changes take Virtualmin's web and domain locks themselves, so they run before this one.
    $tenant_changes += tenant_converge_vhosts($_, $current, $incompatible{$_->{'id'}}, \@refusals) for tenant_web_domains($current);
    &run_post_actions();
    tenant_apply_reload();
    # A pool that cannot change now (an active component fence, a refused pool) waits like a refusal.
    my @deferred;
    my @log_errors;
    my $claims = tenant_log_claims();
    for my $site (tenant_web_domains($current)) {
        my $edits = eval { tenant_converge_logs($site, $owner, $current->{'id'}, $claims) };
        if (defined($edits)) { $tenant_changes += $edits; next; }
        chomp(my $error = $@);
        push @log_errors, "$site->{'dom'}: $error";
    }
    for my $site (tenant_web_domains($current)) {
        my $edits = eval { tenant_converge_pool($site, $current) };
        if (defined($edits)) { $tenant_changes += $edits; next; }
        chomp(my $error = $@);
        push @deferred, "$site->{'dom'}: $error";
    }
    tenant_try_lock_free("$domains_dir/$domain->{'id'}");
    tenant_bounded_lock("$domains_dir/$domain->{'id'}", sub { &lock_domain($domain) });
    my $ok = eval {
        my $fresh = &get_domain($domain->{'id'}, undef, 1) or die "Account disappeared\n";
        # Re-read under the lock: the account may have changed while this waited.
        die "Account is no longer a top-level Unix account\n" if $fresh->{'parent'} || $fresh->{'alias'} || !$fresh->{'unix'};
        my $user = tenant_user($fresh);
        die "Account owner identity does not match its domain\n" unless tenant_owner_matches($fresh, $user);
        my $save = 0;
        my $description = $fresh->{'owner'} // '';
        if ($description ne $neutral_description) {
            # A recovery seed written by an older PRAHO moves to the root-only custom field, never to GECOS.
            $fresh->{"field_$seed_field"} = $description
                if $description =~ /\APRAHO[=:]/ && !($fresh->{"field_$seed_field"} // '');
            $fresh->{'owner'} = $neutral_description;
            $save++;
        }
        if (tenant_disabled_unix($fresh)) {
            if (($fresh->{'disabled_shell'} // $owner_shell) ne $owner_shell) {
                $fresh->{'disabled_shell'} = $owner_shell;
                $save++;
            }
            unless ($no_login_shells{$user->[8] // ''}) {
                tenant_usermod($fresh, '-s', $owner_shell);
                $tenant_changes++;
            }
        }
        else {
            if ($fresh->{'disabled_shell'}) { delete($fresh->{'disabled_shell'}); $save++; }
            if (($user->[8] // '') ne $owner_shell) {
                tenant_usermod($fresh, '-s', $owner_shell);
                $tenant_changes++;
            }
        }
        if ($save) { &save_domain($fresh); $tenant_changes += $save; }
        if (($user->[6] // '') ne $neutral_description) {
            tenant_usermod($fresh, '-c', $neutral_description);
            $tenant_changes++;
        }
        1;
    };
    my $failure = $@;
    &unlock_domain($domain);
    die $failure unless $ok;
    die "PHP-FPM pool not converged: @deferred\n" if @deferred;
    die "Account logs not converged: @log_errors\n" if @log_errors;
    die "Refused .htaccess in @refusals\n" if @refusals;
    return $tenant_changes;
}

# An account PRAHO created carries its recovery seed field; a native record without it is not PRAHO's to judge.
sub tenant_praho_managed { my ($domain) = @_; return ($domain->{"field_$seed_field"} // '') ne '' ? 1 : 0; }

# The features every PRAHO hosting account has. One that lost any of them (an incomplete restore, a feature
# turned off) is not a converged account, however clean what remains may be.
sub tenant_missing_scope {
    my ($domain) = @_;
    return () unless tenant_praho_managed($domain);
    return grep { !$domain->{$_} } qw(unix dir web);
}

# Every account a repair covers: the hosting set, plus any PRAHO account that lost unix (so it is refused, not skipped).
sub tenant_repair_domains {
    return grep { !$_->{'parent'} && !$_->{'alias'} && ($_->{'unix'} || tenant_praho_managed($_)) } &list_domains();
}

# The features a lifecycle gate requires of every account it certifies, seeded or not.
sub tenant_missing_features { my ($domain) = @_; return grep { !$domain->{$_} } qw(unix dir web); }

sub tenant_converge_id {
    my ($id) = @_;
    my $domain = &get_domain($id, undef, 1);
    die "Unknown account\n" unless $domain && !$domain->{'parent'} && !$domain->{'alias'};
    if (my @missing = tenant_missing_scope($domain)) {
        # The owner's shell and description are still repaired for a Unix account; the account stays refused.
        eval { tenant_converge_domain($domain) } if $domain->{'unix'};
        die "Account lacks required hosting features: @missing\n";
    }
    return 0 unless $domain->{'unix'};
    my $changes = tenant_converge_domain($domain);
    my $fresh = &get_domain($id, undef, 1) or die "Account disappeared\n";
    # The repair may have moved an older seed into place, or a feature may have gone meanwhile: judge the account
    # as it is now.
    if (my @missing = tenant_missing_scope($fresh)) { die "Account lacks required hosting features: @missing\n"; }
    my @drift = tenant_account_drift($fresh);
    die "Account still drifts: @drift\n" if @drift;
    return $changes;
}

sub tenant_record {
    my ($id, $error) = @_;
    if (defined $error) {
        chomp($error);
        tenant_private_write("$state_root/failed/$id", substr($error, 0, 200)."\n");
    }
    else { unlink("$state_root/failed/$id"); }
}

sub tenant_claim {
    my ($marker) = @_;
    return unless -e "$state_root/dirty/$marker";
    rename("$state_root/dirty/$marker", "$state_root/processing/$marker") or die "Tenant repair cannot be claimed\n";
}

# Repair state that cannot be read in full is never an empty queue: the caller fails instead.
sub tenant_list_dir {
    my ($dir) = @_;
    my @info = lstat($dir);
    die "Repair state is missing: $dir\n" unless @info;
    die "Repair state is not a private directory: $dir\n"
        unless Fcntl::S_ISDIR($info[2]) && $info[4] == 0 && ($info[2] & 07777) == 0700;
    opendir(my $handle, $dir) or die "Repair state cannot be read: $dir\n";
    my @names;
    while (1) {
        $! = 0;
        my $name = readdir($handle);
        unless (defined($name)) { die "Repair state cannot be read: $dir\n" if $! != 0; last; }
        push @names, $name if $name =~ /\A(?:[0-9]{1,20}|all)\z/;
    }
    closedir($handle) or die "Repair state cannot be read: $dir\n";
    return sort @names;
}

sub tenant_dispatcher_ok {
    return 0 unless ($config{'post_command'} // '') eq $dispatcher && -f $dispatcher && !-l $dispatcher;
    my @info = stat($dispatcher);
    return 0 unless $info[4] == 0 && ($info[2] & 022) == 0 && ($info[2] & 0100);
    my $contents = &read_file_contents($dispatcher) // '';
    return 0 unless Digest::SHA::sha256_hex($contents) eq $dispatcher_sha256;
    # A marked account is only repaired while both triggers run and their services are installed.
    for my $service (@repair_services) {
        my @unit = lstat($service);
        return 0 unless @unit && Fcntl::S_ISREG($unit[2]) && $unit[7] > 0;
        # systemd must have loaded it: a masked or unparseable unit never runs the repair.
        my $name = File::Basename::basename($service);
        open(my $state, '-|', $systemctl, 'show', $name, '-p', 'LoadState', '--value') or return 0;
        my $load = <$state> // '';
        close($state) or return 0;
        return 0 unless $load eq "loaded\n";
    }
    for my $unit (@repair_units) { return 0 unless system($systemctl, 'is-active', '--quiet', $unit) == 0; }
    return 1;
}

# node_only: the node-wide verdicts alone, with no account's drift folded into the account-derived controls (shell,
# gecos, cgi, htaccess, php_pool, logs): one customer's site is that account's problem, not the node's.
sub tenant_check {
    my ($node_only) = @_;
    my (%accounts, @drift);
    my %verdict = map { $_ => 'fail' } @controls;
    my @domains = tenant_top_domains();
    my %account_controls = map { $_ => 1 } qw(shell gecos cgi htaccess php_pool logs);
    my %failing;
    for my $domain ($node_only ? () : @domains) {
        for my $control (tenant_account_drift($domain)) {
            $failing{$control}++;
            push @drift, "$domain->{'id'}:$control";
        }
    }
    # A PRAHO account that lost hosting features is not hidden by leaving the hosting set.
    for my $domain ($node_only ? () : grep { !$_->{'parent'} && !$_->{'alias'} } &list_domains()) {
        push @drift, "$domain->{'id'}:scope" if tenant_missing_scope($domain);
    }
    $verdict{$_} = $failing{$_} ? 'fail' : 'pass' for keys %account_controls;
    $verdict{'cgi'} = 'fail' unless tenant_cgi_node_ok();
    # Apache still serves the old vhosts until a pending reload succeeds.
    $verdict{'htaccess'} = 'fail' if -e $reload_pending || !tenant_home_guard_ok();
    $verdict{'files'} = tenant_files_node_ok() ? 'pass' : 'fail';
    # A log destination whose file cannot be identified leaves every exclusivity judgement unproven.
    $verdict{'logs'} = 'fail' if ($log_claims //= tenant_log_claims())->{'unidentified'};
    $verdict{'suid'} = tenant_suid_ok() ? 'pass' : 'fail';
    $verdict{'kernel'} = tenant_kernel_verdict();
    $verdict{'update_safety'} = tenant_update_safety_ok() ? 'pass' : 'fail';
    $verdict{'templates'} = tenant_template_drift() ? 'fail' : 'pass';
    $verdict{'dispatcher'} = tenant_dispatcher_ok() ? 'pass' : 'fail';
    my %present = map { $_->{'id'} => 1 } @domains;
    my (@dirty, @failed);
    my $state_ok = eval {
        # A repair deferred under a fence or seal is still awaiting repair, never failed.
        my %pending = map { $_ => 1 } (tenant_list_dir("$state_root/dirty"), tenant_list_dir("$state_root/processing"),
            -e "$state_root/deferred" ? tenant_list_dir("$state_root/deferred") : ());
        @dirty = keys %pending;
        # A failure recorded for an account since deleted no longer serves anyone.
        @failed = grep { $present{$_} } tenant_list_dir("$state_root/failed");
        1;
    };
    unless ($state_ok) {
        # Unknown repair state: nothing can be shown to be repaired, so the report blocks admission.
        $verdict{'dispatcher'} = 'fail';
        @dirty = @failed = ('unknown');
    }
    return {
        schema => 1,
        controls => \%verdict,
        accounts => {
            checked => scalar(@domains),
            drift => [@drift[0 .. ($#drift < 15 ? $#drift : 15)]],
            dirty => scalar(@dirty),
            failed => scalar(@failed),
        },
    };
}

my $json = JSON::PP->new->canonical;
if ($mode eq 'check' || $mode eq 'check-node') {
    print $json->encode(tenant_check($mode eq 'check-node')), "\n";
    exit(0);
}
# check-account takes no lock: it only reads, and must never wait behind a holder (ADR-0078 section 5).
if ($mode eq 'verify') {
    $lock_seconds = $verify_lock_seconds;
    $wait_deadline = Time::HiRes::time() + $verify_lock_seconds;
}
$wait_deadline = Time::HiRes::time() + $pending_seconds if $mode eq 'converge-pending';
my @locks;
if ($mode eq 'verify') {
    @locks = eval { tenant_locks() };
    if (my $busy = $@) {
        chomp($busy);
        # A verify that could not take its locks by its deadline still answers with a receipt that says so, so Platform
        # retries it as not judged yet rather than reading a busy node as a refusal.
        print "PRAHO_TENANT_VERIFY ", $json->encode({
            schema => 2, identity => $ARGV[3], operation => $ARGV[2], domain => $ARGV[1], domain_id => '',
            owner => '', uid => -1, gid => -1, home => '', sites => [], drift => [], error => $busy,
            verified => JSON::PP::false, node => tenant_check(1)->{'controls'},
        }), "\n";
        exit(1);
    }
}
elsif ($mode ne 'check-account') {
    @locks = tenant_locks();
}
if ($mode eq 'retry-failed') {
    my %queue = map { $_ => 1 } tenant_list_dir("$state_root/failed");
    my ($held, $unknown) = tenant_held_ids();
    for my $id (-e "$state_root/deferred" ? tenant_list_dir("$state_root/deferred") : ()) {
        # Still held: it keeps waiting where it is. An account since deleted needs nothing.
        my $gone = !&get_domain($id, undef, 1);
        next if !$gone && tenant_deferral($id, $held, $unknown);
        # Queued before the deferral is forgotten: an interruption in between leaves it in one place or both.
        tenant_private_write("$state_root/dirty/$id", time()."\n") unless $gone;
        unlink("$state_root/deferred/$id");
        $queue{$id} = 1 unless $gone;
    }
    my $logs = 0;
    for my $domain (tenant_top_domains()) {
        next if $queue{$domain->{'id'}};
        my $owner = eval { tenant_user($domain) } or next;
        next unless tenant_owner_matches($domain, $owner);
        next unless grep { tenant_logs_drift($_, $owner, $domain->{'id'}) } tenant_web_domains($domain);
        $queue{$domain->{'id'}} = 1;
        $logs++;
    }
    tenant_private_write("$state_root/dirty/$_", time()."\n") for sort keys %queue;
    print "PRAHO_TENANT_RETRY queued=".scalar(keys %queue)." logs=$logs\n";
    exit(0);
}
if ($mode eq 'apply-modules') {
    &require_apache();
    my @enabled = grep { -e "$mods_enabled/$_.load" || -l "$mods_enabled/$_.load" } @cgi_modules;
    # A node an earlier version converted may have the modules gone on disk but still loaded in the running Apache:
    # this policy is applied with one validated reload before its record is written, and never again after.
    my $applied = "$state_root/modules-applied-v1";
    tenant_private_write($reload_pending, "modules\n") unless -e $applied;
    if (@enabled) {
        # Recorded before the change, so a run interrupted before the reload still reloads on the next run.
        tenant_private_write($reload_pending, "modules\n");
        for my $module (@enabled) { system($a2dismod, '-q', $module) == 0 or die "Apache module $module could not be disabled\n"; }
    }
    my $reloaded = tenant_apply_reload();
    tenant_private_write($applied, "1\n") unless -e $applied;
    print "PRAHO_TENANT_MODULES disabled=".scalar(@enabled)." reloaded=$reloaded\n";
    exit(0);
}
if ($mode eq 'apply-reload') {
    &require_apache();
    my $reloaded = tenant_apply_reload();
    print "PRAHO_TENANT_RELOAD reloaded=$reloaded\n";
    exit(0);
}
# A reload an earlier run could not finish comes first, except in a read-only judgement: that reports the pending
# reload (htaccess fails) and leaves it for a repair.
if ($mode ne 'check-account') {
    eval { &require_apache(); tenant_apply_reload(); 1 } or print STDERR "PRAHO tenant reload pending: $@";
}
if ($mode eq 'apply-templates') {
    my $changed = tenant_apply_templates();
    print "PRAHO_TENANT_TEMPLATES changed=$changed\n";
}
elsif ($mode eq 'converge') {
    my $id = $ARGV[1];
    # Refused before anything is claimed or recorded: the move's release leads to its repair.
    my $still = tenant_refuse_held($id);
    # An operator naming one record learns what it is. A seeded account missing a feature is refused below, after
    # its owner is repaired. An unseeded record with no Unix owner has nothing to converge: it is reported as not a
    # hosting account and exits non-zero, with nothing recorded (it may be a legitimate non-hosting domain, and a
    # failed repair would withdraw the node's admission). A Unix account with no website (mail only) has its owner
    # converged and says so. The bulk repairs keep their own classification.
    my $named = &get_domain($id, undef, 1);
    my $unseeded = $named && !$named->{'parent'} && !$named->{'alias'} && !tenant_praho_managed($named);
    if ($unseeded && !$named->{'unix'}) {
        print "PRAHO_TENANT_NOT_HOSTING $id missing=unix: not a complete hosting account\n";
        exit(2);
    }
    # Owner-only means no website at all, its own or a sub-server's.
    my $scope = $unseeded && !tenant_web_domains($named) ? ' scope=owner (no website)' : '';
    # Claim this account's marker before repairing: an event that arrives meanwhile writes a new one.
    tenant_claim($id);
    my $changes;
    my $ok = eval { $changes = tenant_converge_id($id); 1 };
    my $error = $ok ? undef : $@;
    tenant_record($id, $error) unless !$ok && $error eq "Unknown account\n";
    unlink("$state_root/processing/$id");
    die "Tenant baseline could not be applied to account $id: $error" unless $ok;
    print "PRAHO_TENANT_CONVERGED $id changed=$changes$scope\n";
}
elsif ($mode eq 'verify' || $mode eq 'check-account') {
    my ($name, $operation, $identity) = @ARGV[1, 2, 3];
    # check-account only reads: no claim, no converge, no lock wait and no recorded failure, so it can judge an account
    # whose files another owner holds still (a sealed component target) without disturbing them.
    my $converge = $mode eq 'verify';
    # Exactly one top-level account may hold the name; an ambiguous match is refused like an unknown one.
    my @tops = grep { $_->{'dom'} eq $name && !$_->{'parent'} && !$_->{'alias'} } &list_domains();
    # The node's host-default domain is never a customer account, whatever it looks like; a second record of the same
    # name keeps the match ambiguous.
    my $top = @tops == 1 && !tenant_host_default($tops[0]) ? $tops[0] : undef;
    my $id = $top ? $top->{'id'} : '';
    unless ($top) {
        print "PRAHO_TENANT_VERIFY ", $json->encode({
            schema => 2, identity => $identity, operation => $operation, domain => $name, domain_id => '',
            owner => '', uid => -1, gid => -1, home => '', sites => [], drift => [], error => 'Unknown account',
            verified => JSON::PP::false, node => tenant_check(1)->{'controls'},
        }), "\n";
        exit(1);
    }
    # A held account is not rewritten and its pending repair is not consumed: judged before the claim, under the
    # fence locks it keeps through the converge. Its receipt says why; the move's release leads to its repair.
    my ($still, $held_error) = ([], undef);
    if ($converge) {
        $still = eval { tenant_refuse_held($id) };
        $held_error = $@ unless defined $still;
    }
    tenant_claim($id) if $converge && !defined $held_error;
    my $changes;
    my $ok = eval {
        die $held_error if defined $held_error;
        # A lifecycle gate certifies only a complete hosting account, whether or not PRAHO's seed is in place yet.
        my $before = &get_domain($id, undef, 1);
        if ($before && (my @missing = tenant_missing_features($before))) {
            eval { tenant_converge_id($id) } if $converge;
            die "Account lacks required hosting features: @missing\n";
        }
        $changes = tenant_converge_id($id) if $converge;
        1;
    };
    my $error = $ok ? '' : $@;
    if ($converge) {
        tenant_record($id, $ok ? undef : $error)
            unless !$ok && ($error eq "Unknown account\n" || $error =~ /\AHeld by a component move/);
        unlink("$state_root/processing/$id") unless defined $held_error;
    }
    chomp($error);
    my $domain = &get_domain($id, undef, 1);
    my $owner = $domain ? tenant_user($domain) : [];
    my @drift = $ok && $domain ? tenant_account_drift($domain) : ();
    if (!$converge && $ok && $domain) {
        # A converge would refuse restored content that asks for more than the baseline allows; a read-only judgement
        # must refuse it too, and so must a walk it could not finish.
        for my $site (tenant_web_domains($domain)) {
            my @refused = eval { tenant_htaccess_refusals($site, $owner) };
            # Named apart from a wide vhost override ('htaccess'): a converge narrows that, but restored content that
            # asks for more is refused by every converge, so Platform must not start one for it.
            if ($@ || @refused) { push @drift, 'htaccess_content' unless grep { $_ eq 'htaccess_content' } @drift; }
        }
    }
    # The account must still be the top-level domain PRAHO named: a rename during the converge voids the receipt.
    my $same = $domain && $domain->{'dom'} eq $name && !$domain->{'parent'} && !$domain->{'alias'};
    $error ||= 'The account changed name during verification' if $ok && $domain && !$same;
    my $verified = $ok && $same && !@drift && !tenant_missing_features($domain) ? JSON::PP::true : JSON::PP::false;
    # Evidence bound to this account, its owner and hosting scope, and the operation that asked.
    # Schema 2: restored .htaccess content is its own drift (htaccess_content), apart from a wide override.
    print "PRAHO_TENANT_VERIFY ", $json->encode({
        schema => 2,
        identity => $identity,
        operation => $operation,
        domain => $name,
        domain_id => $id,
        owner => $domain ? ($domain->{'user'} // '') : '',
        uid => ($owner->[2] // -1) + 0,
        gid => ($owner->[3] // -1) + 0,
        home => $domain ? ($domain->{'home'} // '') : '',
        sites => [$domain ? (sort map { $_->{'id'} } tenant_web_domains($domain)) : ()],
        drift => [@drift],
        error => substr($error, 0, 200),
        verified => $verified,
        # The node-wide verdicts as `check` reports them: Platform refuses the account while the node's own baseline
        # (dispatcher, update safety, CGI modules, kernel, files) no longer holds, between inspections.
        node => tenant_check(1)->{'controls'},
    }), "\n";
    exit($verified ? 0 : 1);
}
elsif ($mode eq 'converge-pending') {
    my $errors = 0;
    # A claim left in processing by an interrupted run is redone before new markers.
    tenant_claim($_) for tenant_list_dir("$state_root/dirty");
    # An "all" marker (a native change with no account id) becomes one marker per account before any converge, so
    # each account retires its own and a run the repair unit's timeout stops resumes where it stopped, not from the
    # first account. Written before "all" is removed: an interruption leaves it to be expanded again.
    if (-e "$state_root/processing/all") {
        tenant_private_write("$state_root/processing/$_->{'id'}", time()."\n") for tenant_repair_domains();
        unlink("$state_root/processing/all") or die "Repair state cannot be updated\n";
    }
    my ($held, $held_unknown) = tenant_held_ids();
    my $queued = 0;
    for my $marker (tenant_list_dir("$state_root/processing")) {
        my @ids = $marker eq 'all' ? map { $_->{'id'} } tenant_repair_domains() : ($marker);
        for my $id (@ids) {
            if (Time::HiRes::time() >= $wait_deadline - $pending_floor) {
                # Too little of the run is left to finish an account: back to the queue, untouched, so the path unit
                # starts the next run once this one ends.
                tenant_private_write("$state_root/dirty/$id", time()."\n");
                $queued++;
                next;
            }
            if (my $reason = tenant_deferral($id, $held, $held_unknown)) { tenant_defer($id, $reason); next; }
            my ($reason, $still) = tenant_hold_still($id);
            if ($reason) { tenant_defer($id, $reason); next; }
            my $ok = eval { tenant_converge_id($id); 1 };
            undef $still;
            next if !$ok && $@ eq "Unknown account\n";
            tenant_record($id, $ok ? undef : $@);
            $errors++ unless $ok;
        }
        # Retired only once every account it named is repaired or durably recorded as failed.
        unlink("$state_root/processing/$marker");
    }
    $errors++ if -e $reload_pending;
    print "PRAHO_TENANT_PENDING errors=$errors queued=$queued\n";
    exit($errors ? 1 : 0);
}
elsif ($mode eq 'converge-all') {
    my ($errors, $count, $changed) = (0, 0, 0);
    my ($held, $held_unknown) = tenant_held_ids();
    for my $domain (tenant_repair_domains()) {
        # A held account waits for the retry timer, as an async repair does; it is not this run's failure.
        my ($reason, $still) = tenant_deferral($domain->{'id'}, $held, $held_unknown);
        ($reason, $still) = tenant_hold_still($domain->{'id'}) unless $reason;
        if ($reason) {
            tenant_defer($domain->{'id'}, $reason);
            $count++;
            next;
        }
        my $changes;
        my $ok = eval { $changes = tenant_converge_id($domain->{'id'}); 1 };
        tenant_record($domain->{'id'}, $ok ? undef : $@);
        $count++;
        $changed += $changes if $ok;
        $errors++ unless $ok;
    }
    # An Apache change still waiting for its reload is not converged, whatever the accounts say: that is the node's
    # own failure (2). Accounts that failed are recorded one by one (1), so the report, not this run, decides
    # whether the node qualifies, and the node-wide steps after it still run.
    my $pending = -e $reload_pending ? 1 : 0;
    print "PRAHO_TENANT_ALL accounts=$count changed=$changed errors=$errors reload_pending=$pending\n";
    exit($pending ? 2 : $errors ? 1 : 0);
}
