#!/usr/bin/perl
# The tenant isolation baseline on a Virtualmin node (ADR-0078).
#
#   apply-templates   set PRAHO's raw template keys and node declarations (every hardening run)
#   converge ID       bring one top-level account to the baseline (PRAHO lifecycle steps, repair)
#   converge-pending  converge every account the dispatcher marked dirty (path unit)
#   converge-all      converge every top-level account (hardening runs)
#   check             one JSON report for the inspector and the health poll; changes nothing
#   mark-dirty        the dispatcher's only work: record which account changed; never waits
#
# Lock order, everywhere: the usage lock, then the tenant lock, then Virtualmin's own file locks.
# Converge never calls a native command, so it never re-enters the dispatcher.
use strict;
use warnings;
use Fcntl ();
use File::Basename ();
use File::Temp ();
use JSON::PP ();
use POSIX ();
use Time::HiRes ();

package virtual_server;
our ($first_print, $second_print, $indent_print, $outdent_print);
our ($module_config_directory, $templates_dir, $custom_fields_file, @list_templates_cache, %config);

my $state_root = '/var/lib/praho/tenant';
my $usage_lock_path = '/var/lib/praho/usage/lock';
my $dispatcher = '/usr/local/libexec/praho-usage-hook';
my $owner_shell = '/bin/false';
my $neutral_description = 'Hosting account';
my $seed_field = 'praho_seed';
# name:type:opts:desc:show:visible. Not listed (show 0), hidden from domain owners (visible 2).
my $seed_declaration = "$seed_field:0::PRAHO recovery seed:0:2";
my $lock_seconds = 30;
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
    unless ($mode =~ /\A(?:apply-templates|converge-pending|converge-all|check)\z/ && @ARGV == 1)
        || ($mode eq 'converge' && @ARGV == 2 && $ARGV[1] =~ /\A[0-9]{1,20}\z/);

$ENV{'WEBMIN_CONFIG'} = '/etc/webmin';
$ENV{'WEBMIN_VAR'} = '/var/webmin';
# Native code called below must never reach the dispatcher on PRAHO's own repairs.
$ENV{'PRAHO_TENANT_CONVERGING'} = '1';
$main::no_acl_check = 1;
$0 = '/usr/share/webmin/virtual-server/praho-tenant-policy.pl';
chdir('/usr/share/webmin/virtual-server') or die "Virtualmin unavailable\n";
require './virtual-server-lib.pl';
$first_print = $second_print = $indent_print = $outdent_print = sub {};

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
    for my $dir ($state_root, "$state_root/dirty", "$state_root/failed") {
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
    return $path eq "$module_config_directory/config" ? {shell => 'defushell'} : {shell => 'ushell'};
}

sub tenant_template_wanted {
    my ($path, $values) = @_;
    my $keys = tenant_template_keys($path);
    my %wanted;
    # A custom template that inherits ("none" or absent) follows template 0.
    my $shell = $values->{$keys->{'shell'}};
    $wanted{$keys->{'shell'}} = $owner_shell
        if $path eq "$module_config_directory/config" || (defined($shell) && $shell ne '' && $shell ne 'none');
    return \%wanted;
}

sub tenant_template_drift {
    my @drift;
    for my $path (tenant_template_paths()) {
        my %values;
        &read_file($path, \%values) or return ('unreadable template');
        my $wanted = tenant_template_wanted($path, \%values);
        for my $key (sort keys %$wanted) {
            push @drift, "$path:$key" if ($values{$key} // '') ne $wanted->{$key};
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

# Each account-level control: an empty list means the account meets it.
sub tenant_account_drift {
    my ($domain) = @_;
    my $user = tenant_user($domain);
    return ('shell', 'gecos') unless @$user;
    my @drift;
    my $shell = $user->[8] // '';
    if (tenant_disabled_unix($domain)) {
        # Native disable swaps in the no-login shell and saves the old one for enable to restore.
        push @drift, 'shell' unless ($shell eq $owner_shell || $shell eq ($config{'shell'} // ''))
            && ($domain->{'disabled_shell'} // $owner_shell) eq $owner_shell;
    }
    else {
        push @drift, 'shell' unless $shell eq $owner_shell && !$domain->{'disabled_shell'};
    }
    push @drift, 'gecos' unless ($user->[6] // '') eq $neutral_description
        && ($domain->{'owner'} // '') eq $neutral_description;
    return @drift;
}

sub tenant_run {
    my (@argv) = @_;
    system({$argv[0]} @argv) == 0 or die "Native account change failed: $argv[0]\n";
}

sub tenant_converge_domain {
    my ($domain) = @_;
    &lock_domain($domain);
    my $changes = 0;
    my $ok = eval {
        my $fresh = &get_domain($domain->{'id'}, undef, 1) or die "Account disappeared\n";
        my $user = tenant_user($fresh);
        die "Account owner is missing\n" unless @$user;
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
        }
        else {
            if ($fresh->{'disabled_shell'}) { delete($fresh->{'disabled_shell'}); $save++; }
            if (($user->[8] // '') ne $owner_shell) {
                tenant_run('/usr/sbin/usermod', '-s', $owner_shell, $fresh->{'user'});
                $changes++;
            }
        }
        if ($save) { &save_domain($fresh); $changes += $save; }
        if (($user->[6] // '') ne $neutral_description) {
            tenant_run('/usr/sbin/usermod', '-c', $neutral_description, $fresh->{'user'});
            $changes++;
        }
        1;
    };
    my $failure = $@;
    &unlock_domain($domain);
    die $failure unless $ok;
    return $changes;
}

sub tenant_converge_id {
    my ($id) = @_;
    my $domain = &get_domain($id, undef, 1);
    die "Unknown account\n" unless $domain && !$domain->{'parent'} && !$domain->{'alias'};
    return 0 unless $domain->{'unix'};
    my $changes = tenant_converge_domain($domain);
    my @drift = tenant_account_drift(&get_domain($id, undef, 1));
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

sub tenant_list_dir {
    my ($dir) = @_;
    opendir(my $handle, $dir) or return ();
    my @names = sort grep { /\A(?:[0-9]{1,20}|all)\z/ } readdir($handle);
    closedir($handle);
    return @names;
}

sub tenant_dispatcher_ok {
    return 0 unless ($config{'post_command'} // '') eq $dispatcher && -f $dispatcher && !-l $dispatcher;
    my @info = stat($dispatcher);
    return 0 unless $info[4] == 0 && ($info[2] & 022) == 0;
    my $contents = &read_file_contents($dispatcher) // '';
    return index($contents, '/usr/local/libexec/praho-tenant-policy mark-dirty') >= 0 ? 1 : 0;
}

sub tenant_check {
    my (%accounts, @drift);
    my %verdict = map { $_ => 'fail' } @controls;
    my @domains = tenant_top_domains();
    my %account_controls = map { $_ => 1 } qw(shell gecos);
    my %failing;
    for my $domain (@domains) {
        for my $control (tenant_account_drift($domain)) {
            $failing{$control}++;
            push @drift, "$domain->{'id'}:$control";
        }
    }
    $verdict{$_} = $failing{$_} ? 'fail' : 'pass' for keys %account_controls;
    $verdict{'templates'} = tenant_template_drift() ? 'fail' : 'pass';
    $verdict{'dispatcher'} = tenant_dispatcher_ok() ? 'pass' : 'fail';
    my %present = map { $_->{'id'} => 1 } @domains;
    my @dirty = tenant_list_dir("$state_root/dirty");
    # A failure recorded for an account since deleted no longer serves anyone.
    my @failed = grep { $present{$_} } tenant_list_dir("$state_root/failed");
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
if ($mode eq 'check') {
    print $json->encode(tenant_check()), "\n";
    exit(0);
}
my @locks = tenant_locks();
if ($mode eq 'apply-templates') {
    my $changed = tenant_apply_templates();
    print "PRAHO_TENANT_TEMPLATES changed=$changed\n";
}
elsif ($mode eq 'converge') {
    my $id = $ARGV[1];
    my $changes;
    my $ok = eval { $changes = tenant_converge_id($id); 1 };
    tenant_record($id, $ok ? undef : $@) unless !$ok && $@ eq "Unknown account\n";
    die "Tenant baseline could not be applied to account $id: $@" unless $ok;
    unlink("$state_root/dirty/$id");
    print "PRAHO_TENANT_CONVERGED $id changed=$changes\n";
}
elsif ($mode eq 'converge-pending') {
    my $errors = 0;
    for my $marker (tenant_list_dir("$state_root/dirty")) {
        # Claim the marker first: an event that arrives during this repair writes a new one.
        unlink("$state_root/dirty/$marker");
        my @ids = $marker eq 'all' ? map { $_->{'id'} } tenant_top_domains() : ($marker);
        for my $id (@ids) {
            my $ok = eval { tenant_converge_id($id); 1 };
            next if !$ok && $@ eq "Unknown account\n";
            tenant_record($id, $ok ? undef : $@);
            $errors++ unless $ok;
        }
    }
    print "PRAHO_TENANT_PENDING errors=$errors\n";
    exit($errors ? 1 : 0);
}
elsif ($mode eq 'converge-all') {
    my ($errors, $count, $changed) = (0, 0, 0);
    for my $domain (tenant_top_domains()) {
        my $changes;
        my $ok = eval { $changes = tenant_converge_id($domain->{'id'}); 1 };
        tenant_record($domain->{'id'}, $ok ? undef : $@);
        $count++;
        $changed += $changes if $ok;
        $errors++ unless $ok;
    }
    print "PRAHO_TENANT_ALL accounts=$count changed=$changed errors=$errors\n";
    exit($errors ? 1 : 0);
}
