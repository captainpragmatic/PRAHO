#!/usr/bin/perl
# Current web/Unix policy only. Independent component SQL locks never rewrite credentials.
package virtual_server;
use strict;
use warnings;
use JSON::PP qw(decode_json encode_json);
our ($first_print, $second_print, $indent_print, $outdent_print, $usermodule);
die "Component policy requires root" unless $> == 0;
my $encoded; { local $/; $encoded = <STDIN>; }
die "Oversized component policy request" unless defined($encoded) && length($encoded) <= 4096;
my $p = decode_json($encoded);
die "Invalid native policy identity" unless $p->{'domain_id'} =~ /^[0-9]{1,30}$/ &&
    $p->{'domain'} =~ /^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/ &&
    $p->{'owner'} =~ /^[A-Za-z_][A-Za-z0-9_-]{0,31}$/ &&
    JSON::PP::is_bool($p->{'enabled'});
$main::no_acl_check++;
$ENV{'WEBMIN_CONFIG'}='/etc/webmin'; $ENV{'WEBMIN_VAR'}='/var/webmin';
$0='/usr/share/webmin/virtual-server/enable-domain.pl';
chdir('/usr/share/webmin/virtual-server') or die "Native module unavailable";
require './virtual-server-lib.pl';
$first_print=$second_print=$indent_print=$outdent_print=sub {};
&lock_domain($p->{'domain_id'});
my $d=&get_domain($p->{'domain_id'}, undef, 1);
die "Native component policy owner changed" unless $d && $d->{'dom'} eq $p->{'domain'} &&
    $d->{'user'} eq $p->{'owner'} && !$d->{'parent'} && !$d->{'alias'} &&
    $d->{'uid'} eq $p->{'uid'} && $d->{'gid'} eq $p->{'gid'} &&
    $d->{'home'} eq '/home/'.$p->{'owner'};
my $error;
if ($p->{'enabled'}) {
    # Initial held restoration may include mysql in disabled. Its independent
    # component SQL journal owns suspension; no native password callback runs.
    my @disabled=grep { $_ ne 'mysql' } split(/,/, $d->{'disabled'} || '');
    if (join(',', @disabled) ne ($d->{'disabled'} || '')) {
        $d->{'disabled'}=join(',', @disabled);
        &save_domain($d);
    }
    $error=&enable_virtual_server($d) if @disabled;
} elsif (my %listed = map { $_ => 1 } split(/,/, $d->{'disabled'} || '')) {
    # The record already says disabled: an enable stopped after enable_unix reopened the owner's login, before it
    # saved the record, or an earlier containment stopped partway. Disable the owner again only while its login is
    # open (on a locked owner disable_unix would save the lock string as the password to restore), and any of web or
    # ssl the record does not list: disable_virtual_server would disable web a second time, and it rewrites the list
    # from what it disabled.
    &require_useradmin();
    my ($owner) = grep { $_->{'user'} eq $d->{'user'} } &foreign_call($usermodule, 'list_users');
    die "Native component policy owner missing" unless $owner;
    my $open = ($owner->{'pass'} // '') !~ /^[!*]/;
    # An owner already locked counts as disabled, listed or not: it is never disabled again.
    $listed{'unix'} = 1 if $d->{'unix'} && !$open;
    foreach my $feature (qw(unix web ssl)) {
        next unless $d->{$feature} && ($feature eq 'unix' ? $open : &feature_serving($d, $feature));
        my ($ok, $changed) = &try_function($feature, "disable_$feature", $d);
        die "Native component policy could not disable $feature" unless $ok && $changed;
        $listed{$feature} = 1;
    }
    $d->{'disabled'} = join(',', sort keys %listed);
    &lock_domain($p->{'domain_id'});
    &save_domain($d) or die "Native component policy could not save the disabled record";
} else {
    $error=&disable_virtual_server($d, 'manual', 'Current component hosting policy', ['unix','web','ssl']);
}
die "Native component policy callback failed" if $error;
&unlock_domain($p->{'domain_id'});
&run_post_actions();
$d=&get_domain($p->{'domain_id'}, undef, 1);
die "Native component policy did not converge" if $p->{'enabled'} ? $d->{'disabled'} : !$d->{'disabled'};
print encode_json({'enabled'=>$p->{'enabled'}, 'domain_id'=>$p->{'domain_id'}});

# Whether a website feature's vhost serves now, judged as Virtualmin's own remove_disable_directives reads it: a
# disabled vhost carries an AliasMatch from every path to the disabled page, or a RedirectMatch from every path. The
# domain record's disabled list is not proof: an enable rewrites the vhosts before it saves the record.
sub feature_serving {
    my ($d, $feature) = @_;
    &require_apache();
    my $port = $feature eq 'ssl' ? ($d->{'web_sslport'} || 443) : ($d->{'web_port'} || 80);
    my ($virt, $vconf) = &get_apache_virtual($d->{'dom'}, $port);
    return 0 unless $virt;
    no warnings 'once';
    my %disabled_page = map { ("^/.*\$ $_" => 1) }
        grep { defined($_) && length($_) }
        ($virtual_server::disabled_website, &disabled_website_html($d, 0), &disabled_website_html($d, 1));
    return 0 if grep { $disabled_page{$_} } &apache::find_directive('AliasMatch', $vconf);
    return 0 if grep { substr($_, 0, 5) eq '^/.*$' } &apache::find_directive('RedirectMatch', $vconf);
    return 1;
}
