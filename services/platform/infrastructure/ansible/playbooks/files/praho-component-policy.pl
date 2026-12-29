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
} else {
    &require_useradmin();
    my ($owner) = grep { $_->{'user'} eq $d->{'user'} } &foreign_call($usermodule, 'list_users');
    die "Native component policy owner missing" unless $owner;
    my $open = ($owner->{'pass'} // '') !~ /^[!*]/;
    my %listed = map { $_ => 1 } split(/,/, $d->{'disabled'} || '');
    # Each website feature judged live; a vhost that cannot be found is remembered, never counted as disabled.
    my (%serving, $unresolved);
    foreach my $feature (qw(web ssl)) {
        next unless $d->{$feature};
        my $live = eval { &feature_serving($d, $feature) };
        if ($@) { $unresolved = $@; next; }
        $serving{$feature} = $live;
    }
    if (!%listed && $open && !$unresolved && !grep { !$serving{$_} } keys %serving) {
        # Nothing disabled yet: Virtualmin's own disable, with its hooks and its reason recorded.
        $error=&disable_virtual_server($d, 'manual', 'Current component hosting policy', ['unix','web','ssl']);
    } else {
        # Something is already disabled (an enable that stopped after enable_unix reopened the owner, and possibly a
        # vhost, before it saved the record; or a containment that stopped partway), or a vhost cannot be found. The
        # owner's login is locked first, and that progress saved, whatever the vhosts say. Each feature is disabled
        # only while it serves: the owner only while its login is open (on a locked owner disable_unix would save the
        # lock string as the password to restore), web and ssl only while their vhost serves. disable_virtual_server
        # would disable a feature a second time and rewrite the list from what it disabled.
        # A feature whose disable fails is never listed; the others are still disabled, and the failure is reported
        # after their progress is saved and applied.
        my @failed;
        # A vhost that serves is not disabled, whatever the record lists: no save, the owner's checkpoint included,
        # names it until its disable succeeds.
        delete $listed{$_} for grep { $serving{$_} } keys %serving;
        if ($d->{'unix'}) {
            my $locked = !$open;
            if ($open) {
                my ($ok, $changed) = &try_function('unix', 'disable_unix', $d);
                $locked = $ok && $changed;
                unless ($locked) {
                    push @failed, "Native component policy could not disable unix";
                    # A stopped enable may have left it listed while the owner is open: the record never says so.
                    delete $listed{'unix'};
                }
            }
            if ($locked) {
                $listed{'unix'} = 1;
                $d->{'disabled'} = join(',', sort keys %listed);
                &lock_domain($p->{'domain_id'});
                &save_domain($d) or die "Native component policy could not save the disabled record";
            }
        }
        foreach my $feature (grep { exists($serving{$_}) } qw(web ssl)) {
            if ($serving{$feature}) {
                my ($ok, $changed) = &try_function($feature, "disable_$feature", $d);
                unless ($ok && $changed) {
                    push @failed, "Native component policy could not disable $feature";
                    delete $listed{$feature};
                    next;
                }
            }
            $listed{$feature} = 1;
        }
        $d->{'disabled'} = join(',', sort keys %listed);
        &lock_domain($p->{'domain_id'});
        &save_domain($d) or die "Native component policy could not save the disabled record";
        # A failed feature or a vhost that cannot be found fails the containment, after everything that could be
        # disabled is, and after the pending native actions (the Apache reload) have applied what was disabled.
        push @failed, $unresolved if $unresolved;
        if (@failed) {
            my $reason = join('; ', map { my $line = $_; chomp($line); $line } @failed);
            &unlock_domain($p->{'domain_id'});
            &run_post_actions() or die "Native component policy post-actions failed; $reason\n";
            die "$reason\n";
        }
    }
}
die "Native component policy callback failed" if $error;
&unlock_domain($p->{'domain_id'});
# The pending native actions (the Apache reload) are what make a disable or enable take effect: a failure fails the call.
&run_post_actions() or die "Native component policy post-actions failed";
$d=&get_domain($p->{'domain_id'}, undef, 1);
die "Native component policy did not converge" if $p->{'enabled'} ? $d->{'disabled'} : !$d->{'disabled'};
print encode_json({'enabled'=>$p->{'enabled'}, 'domain_id'=>$p->{'domain_id'}});

# Whether a website feature's vhost serves now, judged by the directives Virtualmin's create_disable_directives
# writes: an AliasMatch from every path to the disabled page, or a RedirectMatch from every path to the domain's
# disabled URL. The
# domain record's disabled list is not proof: an enable rewrites the vhosts before it saves the record.
sub feature_serving {
    my ($d, $feature) = @_;
    &require_apache();
    my $port = $feature eq 'ssl' ? ($d->{'web_sslport'} || 443) : ($d->{'web_port'} || 80);
    my ($virt, $vconf) = &get_apache_virtual($d->{'dom'}, $port);
    # A configured feature whose vhost cannot be found is not known to be disabled: never count it as such.
    die "Native component policy cannot find the $feature vhost" unless $virt;
    no warnings 'once';
    my %disabled_page = map { ("^/.*\$ $_" => 1) }
        grep { defined($_) && length($_) }
        ($virtual_server::disabled_website, &disabled_website_html($d, 0), &disabled_website_html($d, 1));
    return 0 if grep { $disabled_page{$_} } &apache::find_directive('AliasMatch', $vconf);
    # The redirect form counts only when it goes to the domain's own disabled URL, as create_disable_directives
    # writes it from the template: a customer's own site-wide redirect is serving, and is disabled for real.
    my $template = &get_template($d->{'template'});
    my $url = $template && ($template->{'disabled_url'} // 'none') ne 'none'
        ? &substitute_domain_template($template->{'disabled_url'}, $d) : undef;
    return 0 if defined($url) && grep { $_ eq "^/.*\$ $url" } &apache::find_directive('RedirectMatch', $vconf);
    return 1;
}
