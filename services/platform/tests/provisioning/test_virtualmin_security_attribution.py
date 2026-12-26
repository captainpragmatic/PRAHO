"""Platform's side of /etc drift attribution (#777, ADR-0077).

The inspection play returns one bounded marker. Platform re-validates it, stores it beside the review, outside the
evidence digest, and shows it on the Security page. The clean boundary comes only from a stable observation whose
tenant baseline had no findings.
"""

from __future__ import annotations

import base64
import json
import sys
import tempfile
from copy import deepcopy
from pathlib import Path
from typing import Any
from unittest.mock import patch

from django.db import connection
from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import reverse

from apps.common.types import Ok
from apps.infrastructure.ansible_service import AnsibleResult, AnsibleService
from apps.infrastructure.models import CloudProvider, NodeDeployment, NodeRegion, NodeSize, PanelType
from apps.provisioning.attestation_fixtures import attest_verified_destination
from apps.provisioning.virtualmin_models import VirtualminServer
from apps.provisioning.virtualmin_security import connection_identity, record_inspection
from apps.provisioning.virtualmin_security_attribution import clean_boundary, parse_attribution
from apps.provisioning.virtualmin_security_models import NodeSecurityReview
from apps.provisioning.virtualmin_security_tasks import (
    INSPECTION_TIMEOUT_SECONDS,
    attribution_request,
    collect_inspection,
    review_node_security,
)
from apps.users.models import User
from tests.provisioning.test_etckeeper_explain import PROGRAM, Node, _run
from tests.provisioning.test_node_security_policy import ADMIN_NETWORKS, OPERATOR_KEY, node_policy_evidence

START = "b" * 40
CLEAN = "a" * 40
VALID: dict[str, Any] = {
    "schema": 1,
    "absent": False,
    "head_start": START,
    "head_end": START,
    "stable": True,
    "boundary": {"kind": "review", "head": CLEAN, "at": "2026-12-20T10:00:00Z", "approximate": False},
    "files": [
        {
            "path": "apache2/conf-available/praho-home-symlinks.conf",
            "account": None,
            "uncommitted": False,
            "commits": [
                {"sha": "0123456789ab", "at": "2026-12-21T09:00:00Z", "subject": "praho: virtualmin_harden.yml r2"}
            ],
        },
        {"path": "php/8.5/fpm/pool.d/12.conf", "account": "12", "uncommitted": True, "commits": []},
    ],
    "omitted": 0,
    "touched_total": 2,
    "truncated": False,
}


def marker(value: object) -> str:
    encoded = base64.b64encode(json.dumps(value).encode()).decode()
    return f'ok: [node] => {{\n    "msg": "PRAHO_ETC_ATTRIBUTION={encoded}"\n}}\n'


def tenant_row(*, drift: list[str] | None = None, failing: tuple[str, ...] = ()) -> str:
    controls = dict.fromkeys(
        (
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
        ),
        "pass",
    )
    controls.update(dict.fromkeys(failing, "fail"))
    report = {"schema": 1, "controls": controls, "accounts": {"checked": 2, "drift": drift or [], "dirty": 0, "failed": 0}}
    return "PRAHO_TENANT_V1 " + json.dumps(report, sort_keys=True, separators=(",", ":"))


def changed(path: str, value: object) -> dict[str, Any]:
    """VALID with one value replaced, addressed by a dotted path (list indexes as digits)."""
    copy = deepcopy(VALID)
    *parents, last = path.split(".")
    target: Any = copy
    for part in parents:
        target = target[int(part)] if part.isdigit() else target[part]
    if value is KeyError:
        del target[last]
    elif isinstance(target, list):
        target[int(last)] = value
    else:
        target[last] = value
    return copy


class AttributionParserTests(SimpleTestCase):
    def test_a_valid_marker_is_returned_as_it_was_reported(self) -> None:
        self.assertEqual(parse_attribution(marker(VALID)), VALID)

    def test_a_host_without_history_and_an_unreadable_history_are_kept_as_such(self) -> None:
        self.assertEqual(parse_attribution(marker({"schema": 1, "absent": True})), {"schema": 1, "absent": True})
        for error in ("timeout", "git unavailable", "unreadable"):
            with self.subTest(error=error):
                value = {"schema": 1, "absent": False, "error": error}
                self.assertEqual(parse_attribution(marker(value)), value)

    def test_the_node_programs_real_output_parses(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            node = Node(Path(directory))
            node.write("apache2/conf-available/praho-home-symlinks.conf", "guard\n")
            clean = node.commit("praho: virtualmin_harden.yml run1")
            node.write("apache2/conf-available/praho-home-symlinks.conf", "guard\n# edit\n")
            node.commit('committing changes in /etc made by "apt-get install x"')
            node.write("passwd", "x\n")
            completed = _run(
                [sys.executable, str(PROGRAM), "explain", "--since-head", clean, "--expect-head", node.head()],
                env=node.env,
            )
        reported = json.loads(completed.stdout)
        self.assertEqual(parse_attribution(marker(reported)), reported)
        self.assertTrue(reported["stable"])

    def test_anything_malformed_or_out_of_bounds_is_dropped_whole(self) -> None:
        cases: dict[str, object] = {
            "not a dict": [VALID],
            "schema 2": changed("schema", 2),
            "schema as a boolean": changed("schema", True),
            "an unknown key": {**VALID, "extra": 1},
            "a missing key": changed("truncated", KeyError),
            "stable with moved heads": changed("head_end", "c" * 40),
            "a short head": changed("head_start", "abc"),
            "an unknown boundary": changed("boundary.kind", "elsewhere"),
            "a boundary head that is not a commit": changed("boundary.head", "HEAD"),
            "a malformed time": changed("boundary.at", "yesterday"),
            "eleven files": changed("files", [VALID["files"][1]] * 11),
            "a non-ASCII path": changed("files.0.path", "caf\u00e9.conf"),
            "a control character in a path": changed("files.0.path", "a\nb.conf"),
            "an absolute path": changed("files.0.path", "/etc/passwd"),
            "an overlong path": changed("files.0.path", "p" * 161),
            "a non-numeric account": changed("files.1.account", "12a"),
            "four commits": changed("files.0.commits", VALID["files"][0]["commits"] * 4),
            "an overlong subject": changed("files.0.commits.0.subject", "s" * 101),
            "a control character in a subject": changed("files.0.commits.0.subject", "bell\a"),
            "a commit id that is not hex": changed("files.0.commits.0.sha", "zzzzzzzzzzzz"),
            "a negative count": changed("omitted", -1),
            "more touched files than listed and omitted": changed("touched_total", 5),
            "fewer touched files than listed": changed("touched_total", 1),
            "a count as a boolean": changed("omitted", True),
            "an unknown error": {"schema": 1, "absent": False, "error": "disk on fire"},
            "a list as an error": {"schema": 1, "absent": False, "error": ["timeout"]},
            "an object as an error": {"schema": 1, "absent": False, "error": {"timeout": 1}},
            "a list as a boundary kind": changed("boundary.kind", ["review"]),
            "an object as a boundary kind": changed("boundary.kind", {"review": 1}),
            "the metadata file": changed("files.0.path", ".etckeeper"),
            "an unredacted apt command line": changed(
                "files.0.commits.0.subject", 'committing changes in /etc made by "apt-get install x"'
            ),
            "absent with a listing": {**VALID, "absent": True},
        }
        for label, value in cases.items():
            with self.subTest(label):
                self.assertEqual(parse_attribution(marker(value)), {})

    def test_the_redacted_apt_subject_is_kept(self) -> None:
        redacted = changed("files.0.commits.0.subject", 'committing changes in /etc made by "..."')
        self.assertEqual(parse_attribution(marker(redacted)), redacted)

    def test_an_answer_over_the_nodes_8_kib_bound_is_dropped_even_inside_the_marker_bound(self) -> None:
        padded = json.dumps(VALID) + " " * 8192
        encoded = base64.b64encode(padded.encode()).decode()
        self.assertLess(len(encoded), 16384)
        self.assertEqual(parse_attribution(f"PRAHO_ETC_ATTRIBUTION={encoded}"), {})

    def test_a_missing_repeated_or_undecodable_marker_is_dropped(self) -> None:
        for stdout in (
            "",
            "PRAHO_SECURITY_INSPECTION=e30=",
            marker(VALID) + marker(VALID),
            "PRAHO_ETC_ATTRIBUTION=%%%",
            "PRAHO_ETC_ATTRIBUTION=" + base64.b64encode(b"not json").decode(),
            "PRAHO_ETC_ATTRIBUTION=" + "A" * 20000,
        ):
            with self.subTest(stdout=stdout[:40]):
                self.assertEqual(parse_attribution(stdout), {})


@override_settings(DISABLE_AUDIT_SIGNALS=True)
class CleanBoundaryTests(TestCase):
    """A review is a clean boundary only if its observation is stable and would pass the full policy verification."""

    def setUp(self) -> None:
        self.server = VirtualminServer.objects.create(hostname="attribution.example.test", api_username="praho-api")
        self.enterContext(
            patch("apps.infrastructure.ansible_service.node_admin_allowed_cidrs", return_value=ADMIN_NETWORKS)
        )
        self.enterContext(patch.object(AnsibleService, "operator_public_keys", return_value=(OPERATOR_KEY,)))
        self.evidence = {**node_policy_evidence(), "identity": connection_identity(self.server)}

    def observe(self, head: str, *, stable: bool = True, **changes: object) -> None:
        evidence = {**self.evidence, **changes}
        attribution = {**VALID, "head_start": head, "head_end": head if stable else "f" * 40, "stable": stable}
        record_inspection(self.server, evidence, attribution)

    def services_with(self, row: str) -> list[str]:
        return [*(line for line in self.evidence["services"] if not line.startswith("PRAHO_TENANT_V1 ")), row]

    def test_the_newest_stable_observation_that_would_verify_is_the_boundary(self) -> None:
        self.assertEqual(clean_boundary(self.server), "")
        self.observe("1" * 40)
        self.observe("2" * 40)
        self.assertEqual(clean_boundary(self.server), "2" * 40)

    def test_hardening_drift_tenant_drift_instability_or_no_attribution_never_make_a_boundary(self) -> None:
        self.observe("1" * 40)
        self.observe("2" * 40, stable=False)
        # Hardening drift with a clean tenant baseline: a public listener the policy does not allow.
        self.observe("3" * 40, listeners=[*self.evidence["listeners"], "tcp LISTEN 0 128 0.0.0.0:25 0.0.0.0:*"])
        self.observe("4" * 40, services=self.services_with(tenant_row(drift=["12:php_pool"])))
        self.observe("5" * 40, services=self.services_with(tenant_row(failing=("cgi",))))
        record_inspection(self.server, self.evidence)
        self.assertEqual(clean_boundary(self.server), "1" * 40)

    def test_a_drifted_inspection_never_hides_its_own_drift_from_the_next_one(self) -> None:
        drifted = {"listeners": [*self.evidence["listeners"], "tcp LISTEN 0 128 0.0.0.0:25 0.0.0.0:*"]}
        self.observe("1" * 40, **drifted)
        self.observe("2" * 40, **drifted)
        self.assertEqual(clean_boundary(self.server), "")

    def test_the_boundary_never_depends_on_the_verification_pointer(self) -> None:
        # A later hardening run is the node's own business: the explainer measures from the newer completed run.
        # Platform keeps the observation, whatever happens to the server's verification pointer.
        self.observe("1" * 40)
        attest_verified_destination(self.server, self.evidence)
        self.assertEqual(clean_boundary(self.server), "1" * 40)
        VirtualminServer.objects.filter(pk=self.server.pk).update(verified_security_review=None)
        self.assertEqual(clean_boundary(self.server), "1" * 40)

    def test_only_a_boundary_recorded_under_the_current_tenant_profile_counts(self) -> None:
        self.observe("1" * 40)
        # A row recorded under another profile, however it got its head, never counts.
        NodeSecurityReview.objects.create(
            server=self.server,
            server_uuid=self.server.pk,
            policy_version="virtualmin-web-only-v2",
            identity=connection_identity(self.server),
            digest="d" * 64,
            evidence=self.evidence,
            etc_clean_head="9" * 40,
        )
        self.assertEqual(clean_boundary(self.server), "1" * 40)
        # Moving the node to another profile retires what was proved under the old one.
        VirtualminServer.objects.filter(pk=self.server.pk).update(security_policy_version="virtualmin-web-only-v2")
        self.server.refresh_from_db()
        self.assertEqual(clean_boundary(self.server), "")

    def test_a_base_profile_observation_is_never_the_boundary(self) -> None:
        base = VirtualminServer.objects.create(
            hostname="base.example.test", api_username="praho-api", security_policy_version="virtualmin-web-only-v2"
        )
        evidence = {**node_policy_evidence(tenant=False), "identity": connection_identity(base)}
        record_inspection(base, evidence, {**VALID})
        self.assertEqual(clean_boundary(base), "")

    def test_without_the_operator_keys_nothing_can_be_proved_clean(self) -> None:
        with patch.object(AnsibleService, "operator_public_keys", side_effect=OSError("missing")):
            self.observe("1" * 40)
        self.assertEqual(clean_boundary(self.server), "")

    def test_an_unexpected_error_judging_an_observation_still_stores_the_review_without_a_boundary(self) -> None:
        with (
            patch("apps.provisioning.virtualmin_security_policy.verify_evidence", side_effect=RecursionError("deep")),
            self.assertLogs("apps.provisioning.virtualmin_security_attribution", "ERROR") as logged,
        ):
            self.observe("1" * 40)
        review = NodeSecurityReview.objects.get(server=self.server)
        self.assertEqual(review.etc_attribution["head_start"], "1" * 40)
        self.assertEqual(review.etc_clean_head, "")
        self.assertIn("🔥", logged.output[0])

    def test_a_database_error_judging_an_observation_still_stores_the_review_without_a_boundary(self) -> None:
        def unreadable_keys() -> tuple[str, ...]:
            # Only the clean check reads the operator keys: the failing query runs inside it.
            with connection.cursor() as cursor:
                cursor.execute("SELECT 1 FROM praho_attribution_missing_table")
            return ()

        with (
            patch.object(AnsibleService, "operator_public_keys", side_effect=unreadable_keys),
            self.assertLogs("apps.provisioning.virtualmin_security_attribution", "ERROR"),
        ):
            self.observe("1" * 40)
        review = NodeSecurityReview.objects.get(server=self.server)
        self.assertEqual(review.etc_clean_head, "")

    def test_the_boundary_survives_any_number_of_later_ineligible_observations(self) -> None:
        self.observe("1" * 40)
        for index in range(25):
            self.observe(f"{index:040x}", services=self.services_with(tenant_row(drift=["12:php_pool"])))
        self.assertEqual(clean_boundary(self.server), "1" * 40)

    def test_another_nodes_observation_is_never_the_boundary(self) -> None:
        other = VirtualminServer.objects.create(hostname="other.example.test", api_username="praho-api")
        record_inspection(other, {**self.evidence, "identity": connection_identity(other)}, {**VALID})
        self.assertEqual(clean_boundary(self.server), "")

    def test_attribution_is_stored_beside_the_evidence_and_never_changes_its_digest(self) -> None:
        plain = record_inspection(self.server, self.evidence)
        attributed = record_inspection(self.server, self.evidence, VALID)
        self.assertEqual(plain.etc_attribution, {})
        self.assertEqual(attributed.etc_attribution, VALID)
        self.assertEqual(attributed.digest, plain.digest)
        self.assertEqual(attributed.evidence, plain.evidence)


def managed(server: VirtualminServer) -> NodeDeployment:
    provider = CloudProvider.objects.create(
        name="Attribution provider", provider_type="hetzner", code="att", credential_identifier="attribution-test"
    )
    region = NodeRegion.objects.create(
        provider=provider,
        name="Attribution region",
        provider_region_id="fsn1",
        normalized_code="fsn1",
        country_code="de",
        city="Falkenstein",
    )
    size = NodeSize.objects.create(
        provider=provider,
        name="Attribution small",
        display_name="Small",
        provider_type_id="cpx21",
        vcpus=2,
        memory_gb=4,
        disk_gb=40,
        hourly_cost_eur="0.01",
        monthly_cost_eur="5.00",
    )
    panel = PanelType.objects.create(
        name="Attribution Virtualmin", panel_type="virtualmin", ansible_playbook="virtualmin.yml"
    )
    return NodeDeployment.objects.create(
        provider=provider,
        node_size=size,
        region=region,
        panel_type=panel,
        hostname="prd-sha-att-de-fsn1-001",
        node_number=1,
        ipv4_address="203.0.113.7",
        virtualmin_server=server,
    )


@override_settings(DISABLE_AUDIT_SIGNALS=True)
class AttributionCollectionTests(TestCase):
    def setUp(self) -> None:
        self.server = VirtualminServer.objects.create(hostname="collect.example.test", api_username="root")
        self.evidence = {
            "schema": 1,
            "identity": connection_identity(self.server),
            "versions": {"webmin": "2.680", "virtualmin": "8.3.0"},
            "listeners": ["tcp 0.0.0.0:443"],
            "principals": [{"name": "root", "access": "all"}],
            "services": ["apache2"],
            "firewall": ["allow tcp 443"],
            "proposed_changes": [],
        }
        self.operator = User.objects.create_superuser(email="attribution@example.test", password="test-password")

    def collect(self, stdout_extra: str, request: dict[str, object] | None, **options: Any) -> tuple[Any, Any]:
        encoded = base64.b64encode(json.dumps(self.evidence).encode()).decode()
        stdout = f"PRAHO_SECURITY_INSPECTION={encoded}\n{stdout_extra}"
        response = AnsibleResult(True, "virtualmin_security_read.yml", stdout, "", 0)
        with (
            patch("apps.provisioning.virtualmin_security_tasks.AnsibleService") as transport,
            patch("apps.provisioning.virtualmin_security_tasks.node_admin_allowed_cidrs", return_value=["192.0.2.1/32"]),
            patch("apps.provisioning.virtualmin_security_tasks.attribution_request", return_value=request) as asked,
        ):
            transport.return_value.run_server_playbook.return_value = Ok(response)
            evidence = collect_inspection(self.server, **options)
        return transport.return_value.run_server_playbook.call_args, (evidence, asked)

    def test_a_managed_node_is_asked_for_attribution_with_its_clean_boundary(self) -> None:
        self.assertIsNone(attribution_request(self.server))
        managed(self.server)
        self.server.refresh_from_db()
        self.assertEqual(attribution_request(self.server), {"security_attribution": True, "security_attribution_since": ""})
        with patch("apps.provisioning.virtualmin_security_tasks.clean_boundary", return_value=CLEAN):
            self.assertEqual(attribution_request(self.server)["security_attribution_since"], CLEAN)
        # Only a full commit id reaches the node's command line.
        with patch("apps.provisioning.virtualmin_security_tasks.clean_boundary", return_value="$(reboot)"):
            self.assertEqual(attribution_request(self.server)["security_attribution_since"], "")

    def test_a_requested_attribution_is_parsed_into_the_callers_dictionary_with_its_own_time(self) -> None:
        request = {"security_attribution": True, "security_attribution_since": CLEAN}
        attribution: dict[str, object] = {}
        call, (evidence, _asked) = self.collect(marker(VALID), request, attribution=attribution)
        self.assertEqual(attribution, VALID)
        self.assertEqual(evidence["identity"], self.evidence["identity"])
        self.assertEqual(call.args[2]["security_attribution"], True)
        self.assertEqual(call.args[2]["security_attribution_since"], CLEAN)
        self.assertEqual(call.kwargs["timeout_seconds"], INSPECTION_TIMEOUT_SECONDS + 30)

    def test_a_bad_marker_loses_the_attribution_never_the_inspection(self) -> None:
        request = {"security_attribution": True, "security_attribution_since": ""}
        for stdout in (
            "PRAHO_ETC_ATTRIBUTION=%%%",
            marker({"schema": 1, "absent": False, "error": ["timeout"]}),
            marker(changed("boundary.kind", {"review": 1})),
        ):
            with self.subTest(stdout=stdout[:40]):
                attribution: dict[str, object] = {}
                _call, (evidence, _asked) = self.collect(stdout, request, attribution=attribution)
                self.assertEqual(attribution, {})
                self.assertEqual(evidence["services"], ["apache2"])

    def test_an_imported_node_or_an_unrequested_inspection_runs_exactly_as_before(self) -> None:
        for options, request in (({"attribution": {}}, None), ({}, {"security_attribution": True})):
            with self.subTest(options=options):
                call, (_evidence, asked) = self.collect(marker(VALID), request, **options)
                self.assertNotIn("security_attribution", call.args[2])
                self.assertEqual(call.kwargs["timeout_seconds"], INSPECTION_TIMEOUT_SECONDS)
                self.assertEqual(asked.call_count, 1 if options else 0)
                if options:
                    self.assertEqual(options["attribution"], {})

    def test_only_an_inspection_asks_for_and_stores_attribution(self) -> None:
        asked: list[bool] = []

        def inspect(server: VirtualminServer, *, attribution: dict[str, object] | None = None) -> dict[str, object]:
            asked.append(attribution is not None)
            if attribution is not None:
                attribution.update(VALID)
            return dict(self.evidence)

        with patch("apps.provisioning.virtualmin_security_tasks.collect_inspection", side_effect=inspect):
            inspected = review_node_security(str(self.server.pk), str(self.operator.pk), "inspect")
            review_node_security(
                str(self.server.pk), str(self.operator.pk), "acknowledge", inspected["review_id"], "Keep it"
            )
        self.server.refresh_from_db()
        self.assertEqual(asked, [True, False])
        self.assertEqual(self.server.current_security_review.etc_attribution, VALID)


@override_settings(DISABLE_AUDIT_SIGNALS=True)
class AttributionPageTests(TestCase):
    def setUp(self) -> None:
        self.server = VirtualminServer.objects.create(hostname="page.example.test", api_username="root")
        self.operator = User.objects.create_superuser(email="page@example.test", password="test-password")
        self.url = reverse("provisioning:node_security", args=[self.server.pk])
        self.evidence = {
            "schema": 1,
            "identity": connection_identity(self.server),
            "versions": {"webmin": "2.680", "virtualmin": "8.3.0"},
            "listeners": ["tcp 0.0.0.0:443"],
            "principals": [{"name": "root", "access": "all"}],
            "services": ["apache2"],
            "firewall": ["allow tcp 443"],
            "proposed_changes": [],
        }
        self.client.force_login(self.operator)

    def page(self, attribution: dict[str, object] | None) -> str:
        record_inspection(self.server, self.evidence, attribution)
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        return response.content.decode()

    def test_the_files_and_the_commits_that_touched_them_are_listed(self) -> None:
        content = self.page(VALID)
        self.assertIn("Configuration changes since the last clean observation", content)
        self.assertIn("apache2/conf-available/praho-home-symlinks.conf", content)
        self.assertIn("praho: virtualmin_harden.yml r2", content)
        self.assertIn("changed, not yet committed", content)
        self.assertIn(CLEAN[:12], content)

    def test_subjects_and_paths_are_escaped(self) -> None:
        hostile = changed("files.0.commits.0.subject", "<script>alert(1)</script>")
        hostile["files"][0]["path"] = "<b>x</b>.conf"
        self.assertEqual(parse_attribution(marker(hostile)), hostile)
        content = self.page(hostile)
        self.assertNotIn("<script>alert(1)</script>", content)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", content)
        self.assertNotIn("<b>x</b>.conf", content)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;.conf", content)

    def test_each_boundary_and_state_is_said_plainly(self) -> None:
        journal = changed("boundary", {"kind": "journal", "head": CLEAN, "at": "2026-12-20T10:00:00Z", "approximate": True})
        cases = {
            "approximate": journal,
            "No clean observation to compare with": changed(
                "boundary", {"kind": "none", "head": None, "at": None, "approximate": True}
            ),
            "moved during this inspection": changed("stable", False) | {"head_end": "c" * 40},
            "keeps no /etc history": {"schema": 1, "absent": True},
            "The /etc history could not be read.": {"schema": 1, "absent": False, "error": "unreadable"},
            "stopped early, so older changes may be missing": changed("truncated", True),
            "No /etc history was recorded": None,
            "3 more files": changed("omitted", 3),
        }
        for expected, attribution in cases.items():
            with self.subTest(expected=expected):
                self.assertIn(expected, self.page(attribution))

    def test_a_file_no_single_commit_shows_is_said_to_have_changed_since_the_boundary(self) -> None:
        merged = changed("files", [{"path": "added.conf", "account": None, "uncommitted": False, "commits": []}])
        content = self.page(merged | {"touched_total": 1})
        self.assertIn("added.conf", content)
        self.assertIn("changed since the boundary", content)
        # A cut-short scan may not have read the commit that made it: never claim that no commit shows it.
        self.assertNotIn("no single commit", content)

    def test_a_policy_verification_says_it_records_no_history(self) -> None:
        record_inspection(self.server, self.evidence, VALID)
        attest_verified_destination(self.server, self.evidence)
        content = self.client.get(self.url).content.decode()
        self.assertIn("This review is a policy verification, which records no /etc history.", content)
        self.assertNotIn("No /etc history was recorded with this inspection.", content)
        # An inspection would withdraw the verification: the page never suggests one for the history.
        self.assertNotIn("Inspect the node to see", content)

    def test_omitted_files_are_never_reported_as_no_change(self) -> None:
        content = self.page(changed("files", []) | {"omitted": 2})
        self.assertNotIn("No /etc file changed.", content)
        self.assertIn("No changed file name can be listed.", content)
        self.assertIn("2 more files are not listed.", content)

    def test_without_a_boundary_a_cut_short_scan_is_expected_and_not_flagged(self) -> None:
        unbounded = changed("boundary", {"kind": "none", "head": None, "at": None, "approximate": True})
        self.assertNotIn("stopped early", self.page(unbounded | {"truncated": True}))

    def test_the_section_is_translated_into_romanian(self) -> None:
        # A logged-in operator's language comes from the session, as tests/ui/test_romanian_plurals.py sets it.
        session = self.client.session
        session["_language"] = "ro"
        session.save()
        content = self.page(changed("omitted", 3))
        self.assertIn("Modificări de configurare de la ultima observație fără derivă", content)
        self.assertIn("De la ultima observație fără derivă: commit " + CLEAN[:12], content)
        self.assertIn("modificat, încă neînregistrat", content)
        self.assertIn("3 fișiere în plus nu sunt listate.", content)
