"""New nodes select the tenant isolation profile, and legacy destination admission is withdrawn (ADR-0078).

Existing selections are left as they are. Moving a node to the tenant profile changes its connection identity, which
in-flight cutovers, component bridges and hosting-policy executions are bound to. That move stays the explicit,
audited operator step (select_security_profile), as a CrowdSec selection already is. The selector refuses only while
a hardening attempt is unresolved, so the operator reconciles the node's other operations first (runbook).
"""

from django.db import migrations, models

from apps.common.db_triggers import restore_sqlite_context_immutability_trigger


def restore_server_guard(apps, schema_editor):  # type: ignore[no-untyped-def]
    # SQLite rebuilds this table for AlterField/RemoveField and drops migration-owned triggers;
    # PostgreSQL keeps them through ordinary ALTER TABLE.
    model = apps.get_model("provisioning", "VirtualminServer")
    restore_sqlite_context_immutability_trigger(
        schema_editor,
        table=model._meta.db_table,
        column=model._meta.pk.column,
        name="secret_ctx_provisioning_virtualminserver",
    )


class Migration(migrations.Migration):
    dependencies = [
        ("provisioning", "0047_staged_archive_cleanup"),
    ]

    operations = [
        migrations.RunPython(migrations.RunPython.noop, restore_server_guard),
        migrations.AlterField(
            model_name="virtualminserver",
            name="security_policy_version",
            field=models.CharField(default="virtualmin-web-only-v3", editable=False, max_length=40),
        ),
        migrations.RemoveField(
            model_name="virtualminserver",
            name="legacy_security_admission",
        ),
        migrations.RunPython(restore_server_guard, migrations.RunPython.noop),
    ]
