"""New nodes select the tenant isolation profile, and legacy destination admission is withdrawn (ADR-0078).

Existing selections move to the tenant profile of the same family. A proof keeps the policy version it was taken
under, so it no longer matches the selection: each node is hardened and inspected again before it is a destination.
No proof is relabelled.
"""

from django.db import migrations, models

from apps.common.db_triggers import restore_sqlite_context_immutability_trigger

TENANT_SUCCESSORS = {
    "virtualmin-web-only-v2": "virtualmin-web-only-v3",
    "virtualmin-web-only-v2+crowdsec-v1": "virtualmin-web-only-v3+crowdsec-v1",
}


def select_tenant_profiles(apps, schema_editor):  # type: ignore[no-untyped-def]
    server = apps.get_model("provisioning", "VirtualminServer")
    for previous, successor in TENANT_SUCCESSORS.items():
        server.objects.filter(security_policy_version=previous).update(security_policy_version=successor)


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
        migrations.RunPython(select_tenant_profiles, migrations.RunPython.noop),
        migrations.RemoveField(
            model_name="virtualminserver",
            name="legacy_security_admission",
        ),
        migrations.RunPython(restore_server_guard, migrations.RunPython.noop),
    ]
