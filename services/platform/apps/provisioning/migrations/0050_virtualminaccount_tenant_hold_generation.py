"""A revision for the tenant hold, so a pass never releases a newer refusal with the same reason (ADR-0078)."""

from django.db import migrations, models

from apps.common.db_triggers import restore_sqlite_context_immutability_trigger


def restore_account_guard(apps, schema_editor):  # type: ignore[no-untyped-def]
    # SQLite may rebuild this table for AddField and drop migration-owned triggers; PostgreSQL keeps them.
    account = apps.get_model("provisioning", "VirtualminAccount")
    restore_sqlite_context_immutability_trigger(
        schema_editor,
        table=account._meta.db_table,
        column=account._meta.pk.column,
        name="secret_ctx_provisioning_virtualminaccount",
    )


class Migration(migrations.Migration):
    dependencies = [
        ("provisioning", "0049_virtualminaccount_tenant_hold_reason"),
    ]

    operations = [
        migrations.RunPython(migrations.RunPython.noop, restore_account_guard),
        migrations.AddField(
            model_name="virtualminaccount",
            name="tenant_hold_generation",
            field=models.PositiveBigIntegerField(
                default=0,
                editable=False,
                help_text=(
                    "Advanced by every tenant refusal, even one with the same reason: a passing check releases only "
                    "the hold revision that was current when it began"
                ),
            ),
        ),
        migrations.RunPython(restore_account_guard, migrations.RunPython.noop),
    ]
