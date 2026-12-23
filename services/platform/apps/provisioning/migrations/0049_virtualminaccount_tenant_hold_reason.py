"""A dedicated tenant hold on the account, apart from its display status message (ADR-0078)."""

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
        ("provisioning", "0048_tenant_profile_default_and_no_legacy_admission"),
    ]

    operations = [
        migrations.RunPython(migrations.RunPython.noop, restore_account_guard),
        migrations.AddField(
            model_name="virtualminaccount",
            name="tenant_hold_reason",
            field=models.CharField(
                blank=True,
                default="",
                editable=False,
                help_text=(
                    "Why the node refused this account's tenant baseline (ADR-0078). Set only by the tenant gate and "
                    "cleared only by a passing check; while set, the account is enabled only after its node verifies "
                    "it while disabled"
                ),
                max_length=255,
            ),
        ),
        migrations.RunPython(restore_account_guard, migrations.RunPython.noop),
    ]
