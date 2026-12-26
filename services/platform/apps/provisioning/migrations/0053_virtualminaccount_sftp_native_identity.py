"""The recorded SFTP owner and its generation (#787, ADR-0073)."""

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
        ("provisioning", "0052_sftp_allowlist"),
    ]

    operations = [
        migrations.RunPython(migrations.RunPython.noop, restore_account_guard),
        migrations.AddField(
            model_name="virtualminaccount",
            name="sftp_identity_generation",
            field=models.PositiveBigIntegerField(
                default=0,
                editable=False,
                help_text=(
                    "Advanced whenever the recorded SFTP owner is cleared or recorded: a tenant check records its "
                    "owner only if this has not moved since the check began (#787)"
                ),
            ),
        ),
        migrations.AddField(
            model_name="virtualminaccount",
            name="sftp_native_identity",
            field=models.JSONField(
                blank=True,
                default=dict,
                editable=False,
                help_text=(
                    "The native owner a passing tenant check on this node reported (#787): server, connection "
                    "identity, domain id, owner, uid and home. The SFTP allowlist binds to it; empty when no check "
                    "on the current node has passed"
                ),
            ),
        ),
        migrations.RunPython(restore_account_guard, migrations.RunPython.noop),
    ]
