"""The SFTP grant version and the revoked-for-transfer marker (#787, ADR-0073, plan D-6)."""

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
        ("provisioning", "0055_sftp_node_state_applied_accounts"),
    ]

    operations = [
        migrations.RunPython(migrations.RunPython.noop, restore_account_guard),
        migrations.AddField(
            model_name="virtualminaccount",
            name="sftp_grant_version",
            field=models.PositiveBigIntegerField(
                default=0,
                editable=False,
                help_text=(
                    "Advanced by every add, extension and removal of an SFTP network, under the account lock: a "
                    "transfer marker counts only while this has not moved since it was published (#787)"
                ),
            ),
        ),
        migrations.AddField(
            model_name="virtualminaccount",
            name="sftp_transfer_fence",
            field=models.JSONField(
                blank=True,
                default=dict,
                editable=False,
                help_text=(
                    "Staff confirmed the node took the account off its SFTP list and ended its sessions (#787): "
                    "the grant version, server, node identity and owner generation it held. An ownership transfer "
                    "needs it current"
                ),
            ),
        ),
        migrations.RunPython(restore_account_guard, migrations.RunPython.noop),
    ]
