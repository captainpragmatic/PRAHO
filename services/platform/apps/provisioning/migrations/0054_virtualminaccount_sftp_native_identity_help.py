"""The recorded SFTP owner binds to the node's machine identity, not its connection identity (#787): help text only."""

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("provisioning", "0053_virtualminaccount_sftp_native_identity"),
    ]

    operations = [
        migrations.AlterField(
            model_name="virtualminaccount",
            name="sftp_native_identity",
            field=models.JSONField(
                blank=True,
                default=dict,
                editable=False,
                help_text=(
                    "The native owner a passing tenant check on this node reported (#787): server, node "
                    "identity, domain id, owner, uid and home. The SFTP allowlist binds to it; empty when no check "
                    "on the current node has passed"
                ),
            ),
        ),
    ]
