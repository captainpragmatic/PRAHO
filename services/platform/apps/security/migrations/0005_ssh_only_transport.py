"""The local transport is gone: every source, retired ones included, must already be SSH."""

from __future__ import annotations

from typing import TYPE_CHECKING

from django.db import migrations, models

if TYPE_CHECKING:
    from django.db.backends.base.schema import BaseDatabaseSchemaEditor
    from django.db.migrations.state import StateApps


def refuse_local_sources(apps: StateApps, schema_editor: BaseDatabaseSchemaEditor) -> None:
    source = apps.get_model("security", "SecuritySource")
    remaining = source.objects.using(schema_editor.connection.alias).filter(transport="local").count()
    if remaining:
        raise RuntimeError(
            f"{remaining} CrowdSec source(s), retired ones included, still use the removed local transport. "
            "Nothing was changed. Follow docs/security/crowdsec-operations.md (staging loopback) before "
            "migrating; this migration never rewrites source history."
        )


class Migration(migrations.Migration):
    dependencies = [("security", "0004_customer_ip_erasure_guard")]

    operations = [
        migrations.RunPython(refuse_local_sources, migrations.RunPython.noop),
        migrations.RemoveConstraint(model_name="securitysource", name="security_source_transport"),
        migrations.AlterField(
            model_name="securitysource",
            name="transport",
            field=models.CharField(choices=[("ssh", "SSH")], max_length=5),
        ),
        migrations.AddConstraint(
            model_name="securitysource",
            constraint=models.CheckConstraint(condition=models.Q(transport="ssh"), name="security_source_transport"),
        ),
    ]
