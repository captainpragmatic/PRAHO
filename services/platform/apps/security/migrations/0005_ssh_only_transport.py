"""The local transport is gone: live sources must already be SSH; retired local sources stay as history."""

from __future__ import annotations

from typing import TYPE_CHECKING

from django.db import migrations, models

if TYPE_CHECKING:
    from django.db.backends.base.schema import BaseDatabaseSchemaEditor
    from django.db.migrations.state import StateApps


def refuse_local_sources(apps: StateApps, schema_editor: BaseDatabaseSchemaEditor) -> None:
    source = apps.get_model("security", "SecuritySource")
    remaining = (
        source.objects.using(schema_editor.connection.alias)
        .filter(transport="local", retired_at__isnull=True)
        .count()
    )
    if remaining:
        raise RuntimeError(
            f"{remaining} live CrowdSec source(s) still use the removed local transport. Nothing was changed. "
            "On the release you are upgrading from, reconfigure each one in place to SSH 127.0.0.1 with the "
            "host's SSH port and host key, which keeps its identity and history, then upgrade "
            "(docs/security/crowdsec-operations.md). Do not retire it: a retired installation cannot be "
            "enrolled again. This migration never rewrites source history."
        )


class Migration(migrations.Migration):
    dependencies = [("security", "0004_customer_ip_erasure_guard")]

    operations = [
        migrations.RunPython(refuse_local_sources, migrations.RunPython.noop),
        migrations.RemoveConstraint(model_name="securitysource", name="security_source_transport"),
        migrations.AddConstraint(
            model_name="securitysource",
            constraint=models.CheckConstraint(
                condition=models.Q(transport="ssh") | models.Q(transport="local", retired_at__isnull=False),
                name="security_source_transport",
            ),
        ),
    ]
