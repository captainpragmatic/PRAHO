"""The /etc commits behind a node's drift, stored beside each security review and never digested (#777, ADR-0077)."""

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("provisioning", "0050_virtualminaccount_tenant_hold_generation"),
    ]

    operations = [
        migrations.AddField(
            model_name="nodesecurityreview",
            name="etc_attribution",
            field=models.JSONField(blank=True, default=dict, editable=False),
        ),
        migrations.AddField(
            model_name="nodesecurityreview",
            name="etc_clean_head",
            field=models.CharField(blank=True, default="", editable=False, max_length=40),
        ),
    ]
