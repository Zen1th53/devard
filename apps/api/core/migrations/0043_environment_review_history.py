from django.db import migrations, models


def backfill_requests(apps, schema_editor):
    Environment = apps.get_model("core", "Environment")
    for env in (
        Environment.objects.filter(template__mode="existing")
        .exclude(state="ready")
        .select_related("target__created_by")
    ):
        env.review_history = [
            {
                "revision": env.target.revision,
                "decision": "requested",
                "actor": env.target.created_by.username,
                "at": env.target.created_at.isoformat(),
                "reason": "",
                "origin": env.target.origin,
            }
        ]
        env.save(update_fields=["review_history"])


class Migration(migrations.Migration):
    dependencies = [("core", "0042_environment_builds_and_attestations")]
    operations = [
        migrations.AddField(
            model_name="environment",
            name="review_history",
            field=models.JSONField(default=list),
        ),
        migrations.RunPython(backfill_requests, migrations.RunPython.noop),
    ]
