import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("core", "0038_dependency_resolution"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]
    operations = [
        migrations.AddField(
            model_name="dasttarget", name="workflow_history", field=models.JSONField(default=list)
        ),
        migrations.AddField(
            model_name="dasttarget",
            name="last_modified_by",
            field=models.ForeignKey(
                null=True,
                on_delete=django.db.models.deletion.PROTECT,
                related_name="modified_dast_targets",
                to=settings.AUTH_USER_MODEL,
            ),
        ),
    ]
