from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("core", "0029_codeql_findings")]
    operations = [
        migrations.AddField(
            model_name="sonarsubmission", name="ci_evidence", field=models.JSONField(null=True)
        )
    ]
