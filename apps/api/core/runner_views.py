import secrets

from django.conf import settings
from django.core import signing
from django.http import FileResponse, Http404
from rest_framework.exceptions import AuthenticationFailed, ValidationError
from rest_framework.parsers import BaseParser
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from . import execution
from .models import JobAttempt
from .profile import RULES_PATH
from .storage import MAX_SOURCE, store


class RunnerView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        token = request.headers.get("Authorization", "").removeprefix("Bearer ")
        if "id" not in kwargs:
            if not settings.RUNNER_TOKEN or not secrets.compare_digest(
                token.encode(), settings.RUNNER_TOKEN.encode()
            ):
                raise AuthenticationFailed()
            return
        try:
            claims = signing.loads(token, salt="runner-job", max_age=360)
            attempt = JobAttempt.objects.select_related("job__run").get(id=kwargs["id"])
            if claims != {
                "attempt": str(attempt.id),
                "runner": attempt.runner_id,
                "fence": attempt.fencing_token,
            }:
                raise ValueError()
            self.attempt = attempt
        except (signing.BadSignature, JobAttempt.DoesNotExist, ValueError):
            raise AuthenticationFailed() from None


class Lease(RunnerView):
    def post(self, request):
        if not isinstance(request.data, dict):
            raise ValidationError("Expected object")
        runner_id = request.data.get("runner_id")
        if not isinstance(runner_id, str) or not 1 <= len(runner_id) <= 200:
            raise ValidationError("runner_id required")
        scanners = request.data.get("scanners", ["semgrep"])
        if (
            not isinstance(scanners, list)
            or not scanners
            or any(
                not isinstance(s, str) or s not in {"semgrep", "gitleaks", "syft", "grype"}
                for s in scanners
            )
        ):
            raise ValidationError("Unknown scanner capability")
        job = execution.lease(runner_id, scanners)
        return Response(job) if job is not None else Response(status=204)


class Heartbeat(RunnerView):
    def post(self, request, id):
        return Response(execution.heartbeat(id))


class Input(RunnerView):
    def get(self, request, id):
        execution.check_live(self.attempt, self.attempt.job.run)
        snapshot = self.attempt.job.run.snapshot
        artifact = self.attempt.job.input_artifact
        try:
            source = store().open(
                artifact.object_key if artifact else snapshot.object_key, MAX_SOURCE
            )
        except FileNotFoundError:
            raise Http404 from None
        return FileResponse(source, as_attachment=True, filename="source.zip")


class Rules(RunnerView):
    def get(self, request, id):
        execution.check_live(self.attempt, self.attempt.job.run)
        path = RULES_PATH
        if self.attempt.job.scanner == "gitleaks":
            from scanners.adapters.gitleaks.parser import RULES_PATH as path
        if self.attempt.job.scanner in {"syft", "grype"}:
            path = settings.BASE_DIR / f"scanners/adapters/{self.attempt.job.scanner}/config.yaml"
        return FileResponse(path.open("rb"))


class ReportParser(BaseParser):
    media_type = "application/octet-stream"

    def parse(self, stream, media_type=None, parser_context=None):
        from scanners.adapters.semgrep.parser import MAX_REPORT

        content = stream.read(MAX_REPORT + 1)
        if len(content) > MAX_REPORT:
            raise ValidationError("Report too large")
        return content


class Report(RunnerView):
    parser_classes = [ReportParser]

    def put(self, request, id):
        artifact = execution.store_report(id, request.data)
        return Response({"id": str(artifact.id), "sha256": artifact.sha256})


class Finalize(RunnerView):
    def post(self, request, id):
        return Response(execution.finalize(id, request.data))


class RedactionKey(RunnerView):
    def post(self, request, id):
        execution.check_live(self.attempt, self.attempt.job.run)
        if self.attempt.job.scanner != "gitleaks":
            raise ValidationError("Gitleaks attempt required")
        from .secret_keys import project_key

        response = Response(project_key(self.attempt.job.run.project_id))
        response["Cache-Control"] = "no-store"
        return response
