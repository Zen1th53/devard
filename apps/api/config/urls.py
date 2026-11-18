from core import events, gates, health, oidc, project_views, runner_views, sbom_views, triage, views
from django.urls import path

urlpatterns = [
    path("api/v1/gates/<uuid:id>", gates.Detail.as_view()),
    path("api/v1/gates/evaluate", gates.Evaluate.as_view()),
    path("api/v1/scan-runs/<uuid:id>/gate", gates.RunGate.as_view()),
    path("api/v1/findings/<uuid:id>/triage", triage.Triage.as_view()),
    path("api/v1/scan-runs/<uuid:id>/sbom", sbom_views.RunSBOM.as_view()),
    path("api/v1/sboms/<uuid:id>/components", sbom_views.Components.as_view()),
    path(
        "api/v1/internal/runner/attempts/<uuid:id>/redaction-key",
        runner_views.RedactionKey.as_view(),
    ),
    path("api/v1/groups/<uuid:group_id>/members", project_views.GroupMembers.as_view()),
    path(
        "api/v1/groups/<uuid:group_id>/members/<int:membership_id>",
        project_views.GroupMemberDelete.as_view(),
    ),
    path("api/v1/scan-runs/<uuid:id>/events", events.Events.as_view()),
    path("api/v1/auth/oidc/login", oidc.begin),
    path("api/v1/auth/oidc/callback", oidc.callback),
    path("api/v1/organizations", project_views.Organizations.as_view()),
    path("api/v1/organizations/<uuid:organization_id>/groups", project_views.Groups.as_view()),
    path("api/v1/projects/<uuid:project_id>", project_views.ProjectDetail.as_view()),
    path("api/v1/projects/<uuid:project_id>/permissions", project_views.Permissions.as_view()),
    path("api/v1/projects/<uuid:project_id>/members", project_views.Members.as_view()),
    path(
        "api/v1/projects/<uuid:project_id>/members/<int:membership_id>",
        project_views.MemberDelete.as_view(),
    ),
    path("health/live", health.live),
    path("health/ready", health.ready),
    path("api/v1/session", views.SessionView.as_view()),
    path("api/v1/session/login", views.LoginView.as_view()),
    path("api/v1/session/logout", views.LogoutView.as_view()),
    path("api/v1/projects", views.ProjectList.as_view()),
    path("api/v1/projects/<uuid:project_id>/snapshots", views.SnapshotUpload.as_view()),
    path("api/v1/projects/<uuid:project_id>/scan-runs", views.RunList.as_view()),
    path("api/v1/scan-runs/<uuid:id>", views.RunDetail.as_view()),
]


urlpatterns += [
    path("api/v1/scan-runs/<uuid:id>/jobs", views.RunJobs.as_view()),
    path("api/v1/projects/<uuid:project_id>/findings", views.FindingList.as_view()),
    path("api/v1/projects/<uuid:project_id>/runs", views.RunList.as_view()),
    path("api/v1/findings/<uuid:id>", views.FindingDetail.as_view()),
    path("api/v1/artifacts/<uuid:id>/download", views.ArtifactDownload.as_view()),
    path("api/v1/scan-runs/<uuid:id>/cancel", views.RunCancel.as_view()),
    path("api/v1/internal/runner/lease", runner_views.Lease.as_view()),
    path("api/v1/internal/runner/attempts/<uuid:id>/heartbeat", runner_views.Heartbeat.as_view()),
    path("api/v1/internal/runner/attempts/<uuid:id>/input", runner_views.Input.as_view()),
    path("api/v1/internal/runner/attempts/<uuid:id>/rules", runner_views.Rules.as_view()),
    path("api/v1/internal/runner/attempts/<uuid:id>/report", runner_views.Report.as_view()),
    path("api/v1/internal/runner/attempts/<uuid:id>/finalize", runner_views.Finalize.as_view()),
]
