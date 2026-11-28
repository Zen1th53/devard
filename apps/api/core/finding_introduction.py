"""Scanner-confirmed introduction: immutable candidate + every direct parent, same complete profile."""

import hashlib
import json
from urllib.parse import quote

from django.db import transaction
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response

from . import gitlab
from .authorization import authorize
from .finding_enrichment import Source
from .finding_history import attribution
from .models import (
    Finding,
    Occurrence,
    Project,
    RepositoryConnection,
    ScannerJob,
    SourceImport,
    SourceSnapshot,
)
from .repositories import verified_binding


def context(snapshot, path, line):
    evidence = attribution(snapshot, path, line)
    if evidence.get('status') != 'observed':
        raise ValidationError(evidence.get('reason', 'git_history_unavailable'))
    connection = RepositoryConnection.objects.get(project=snapshot.project)
    binding = verified_binding(connection)
    candidate = evidence['commits'][0]['sha']
    gitlab.historical_commit(binding, snapshot.origin['ref'], candidate)
    commit = gitlab.get(binding, '/repository/commits/' + quote(candidate, safe=''))
    parents = commit.get('parent_ids')
    if commit.get('id') != candidate or not isinstance(parents, list) or len(parents) > 8 or any(not isinstance(sha, str) or not gitlab.SHA.fullmatch(sha) for sha in parents):
        raise ValidationError('Invalid parent commit evidence')
    return connection, candidate, parents


def transition(finding, snapshot, candidate, parents):
    result = {'status': 'unknown', 'candidate_sha': candidate, 'parent_shas': parents, 'introduction_confirmed': False, 'runs': [], 'reason': 'comparable_scans_required'}
    if not parents:
        return {**result, 'reason': 'root_commit_has_no_parent'}
    original = Occurrence.objects.filter(finding=finding, snapshot=snapshot).select_related('observation__attempt__job').first()
    scanner = original.observation.attempt.job.scanner if original else "codeql"
    jobs = ScannerJob.objects.filter(run__project=finding.project, scanner=scanner, status='succeeded', coverage='complete', run__snapshot__origin__kind='gitlab', run__snapshot__origin__remote_project_id=snapshot.origin['remote_project_id'], run__snapshot__origin__web_url=snapshot.origin['web_url'], run__snapshot__origin__commit_sha__in=[candidate,*parents]).select_related('run__snapshot').order_by('-created_at')
    candidate_jobs = [job for job in jobs if job.run.snapshot.origin['commit_sha'] == candidate]
    for current in candidate_jobs:
        current_occurrences = Occurrence.objects.filter(observation__attempt__job=current, finding__rule_id=finding.rule_id, finding__path=finding.path)
        if not current_occurrences.exists():
            continue
        proven = []
        for sha in parents:
            parent = next((job for job in jobs if job.run.snapshot.origin['commit_sha'] == sha and job.profile == current.profile), None)
            if parent is None:
                break
            if Occurrence.objects.filter(observation__attempt__job=parent, finding__rule_id=finding.rule_id).exists():
                return {**result, 'status':'observed', 'reason':'rule_already_present_in_parent', 'runs':[str(current.run_id),str(parent.run_id)]}
            proven.append(str(parent.run_id))
        else:
            return {**result, 'status':'confirmed', 'reason':'same_profile_absent_in_all_parents_present_in_candidate', 'introduction_confirmed':True, 'scanner':scanner, 'rule_id':finding.rule_id, 'runs':[str(current.run_id),*proven]}
    return result


class Introduction(Source):
    def coordinates(self, request, id):
        coordinates = super().get(request, id).data
        snapshot = SourceSnapshot.objects.get(id=coordinates['snapshot_id'])
        finding = Finding.objects.get(id=id)
        try:
            connection, candidate, parents = context(snapshot, coordinates['path'], coordinates['line'])
        except gitlab.FetchError:
            raise ValidationError('GitLab history unavailable or revision outside allowed branch') from None
        return snapshot, finding, connection, candidate, parents

    def get(self, request, id):
        snapshot, finding, _, candidate, parents = self.coordinates(request,id)
        return Response(transition(finding,snapshot,candidate,parents))

    def post(self, request, id):
        snapshot, finding, connection, candidate, parents = self.coordinates(request,id)
        authorize(request.user, finding.project_id, 'scan:run:static')
        if request.data:
            raise ValidationError('No body fields accepted; source coordinates are query parameters')
        key = request.headers.get('Idempotency-Key','')
        if not 1 <= len(key) <= 128:
            raise ValidationError('Idempotency-Key required')
        imports=[]
        with transaction.atomic():
            Project.objects.select_for_update().get(pk=finding.project_id)
            authorize(request.user, finding.project_id, 'scan:run:static')
            for sha in [candidate,*parents]:
                token=hashlib.sha256(json.dumps([str(finding.id),str(request.user.id),key,sha,connection.revision],separators=(',',':')).encode()).hexdigest()
                row,_=SourceImport.objects.get_or_create(project=finding.project,idempotency_key='introduction-'+token,defaults={'connection':connection,'connection_revision':connection.revision,'created_by':request.user,'ref':snapshot.origin['ref'],'expected_sha':sha,'historical':True,'request_sha256':token})
                imports.append({'id':str(row.id),'sha':sha,'status':row.status,'run_id':str(row.run_id) if row.run_id else None})
        return Response({'candidate_sha':candidate,'imports':imports},status=202)
