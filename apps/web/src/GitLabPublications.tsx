import { useRef } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import type { ReleaseCandidate, ReleaseDecision, ReleasePublication, ReleasePublications } from '../../../packages/contracts/client';
import { api, ApiError } from './api';

const labels: Record<string, string> = {
  published: 'Опубликован',
  publication_reconciled: 'Публикация подтверждена в GitLab',
  publication_outcome_unknown: 'Исход неизвестен. Сверьте запись с GitLab.',
  release_identity_conflict: 'В GitLab уже есть другой релиз для этого тега.',
  publisher_identity_invalid: 'Проверьте отдельный токен release-бота и его API scope.',
  publisher_scope_invalid: 'GitLab не подтвердил привязку токена к проекту.',
  publisher_tag_permission_missing: 'Боту требуется право создания этого защищённого тега.',
  publisher_not_configured: 'Администратору нужно настроить издателя проекта.',
  release_gate_changed: 'Появилось другое решение Gate. Проверьте тег повторно.',
  security_hold: 'Публикация заблокирована Security Hold.',
  gate_expired: 'Срок действия Security Gate истёк.',
  gitlab_rejected_publication: 'GitLab отклонил создание релиза.',
  publication_tag_not_allowed: 'Тег отсутствует в области издателя.',
};

export function GitLabPublications({ projectId, decision }: { projectId: string, decision?: ReleaseDecision }) {
  const path = '/projects/' + projectId + '/release-publications';
  const state = useQuery({ queryKey: ['release-publications', projectId], queryFn: () => api<ReleasePublications>(path) });
  const intent = useRef({ candidate: '', key: '' });
  const publish = useMutation({
    mutationFn: (candidate: ReleaseCandidate) => {
      const identity = JSON.stringify(candidate);
      if (identity !== intent.current.candidate) intent.current = { candidate: identity, key: crypto.randomUUID() };
      return api<ReleasePublication>(path, candidate, 'POST', { 'Idempotency-Key': intent.current.key });
    },
    onSettled: () => state.refetch(),
    onError: error => { if (error instanceof ApiError && error.status === 409) intent.current.candidate = ''; },
  });
  const reconcile = useMutation({
    mutationFn: (id: string) => api<ReleasePublication>(path + '/' + id + '/reconcile', {}),
    onSettled: () => state.refetch(),
  });
  const candidate = decision?.allowed && decision.sha && decision.gate_id && decision.pipeline_id
    ? { tag: decision.tag, commit_sha: decision.sha, pipeline_id: decision.pipeline_id, expected_gate_id: decision.gate_id } : null;
  const error = publish.error || reconcile.error || state.error;
  return <div>
    <h3>Публикация через ASOC</h3>
    <p className="muted">Издатель повторно проверяет тег, pipeline, Security Gate и Hold перед созданием релиза. Для прямой публикации в GitLab действуют права GitLab.</p>
    {state.data && !state.data.configured && <p className="notice">{labels.publisher_not_configured}</p>}
    {state.data?.can_publish && state.data.configured && candidate && !state.data.results.some(r => r.tag === candidate.tag && r.status !== 'rejected') &&
      <button disabled={publish.isPending} onClick={() => publish.mutate(candidate)}>Опубликовать {candidate.tag} в GitLab</button>}
    {error && <p className="error" role="alert">{error instanceof ApiError && error.code ? labels[error.code] ?? error.code : error.message}</p>}
    {!!state.data?.results.length && <ul>{state.data.results.map(row => <li key={row.id}>
      <code>{row.tag}</code> · Pipeline #{row.pipeline_id} · {labels[row.code] ?? row.code}
      {state.data?.can_publish && ['unknown', 'pending'].includes(row.status) && <button disabled={reconcile.isPending} onClick={() => reconcile.mutate(row.id)}>Сверить с GitLab</button>}
    </li>)}</ul>}
  </div>;
}
