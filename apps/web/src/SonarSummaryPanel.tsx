import {useQuery} from '@tanstack/react-query';
import type {SonarSummary} from '../../../packages/contracts/client';
import {SonarSubmissionPanel} from './SonarSubmissionPanel';
import {api} from './api';

export function SonarSummaryPanel({runId}: {runId: string}) {
  const query = useQuery({
    queryKey: ['sonar-quality', runId],
    queryFn: () => api<SonarSummary>('/scan-runs/' + runId + '/sonar'),
    enabled: false, retry: false,
  });
  const result = query.data;
  return <section className="card"><h2>SonarQube · Quality Gate</h2>
    <p className="muted">Внешняя оценка качества для GitLab-коммита этого запуска. Решение ASOC Security Gate рассчитывается отдельно.</p>
    <button className="secondary" disabled={query.isFetching} onClick={() => void query.refetch()}>
      {query.isFetching ? 'Проверяем…' : 'Проверить анализ по SHA'}
    </button>
    {query.error ? <p role="alert" className="error">{query.error.message}</p> : result &&
      <div role="status">
        {result.state === 'found' ? <><p><strong>{result.status}</strong> · {result.project_key} · {new Date(result.analyzed_at!).toLocaleString('ru-RU')}</p>
          <p><code>{result.commit_sha}</code></p><small>Анализ {result.analysis_id}</small></>
          : <p>{result.state === 'unconfigured' ? 'Оператору нужно привязать проект SonarQube.' : result.state === 'outside_binding' ? 'Источник или ветка вне настроенной привязки SonarQube.' : 'Среди последних 100 анализов основной ветки SonarQube нет записи с этим SHA.'}</p>}
      </div>}
    <SonarSubmissionPanel runId={runId}/>
  </section>;
}
