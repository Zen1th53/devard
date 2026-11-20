import {useQuery} from '@tanstack/react-query';
import {api} from './api';
import type {FindingAdvisories} from '../../../packages/contracts/client';

const percent = new Intl.NumberFormat('ru-RU', {style:'percent', maximumFractionDigits:3});
export function AdvisoryPanel({id}: {id: string}) {
  const {data, error} = useQuery({queryKey:['finding-advisories', id], queryFn: () => api<FindingAdvisories>('/findings/' + id + '/advisories')});
  if (!error && !data?.results.length) return null;
  return <section className="card"><h2>Приоритет исправления по CVE</h2>
    {error && <p role="alert" className="error">{error.message}</p>}
    {data && <>
      {data.results.map(row => <dl key={row.cve}>
        <dt>{row.cve}</dt><dd>CISA KEV · {row.kev === null ? 'данных нет' : row.kev ? 'включена в каталог' : 'в снимке каталога отсутствует'}</dd>
        <dt>EPSS за 30 дней</dt><dd>{row.epss === null ? 'Оценка отсутствует' : percent.format(row.epss)}
          {row.percentile !== null && ' · процентиль ' + percent.format(row.percentile)}</dd>
      </dl>)}
      <p className="muted">KEV отражает известную эксплуатацию в мире. EPSS оценивает её вероятность в ближайшие 30 дней. Применимость к проекту проверяет аналитик.</p>
      <details><summary>Источники и свежесть</summary>
        {(['kev','epss'] as const).map(source => {
          const feed = data.feeds[source];
          return <div key={source}><strong>{source.toUpperCase()}</strong>{feed ? <>
            <p>{feed.fresh ? 'Актуальный снимок' : 'Снимок устарел'} · опубликовано {new Date(feed.published_at).toLocaleString('ru-RU')} · получено {new Date(feed.fetched_at).toLocaleString('ru-RU')}</p>
            <p>{feed.usage} · {feed.version} · <a href={feed.source_url} rel="noreferrer" target="_blank">Набор данных</a></p>
            <code>{feed.sha256}</code>
          </> : <p>Снимок недоступен</p>}</div>;
        })}
      </details>
    </>}
  </section>;
}
