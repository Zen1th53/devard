import {useRef, useState} from 'react';

type Summary = {version: string, findings: number, completed: boolean};

function summarize(value: unknown): Summary {
  if (!value || typeof value !== 'object' || !('version' in value) || value.version !== '2.1.0'
      || !('runs' in value) || !Array.isArray(value.runs) || value.runs.length !== 1) {
    throw new Error('Выберите SARIF 2.1.0 с одним запуском CodeQL.');
  }
  const run = value.runs[0];
  const driver = run?.tool?.driver;
  if (driver?.name !== 'CodeQL' || typeof driver.semanticVersion !== 'string'
      || !/^\d+\.\d+\.\d+([.-][A-Za-z0-9.-]+)?$/.test(driver.semanticVersion)
      || driver.semanticVersion.length > 60 || !Array.isArray(run.results)
      || !run.results.every((item: unknown) => item && typeof item === 'object'
        && 'message' in item && item.message && typeof item.message === 'object')) {
    throw new Error('Не удалось прочитать результаты CodeQL.');
  }
  return {
    version: driver.semanticVersion, findings: run.results.length,
    completed: Array.isArray(run.invocations) && run.invocations.length > 0
      && run.invocations.every((item: {executionSuccessful?: boolean} | null) => item?.executionSuccessful === true),
  };
}

export function CodeqlReport() {
  const [result,setResult] = useState<Summary | null>(null);
  const [error,setError] = useState('');
  const sequence = useRef(0);
  async function select(file?: File) {
    const current = ++sequence.current;
    setResult(null);
    setError('');
    if (!file) return;
    try {
      if (file.size > 8 * 1024 * 1024) throw new Error('Максимальный размер отчёта — 8 МиБ.');
      const summary = summarize(JSON.parse(await file.text()));
      if (current === sequence.current) setResult(summary);
    } catch (err) {
      if (current === sequence.current) setError(err instanceof SyntaxError ? 'Некорректный JSON.' : String((err as Error).message));
    }
  }
  return <div>
    <label>Локальный отчёт CodeQL (SARIF)
      <input type="file" accept=".sarif,.json" onChange={e => void select(e.currentTarget.files?.[0])}/>
    </label>
    {result && <p role="status">CodeQL {result.version} · Находок в отчёте: {result.findings} · {result.completed ? 'Анализ завершён по данным отчёта' : 'Завершение анализа не подтверждено'}</p>}
    {error && <p role="alert">{error}</p>}
  </div>;
}
