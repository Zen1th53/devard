import {CodeqlReport} from "./CodeqlReport";

export function StaticScannerAvailability() {
  return <details className="footnote"><summary>Доступность дополнительных движков</summary>
    <dl>
      <dt>CodeQL · внешний отчёт</dt><dd>Для запуска CLI в приватном GitLab требуется соответствующая лицензия. Можно открыть ранее созданный SARIF в браузере. Отчёт доступен только в этой вкладке и не участвует в Security Gate.<CodeqlReport/></dd>
      <dt>SonarScanner · Python</dt><dd>Результат анализа SonarQube для точного GitLab-коммита доступен в карточке запуска при настроенной привязке. Для проекта с отдельным исполнителем можно отправить Python-файлы snapshot на анализ.</dd>
    </dl>
  </details>;
}
