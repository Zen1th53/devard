import {CodeqlReport} from "./CodeqlReport";

export function StaticScannerAvailability() {
  return <details className="footnote"><summary>Доступность дополнительных движков</summary>
    <dl>
      <dt>CodeQL · внешний отчёт</dt><dd>Откройте ранее сохранённый SARIF для просмотра в браузере.<CodeqlReport/></dd>
      <dt>SonarScanner · Python</dt><dd>Результат анализа SonarQube для точного GitLab-коммита доступен в карточке запуска при настроенной привязке. Для проекта с отдельным исполнителем можно отправить Python-файлы snapshot на анализ.</dd>
    </dl>
  </details>;
}
