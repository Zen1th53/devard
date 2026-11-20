export function StaticScannerAvailability() {
  return <details className="footnote"><summary>Доступность дополнительных движков</summary>
    <dl>
      <dt>CodeQL · недоступен</dt><dd>Для приватного GitLab требуется подтверждённое право использования CLI, изолированный профиль сборки и проверенный адаптер.</dd>
      <dt>SonarScanner · внешний анализ</dt><dd>Результат анализа SonarQube для точного GitLab-коммита доступен в карточке запуска при настроенной привязке. Сам сканер запускается в вашем CI.</dd>
    </dl>
  </details>;
}
