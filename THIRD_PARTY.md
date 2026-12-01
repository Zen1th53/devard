# Сторонние компоненты

Условия Devard не заменяют лицензии интегрируемых сканеров и сервисов.

Лицензии включённых сторонних материалов сохранены рядом с ними:

- scanners/adapters/checkov/LICENSE
- scanners/adapters/gitleaks/LICENSE
- scanners/adapters/osv/LICENSE
- scanners/adapters/semgrep/GitLab-rules-LICENSE
- scanners/adapters/semgrep/gosec-LICENSE
- scanners/adapters/syft/schemas/LICENSE
- scanners/adapters/trivy/LICENSE
- fixtures/reports/NOTICE.txt

Зависимости фиксируются в uv.lock, pnpm-lock.yaml и requirements.production.txt,
образы — в профилях и lock-файлах инфраструктуры.
Этот перечень не является полным юридическим аудитом.

CodeQL CLI, SonarQube и другие внешние компоненты используются на их собственных
условиях. Интеграция в Devard не предоставляет дополнительных прав на них.
