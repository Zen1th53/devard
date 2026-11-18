# ADR 0014: Подключение GitLab через UI

Статус: реализовано, 2026-11-18. Дополняет ADR 0013: обязательный CLI шаг для
первоначального подключения устранён. GitLab CI enforcement остаётся отдельной работой.

## UX и API

Scanning → GitLab показывает форму URL, numeric Project ID, password input token
и allowed branch patterns. Maintainer/Owner с repository:edit + credential:write
может сохранить credential и подключение после успешного API test connection.
POST /projects/{id}/repository/credentials — strict/write-only token contract;
ответ — обычный RepositorySettings без token. Неверный token/URL/project ID не
заменяет действующее подключение. Поле token очищается после попытки, значение не
хранится в localStorage или query cache и не возвращается для просмотра.

Запросы идут через session + CSRF. HTTPS origins обязательны; HTTP loopback доступен
только существующему явному integration-fixture flag. Полный путь репозитория вместо
origin, userinfo, query, invalid port, пробельные/control символы token отклоняются.

Существующие операторские credential refs доступны в свернутом advanced блоке.
CLI остаётся альтернативой, но не prerequisite. После сохранения обновляются
repository/capabilities и можно сразу выбрать ветку и создать import.

## Authority

Обычный Project Owner не может автоматически расширять организационный allowlist.
Неизвестный origin требует **отдельного явного** approve_instance и действующего
OrganizationMembership(owner), помимо project repository/credential permissions.
UI показывает соответствующий checkbox только такому пользователю; backend
проверяет то же до network access и повторно перед сохранением. Maintainer может
использовать уже утверждённый origin организации либо global origin оператора.
UI-created origins хранят organization_id и не разрешают этот сервер другим orgs.
Superuser без project access не получает обхода.

## Хранение

Секрет сохраняется в прежнем private 0600 backing, в БД — только server-generated
secret_ref. Состояния файла сериализуются через flock, запись — atomic replace с
0600; project mutation и audit используют PostgreSQL transaction. Под DB commit
failure private backing восстанавливается к прежним данным. Внешние ручные CLI
редакции следует выполнять отдельно от UI provisioning. Distributed crash recovery
между filesystem/DB и Vault/KMS не заявляются; несогласованное binding fail-closed.
Vite fs.deny уже запрещает выдачу .local и других private runtime путей.

## Проверки

API/PostgreSQL: verified save и отсутствие token в ответах, 0600, role denial,
explicit Org Owner approval, invalid token/URL/project/refs, сохранение старого
подключения при remote failure и rollback backing/DB при simulated commit failure.
Protocol-fixture browser starts with **empty configuration**, добавляет origin и
token через UI, получает ошибку на неверный token/очищенное поле, сохраняет верный
и проходит настоящий Git fetch → четыре scanners → exact-SHA gate. Fixture не
подменяет real GitLab/version/edition acceptance; его настройки удаляются после теста.
