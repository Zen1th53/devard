"""Reviewed examples selected by rule/CWE; never applied to repository sources."""

GUIDES = {
    "eval": {
        "title": "Выполнение входных данных как кода",
        "description": "Динамическое выполнение строки может дать входным данным доступ к операциям приложения. Проверьте происхождение строки и доступные права процесса.",
        "conditions": [
            "До вызова достигают данные из недоверенного источника",
            "Ограничения входных данных допускают исполняемые выражения",
        ],
        "remediation": "Выберите ограниченный формат данных и разберите его штатным парсером. Проверьте структуру и допустимые значения после разбора.",
        "before": "value = eval(payload)",
        "after": "import json\nvalue = json.loads(payload)\n# Validate the expected schema before use.",
        "language": "python",
        "validation": "Добавьте проверки допустимых данных и отказа для выражений, не соответствующих ожидаемой схеме.",
    },
    "sql": {
        "title": "Пользовательские данные в SQL-запросе",
        "description": "При построении SQL из внешних строк данные могут изменить структуру запроса. Проверьте значения параметров, сортировку и динамические имена полей.",
        "conditions": [
            "Внешний ввод достигает построения SQL",
            "Для этого ввода отсутствуют bind-параметры или строгий список допустимых идентификаторов",
        ],
        "remediation": "Передавайте значения через параметры драйвера. Имена таблиц, полей и направления сортировки выбирайте из заданного списка.",
        "before": "db.query(`SELECT * FROM users WHERE id = ${id}`)",
        "after": "db.query('SELECT * FROM users WHERE id = ?', [id])",
        "language": "javascript",
        "validation": "Проверьте типизацию параметров, права запроса и используемый вашим драйвером синтаксис placeholders.",
    },
    "debug": {
        "title": "Отладочный режим приложения",
        "description": "Отладочный режим может раскрывать внутренние данные и предоставлять отладочные функции. Установите, как приложение запускается в целевом окружении и кто может к нему подключиться.",
        "conditions": [
            "Отладочный режим активен в развёрнутом приложении",
            "Отладочные ответы или интерфейсы доступны пользователям окружения",
        ],
        "remediation": "Отключите debug в конфигурации развёртывания и используйте сервер приложения, предназначенный для выбранного окружения.",
        "before": "app.run(debug=True)",
        "after": "app.run(debug=False)",
        "language": "python",
        "validation": "Перезапустите окружение и проверьте фактическую конфигурацию, ответы на ошибки и отсутствие отладочного интерфейса.",
    },
    "tls": {
        "title": "Проверка сертификата TLS отключена",
        "description": "Без проверки сертификата клиент теряет подтверждение личности сервера. Проверьте, применяется ли настройка к рабочим сетевым соединениям.",
        "conditions": [
            "Настройка используется при сетевом соединении",
            "Злоумышленник способен повлиять на маршрут или целевой сервер",
        ],
        "remediation": "Включите проверку цепочки и имени сервера. Для внутреннего PKI настройте доверенный CA.",
        "before": "tls.Config{InsecureSkipVerify: true}",
        "after": "tls.Config{MinVersion: tls.VersionTLS12}",
        "language": "go",
        "validation": "Убедитесь, что соединение отклоняет недоверенный сертификат и неверное имя сервера.",
    },
    "secret": {
        "title": "Потенциальный секрет в исходниках",
        "description": "Сканер распознал строку, похожую на credential. Состояние credential и доступные ему права требуют проверки владельцем сервиса.",
        "conditions": [
            "Credential действителен",
            "Доступ к репозиторию или его копиям позволяет получить credential",
        ],
        "remediation": "Проверьте credential в системе-источнике, отзовите и замените действующее значение, перенесите хранение в менеджер секретов. Проверьте историю использования и копии репозитория.",
        "before": "API_TOKEN = '[REDACTED]'",
        "after": "import os\nAPI_TOKEN = os.environ['API_TOKEN']",
        "language": "python",
        "validation": "Подтвердите отзыв старого значения, доставку нового секрета в окружение и повторите проверку исходников.",
    },
    "shell": {
        "title": "Внешние данные в системной команде",
        "description": "Передача строк через командную оболочку может позволить входным данным изменить выполняемую команду.",
        "conditions": [
            "Недоверенные данные достигают команды",
            "Используется интерпретация оболочкой или выбор произвольного исполняемого файла",
        ],
        "remediation": "Передавайте аргументы массивом и задавайте исполняемый файл явно. Проверяйте допустимые операции и аргументы.",
        "before": "subprocess.run('tool ' + value, shell=True)",
        "after": "subprocess.run(['tool', value], check=True)",
        "language": "python",
        "validation": "Проверьте граничные значения аргументов и разрешения вызываемой утилиты.",
    },
    "xss": {
        "title": "Внешние данные в HTML или JavaScript",
        "description": "Ввод может интерпретироваться браузером как разметка или скрипт. Проверьте контекст вывода и встроенное экранирование используемого шаблонизатора.",
        "conditions": [
            "Внешний ввод попадает в ответ браузеру",
            "Контекст вывода допускает выполнение активного содержимого",
        ],
        "remediation": "Используйте контекстное экранирование и безопасные DOM API. Для разрешённого HTML применяйте специализированный sanitizer.",
        "before": "element.innerHTML = value",
        "after": "element.textContent = value",
        "language": "javascript",
        "validation": "Проверьте каждый контекст вывода и правила обработки разрешённой разметки.",
    },
}
IAC = {
    "CKV_DOCKER_2": (
        "Проверка готовности контейнера отсутствует",
        "Добавьте HEALTHCHECK, проверяющий доступность процесса или служебного endpoint.",
        "# HEALTHCHECK is absent",
        'HEALTHCHECK CMD ["curl", "--fail", "http://127.0.0.1:8080/health"]',
    ),
    "CKV_DOCKER_3": (
        "Пользователь контейнера не ограничен",
        "Создайте непривилегированного пользователя и задайте USER в конечном образе.",
        "USER root",
        "USER 65534",
    ),
    "CKV_DOCKER_7": (
        "Непривязанный образ контейнера",
        "Закрепите выбранную версию образа или digest и настройте его обновление.",
        "FROM alpine:latest",
        "FROM alpine@sha256:<verified-digest>",
    ),
    "CKV_AWS_16": (
        "Шифрование хранилища RDS",
        "Включите шифрование. Для существующих данных спланируйте перенос и проверьте доступность ключа.",
        "storage_encrypted = false",
        "storage_encrypted = true",
    ),
    "CKV_AWS_17": (
        "Публичная доступность RDS",
        "Ограничьте сетевую доступность базы и проверьте маршруты приложения.",
        "publicly_accessible = true",
        "publicly_accessible = false",
    ),
}


def guidance(finding, cwes, scanners):
    rule = finding.rule_id.lower()
    if finding.rule_id in IAC:
        title, remediation, before, after = IAC[finding.rule_id]
        return {
            "title": title,
            "description": title + ". Проверьте действующую конфигурацию развёртывания.",
            "conditions": ["Проверяемая конфигурация применяется в целевом окружении"],
            "remediation": remediation,
            "before": before,
            "after": after,
            "language": "hcl" if "AWS" in finding.rule_id else "dockerfile",
            "validation": "Проверьте итоговую конфигурацию и повторите анализ после изменения.",
        }
    key = None
    if "gitleaks" in scanners:
        key = "secret"
    elif "debug" in rule or set(cwes) & {"CWE-215", "CWE-489"}:
        key = "debug"
    elif "sql" in rule or "CWE-89" in cwes:
        key = "sql"
    elif "insecure-tls" in rule or "CWE-295" in cwes:
        key = "tls"
    elif "shell" in rule or "CWE-78" in cwes:
        key = "shell"
    elif "eval" in rule or "CWE-95" in cwes:
        key = "eval"
    elif "CWE-79" in cwes:
        key = "xss"
    if key:
        guide = {**GUIDES[key]}
        suffix = finding.path.rsplit(".", 1)[-1].lower()
        if key == "eval" and suffix in {"js", "jsx", "ts", "tsx"}:
            guide.update(
                before="const value = eval(payload)",
                after="const value = JSON.parse(payload)\n// Validate the expected schema before use.",
                language="javascript",
            )
        if key == "sql" and suffix == "py":
            guide.update(
                before="cursor.execute('SELECT * FROM users WHERE id = ' + user_id)",
                after="cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))",
                language="python",
            )
        if key == "sql" and suffix == "java":
            guide.update(
                before='statement.executeQuery("SELECT * FROM users WHERE id = " + id)',
                after='var query = connection.prepareStatement("SELECT * FROM users WHERE id = ?");\nquery.setString(1, id);\nquery.executeQuery();',
                language="java",
            )
        if key == "secret" and suffix in {"js", "ts", "jsx", "tsx"}:
            guide.update(
                before="const token = '[REDACTED]'",
                after="const token = process.env.API_TOKEN",
                language="javascript",
            )
        if key == "secret" and suffix == "java":
            guide.update(
                before='String token = "[REDACTED]";',
                after='String token = System.getenv("API_TOKEN");',
                language="java",
            )
        if key == "secret" and suffix == "go":
            guide.update(
                before='token := "[REDACTED]"',
                after='token := os.Getenv("API_TOKEN")',
                language="go",
            )
        if key == "secret" and suffix == "cs":
            guide.update(
                before='var token = "[REDACTED]";',
                after='var token = Environment.GetEnvironmentVariable("API_TOKEN");',
                language="csharp",
            )
        if key == "tls" and suffix == "py":
            guide.update(
                before="requests.get(url, verify=False)",
                after="requests.get(url, verify=True)",
                language="python",
            )
        supported_examples = {
            "eval": {"py", "js", "jsx", "ts", "tsx"},
            "sql": {"py", "java", "js", "jsx", "ts", "tsx"},
            "debug": {"py"},
            "shell": {"py"},
            "tls": {"go", "py"},
            "xss": {"js", "jsx", "ts", "tsx"},
            "secret": {"py", "js", "jsx", "ts", "tsx", "java", "go", "cs"},
        }
        if suffix not in supported_examples[key]:
            guide.update(before=None, after=None, language=None)
        return guide
    return {
        "title": finding.title,
        "description": "Сканер зарегистрировал нарушение правила «"
        + finding.rule_id
        + "». Сопоставьте доказательства с конфигурацией и назначением компонента.",
        "conditions": ["Условия применимости правила подтверждены в целевом окружении"],
        "remediation": "Изучите описание правила и доказательства. Подготовьте изменение, устраняющее причину срабатывания, и повторите сравнимый анализ.",
        "before": None,
        "after": None,
        "language": None,
        "validation": "Проверьте поведение приложения и результат повторного запуска сканеров.",
    }
