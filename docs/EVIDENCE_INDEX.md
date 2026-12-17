# Индекс свидетельств — S13

Кандидат: [`f902462abfa93b447ab86f86578dcfc44bf54fa5`](https://github.com/AMGolovina/rbpo_project/tree/f902462abfa93b447ab86f86578dcfc44bf54fa5). Область и image ID — [решение о выпуске](RELEASE_DECISION.md). Сводный разбор — [S12](S12.md#связь-с-s9-и-s11).

## Первичные результаты DAST

- До исправления: [запуск](https://github.com/AMGolovina/rbpo_project/actions/runs/50151891662), [архив](https://github.com/AMGolovina/rbpo_project/actions/runs/50151891662/artifacts/17161422412), commit `cece985b3ef32f56eaa78798b9d8959b79be4c44`.
- После: [запуск](https://github.com/AMGolovina/rbpo_project/actions/runs/50153359706), [архив](https://github.com/AMGolovina/rbpo_project/actions/runs/50153359706/artifacts/17162204143), commit `ebe2003b358ee721417f7e08fd0e921a8cbffd12`.
- В архивах: `run-info.json`, `manual-http.json`, `tests.log`, планы/отчёты четырёх ролей и `zap-*.log`. Хеши архивов и образов — [S12](S12.md). Отчёты хранятся в Actions 90 дней; доступ необходимо сохранить до окончания оценивания.
- Связь с кандидатом: после `ebe2003` изменены только документы в `97b97b2` и `f902462`; проверяемые исходники, тесты и DAST-конфигурация не изменены.

## Ключевые цепочки

| ID / условие | Свойство и связь | Свидетельство | Вывод и границы |
| --- | --- | --- | --- |
| E-01 / G-01 | T-01–T-05 → SR-01–SR-05 → D-01: владение и роли | [Код](https://github.com/AMGolovina/rbpo_project/blob/ebe2003b358ee721417f7e08fd0e921a8cbffd12/code/security.py), [тесты](https://github.com/AMGolovina/rbpo_project/blob/ebe2003b358ee721417f7e08fd0e921a8cbffd12/tests/test_order_input.py); after-архив: `manual-http.json`, `zap-client-a.log`, `zap-client-b.log`, `zap-employee.log` | A читает свой заказ; B получает 404 и не видит его в списке; операции сотрудника клиенту запрещены. Проверены выбранные сценарии, не все варианты атак |
| E-02 / G-02 | T-06–T-09 → SR-06–SR-10 → D-02/D-03: стоимость, ввод и состояния | [Код БД](https://github.com/AMGolovina/rbpo_project/blob/ebe2003b358ee721417f7e08fd0e921a8cbffd12/code/database.py); after-архив: `tests.log`, `manual-http.json` | Подмена total/owner и неверное количество дают 422; запрещённые переходы — 409; 13 тестов прошли. Не исчерпывает все входы и гонки |
| E-03 / G-03 | F-S12-01: ZAP 10021 → подтверждение заголовками → исправление → retest | [Исправление](https://github.com/AMGolovina/rbpo_project/commit/1d550b305f191267808ffb5edb5ca847e66125df), [тест](https://github.com/AMGolovina/rbpo_project/commit/ebe2003b358ee721417f7e08fd0e921a8cbffd12); before/after-архивы, [разбор S12](S12.md) | До nosniff отсутствовал; после присутствует в 29 ответах, во всех 4 отчётах ZAP — 0 alerts. Это пассивный охват, не доказательство общей безопасности |
| E-04 / G-04 | T-12 → SR-11 → D-04: конфигурация токенов, SAST и секреты | [S9 с первичным архивом](../sast-secrets/sast-secrets.md): F-S9-01–04, негативный тест, Semgrep/Gitleaks | S9: исправлен fallback токенов; Semgrep ERROR: 3 → 0, Gitleaks: 0. `code/security.py` совпадает с исходником проверенного S12-кандидата; регрессионные тесты входят в after-прогон |
| E-05 / G-04 | T-16 → SR-12 → D-04: зависимости и образ | [S11 с первичным архивом](../sca-sbom/sca-sbom.md): F-S11-01–04, Syft SBOM, Trivy | S11: обновлена зависимость и настроен запуск от UID 10001. `code/requirements.txt` и `code/Dockerfile` совпадают с исходниками S12-кандидата. SBOM относится к образу из S11; идентификатор образа S12 приведён отдельно в решении |

## Воспроизведение и границы

Сборка, запуск и тесты — [README](../README.md); динамическая проверка — [S12](S12.md) и [scope](../dast/scope.md). Нужны Docker с Linux Engine, Compose v2 и Python 3 для сборщика; команды выполняются из корня checkout выбранного commit.

`python3 dast/collect.py --stage s13-check` создаёт `verification/s12/s13-check/`. Имя этапа должно быть новым. Ожидаются 13 проходящих тестов, 29 HTTP-проверок, четыре завершённых плана и `complete=true`; полученные alerts нужно разобрать, а не исправлять отчёт вручную. Альтернатива — workflow `S12 - Orders API DAST` в GitHub Actions с проверкой SHA запуска.

Связь исходников S9/S11 с S12 проверена сравнением SHA256 `code/security.py`, `code/database.py`, `code/requirements.txt` и `code/Dockerfile` с `run-info.json` after-архива. Совпадение исходников не означает тождество двух сборок образа. Изменение кода, зависимостей, образа или стенда требует пересмотра применимости свидетельств. DAST охватывает выбранные запросы и роли; нагрузка и публичное размещение в область решения не входят.
