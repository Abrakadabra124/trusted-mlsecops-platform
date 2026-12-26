# Private original-candidate serving driver

## Проверка соединения M13 и окон M23 до M14

Обе проверки выполняются до измерения запаса времени перед M14.
Записывайте только разрешённые суммарные показатели этапов. Сохраняются
срок предложения 1800 с, резерв 600 с и проверка каждого прогноза.

1. В [M13](../../scripts/kube_privacy_probe.py) один экземпляр сервиса
   владеет одной [сессией доверия](../../mlsecops/trust_session.py).
   Сессия повторно использует только соединение. До и после каждого
   прогноза по-прежнему читается актуальное решение. При достижении
   пяти секунд соединение заменяется при следующем обращении.
   Изменение клиентских материалов также требует нового соединения.
2. При отказе проверки документа или отзыве модели не возвращайте
   прогноз. Не повторяйте запрос под другой ролью. При ошибке запуска
   до передачи управления HTTP-сервису убедитесь, что закрыты сессия
   и созданный обработчик. Если остановка не подтверждена, исключите
   попытку из приёмки и проверьте журнал очистки.
3. В [M23](../../mlsecops/security_outage_probe.py) для каждого опроса
   в потоке мониторинга создаётся отдельная копия последнего закрытого
   окна. Кампания отдельно сохраняет результат каждого цикла. Итоговая
   [проверка пакета](../../mlsecops/security_outage_packet.py) по-прежнему
   охватывает всю последовательность наблюдений, включая начало отказа
   и восстановление.
4. При отсутствии окна или подтверждения проверьте очередь, состояние
   мониторинга и последнюю подтверждённую фазу. При несоответствии
   порядкового номера, числа наблюдений или хеша пакета прервите попытку.
   Не дублируйте последнее окно вместо пропущенного и не продлевайте
   интервал ожидания ради успешного результата.

Автономный повтор из корня исходной ревизии

```console
python -B -W error -m unittest scripts.kube_privacy_probe_qualification scripts.kube_privacy_session_qualification scripts.kube_privacy_bundle_qualification scripts.trust_session_qualification scripts.kube_privacy_lifecycle_qualification
python -B -W error -m unittest scripts.security_outage_probe_qualification scripts.security_outage_capture_qualification scripts.security_outage_packet_qualification
```

Тестовые соединения и показания часов контролируются сценарием.
Снижение числа открытий и объёма обработки не определяет остаток
времени M14. Для фактического вывода используйте отметки
`M13_report_end`, `M14_fresh` и `remaining_seconds` той же попытки.

## Параллельные проверки перед M14

Окно предложения составляет 1800 секунд. Перед M14 и M15
по-прежнему требуется остаток не менее 600 секунд. Время по итогам
синтетического теста не переносится на стенд.

| Участок | Что выполняется параллельно | Что остаётся последовательным |
| --- | --- | --- |
| [M13](../../scripts/feedback_privacy_native.py) | До трёх процессов для пяти невалидных файлов и одного отсутствующего пути | Создание входов, три успешные команды, приём результатов в исходном порядке, два отказа для другой роли, сверка хранилища и журналов |
| [M19](../../scripts/inventory_fleet_native.py) | Пока один изолированный исполнитель рассчитывает ответ, основной поток проверяет следующее предложение | Работа с хранилищем, проверка ответа модели, подпись разрешений, активация четырёх развёртываний и проверка отзыва |

### Действия при отказе

1. Зафиксируйте ревизию, номер попытки, этап, код завершения и доступные
   отметки времени. Не выводите в журнал содержимое запросов,
   карантина, файлов с ошибками, подписей или ответов модели.
2. Для M13 проверьте наличие всех 11 результатов в закрытом наборе.
   При неполном чтении, утечке в любом потоке или отказе процесса
   не публикуйте доказательство. Дождитесь завершения запущенных
   проверок. Сверьте неизменность защищённых таблиц и состояние
   карантина перед новой попыткой.
3. Для M19 проверьте состав `previous`, `current`, `independent`.
   Сверьте срок предложения перед постановкой задачи в очередь,
   внутри исполнителя и при создании разрешения. При ошибке чтения,
   вычисления или проверки ответа дождитесь запущенного исполнителя.
   Не подписывайте общий список разрешений для частичного результата.
   Не продлевайте срок предложения и не используйте чужой прогноз.
4. Сверьте остановку SQL и очистку ресурсов этой попытки. При
   регрессии используйте последнюю проверенную ревизию в новой
   попытке с независимым разрешением на запуск. Не объединяйте
   результаты разных ревизий.

Проверка без запуска инфраструктуры из корня подготовленной копии

```powershell
python -B -W error -m unittest scripts.inventory_fleet_schedule_qualification scripts.inventory_fleet_qualification scripts.inventory_fleet_evidence_qualification scripts.inventory_delivery_qualification scripts.feedback_privacy_qualification scripts.feedback_privacy_schedule_qualification
if ($LASTEXITCODE) { throw 'Scheduling contracts failed' }
```

## Диагностика задержки перед M14

Начните с длительности шагов M23 и M19 и отметок `M13_fresh`,
`M13_report_start`, `M13_report_end`, `M14_fresh`. Время каждого шага
измеряется от его собственного начала. Сравнивайте только одну попытку
по одному SHA. Сокращение числа процессов ещё не доказывает выигрыш во времени.

1. Перед доступом к рабочей нагрузке у обеих баз остаются собственные
   проверки владельца, ресурсов и томов. В каждой базе один запрос через
   `psql` проверяет версию, контрольные суммы и число ошибок правил входа.
   В базе доверия дополнительно проверяется доступ читателей к схеме модели.
   Режим `ON_ERROR_STOP` сохранён. Ожидается одна строка с разделителем
   `|` и завершающим LF. Лишние строки, предупреждения процесса,
   пустые значения и отклонения от политики блокируют проверку.
2. При `cluster_storage_server_readback_invalid` или `trust_sql_result_invalid`
   проверьте версию и аргументы клиента в доверенной копии и отсутствие
   псевдотерминала. При ошибке прав или конфигурации остановите попытку.
   Не печатайте содержимое базы, конфигурацию подключения и приватные ответы.
3. После проверки всех томов два независимых чтения состояния подов
   коллектора и наблюдателя выполняются одновременно. При ошибке дождитесь
   завершения обоих. Доступ к базам остаётся последовательным.
   Для сервиса один вызов `kubectl` читает ConfigMap и Deployment.
   При отказе проверьте состав ответа, UID, спецификации и разрешение на
   приостановку. После изменения ресурсов обязателен свежий запрос.
4. До загрузки образа нового профиля проверьте отсутствие базовых ресурсов.
   Четыре параллельных запроса передают только адреса. Любой ответ
   с найденным объектом или сбой чтения запрещает создание. Если каталог
   появился за время загрузки, проверьте его принадлежность. Повторная
   проверка непосредственно перед созданием каждого ресурса остаётся обязательной.
5. При проверке работающего образа сравниваются конфигурации из двух независимых
   чтений по digest. Даже для одинакового digest нужны оба ответа. При сбое
   дождитесь завершения обоих чтений. В M13 настройки журналирования и число
   переопределений для ролей проверяются одним запросом на базу. При отказе
   первой базы проверка второй не начинается. Не открывайте окно наблюдения
   до завершения обеих проверок и не публикуйте полученные настройки.
6. При остатке меньше 600 с не запускайте M14 или M15. Сохраните
   длительности, проверьте остановку SQL и полную очистку по владельцу
   попытки. Верните последнее проверенное изменение кода и тестов при
   регрессии. Для повторной приёмки нужен новый чистый запуск с исходными
   сроками и всеми этапами.

Проверка с имитацией ответов без запуска инфраструктуры

```console
python -B -W error -m unittest scripts.kube_resource_readback_qualification scripts.kube_trust_qualification scripts.kube_security_events_qualification scripts.kube_serving_service_qualification
python -B -W error -m unittest scripts.kube_worker_image_qualification scripts.kube_privacy_services_qualification
```

[Проверка M13-M17 на одном кандидате](../evidence/r1-2026-12-25.md) включает восстановление до запуска потребителя и повторное чтение восьми исходных отчётов. Для веток с общей проверкой M21 дополнительно применяется [порядок сверки оценки](m18-intake-primary.md).

## Проверка подготовки Python до замеров

Ответственный за задание проверяет первую фазу
[автономных тестов](../../.github/workflows/m18-offline.yml) и фазу подготовки
потребителя. Временное окружение создаётся отдельно для каждого задания.
`SOURCE_DATE_EPOCH=1` задана только при установке пакетов. Установка компилирует
их заранее, чтобы последующим процессам Python с ключом `-B` не приходилось
каждый раз компилировать исходники зависимостей.

1. Проверьте `checked_hash_headers=pass samples=5`. Утилита сравнивает
   версии из `uv.lock` и заголовки кэша у пяти точек входа. Она не проверяет
   подлинность исполнимого содержимого. Не переносите кэш между заданиями.
2. Если проверка завершилась отказом, сохраните только версию исходников,
   номер задания и категорию ошибки. Для `missing_cache` и `flags` проверьте
   параметры синхронизации. При `stale`, `magic` или `metadata` исключите
   смешение версий Python и зависимостей. Не меняйте версии в lock для обхода.
3. В отдельном чистом каталоге с Python 3.12.15 и uv 0.12.23 воспроизведите
   подготовку без запуска сервисов. Ниже команда для оболочки Ubuntu.

```bash
SOURCE_DATE_EPOCH=1 uv sync --locked --no-build --python 3.12.15 --compile-bytecode
uv run --locked python -B -W error -m scripts.r1_bytecode_qualification
uv run --locked python -B -W error -m unittest scripts.r1_bytecode_qualification
```

4. Если ошибка повторяется, остановите приёмку и передайте её владельцу
   сборки. Для отката верните прежний шаг установки целиком проверенным
   коммитом. Нужна новая попытка с теми же требованиями к сроку предложения
   и резерву. Задание с неудачной подготовкой не подтверждает ни одного
   измерения кандидата.

## Отказ при проверке ресурсов PostgreSQL

Оператор проверяет ревизию задания и фазу запуска. Для обоих хранилищ
[первый обход](../../mlsecops/kube_storage.py) выполняет до четырёх
параллельных чтений до записи маркера. Ошибка чтения или занятое имя
блокируют создание. Если объект появился после обхода, его отклоняет
повторная проверка перед созданием. Не удаляйте ресурсы по имени и
не меняйте маркер, чтобы продолжить прерванный запуск.

1. В чистой копии выполните
   `python -B -W error -m unittest scripts.kube_resource_readback_qualification scripts.kube_trust_qualification`.
   В норме все тесты проходят, при конфликте контрольный сценарий
   подтверждает отсутствие вызова создания.
2. При проверке действующего экземпляра сначала читается заявка на том.
   Только после статуса `Bound` по её имени тома запрашиваются заново
   сам том и `postgres-0` в нужном пространстве имён. Неполный или чужой
   ответ, изменение привязки, режима `Retain` или готовности Pod блокирует
   SQL. Не подставляйте сохранённый ответ. Проверяйте идентификаторы
   ресурсов только внутри выделенного задания.
3. Сверьте итог очистки с записями владельца текущей попытки. При
   неподтверждённой очистке остановите приёмку. При регрессии верните
   изменения обоих модулей и их тестов одним коммитом. После исправления
   нужен новый чистый запуск в одноразовом окружении. Успех автономных
   тестов не подтверждает запуск кластера.

## Отказ при восстановлении и неподтверждённая очистка

Оператор получает номер попытки, точную ревизию и итог шагов
`consumer_native`, `stop_sql`, `consumer_cleanup`. При любом отказе
остановите приёмку. Сохраните исходную причину отдельно от результата очистки.

1. При `stage=restore` используйте список `failure_sites` этой попытки.
   В [модуле восстановления](../../scripts/ci_recovery_campaign.py)
   есть два участка с таким именем. На первом сохраняется результат
   `restore.capture`, на втором после `restore.stop` заново проверяются
   исходные полномочия и срок. Место в `serving_retention.window`
   с условием `expires - current >= minimum` означает нехватку резерва.
   Время старта шага не определяет время подписи. Без места отказа
   причина остаётся неизвестной.
2. При `restore_cleanup` проверьте остановку целевого и исходного хранилищ
   M17. Отдельный успешный `stop_sql` подтверждает только исходное хранилище.
   Не переиспользуйте порт 15440, пока остановка цели не подтверждена.
3. При `cleanup` сверяйте место ошибки и `cleanup_counts`. Загрузка
   записи владения происходит до обращения к ресурсам. При раннем отказе
   восстановления код ещё не дошёл до создания записи потребителя.
   Значение 0/4 означает отсутствие четырёх подтверждений. По нему
   нельзя установить наличие или отсутствие ресурсов.
4. Не создавайте журнал задним числом и не удаляйте объекты по имени.
   Для синтетического воспроизведения выполните в чистом окружении

```bash
python -B -W error -m unittest scripts.ci_recovery_campaign_qualification scripts.ci_serving_native_qualification
```

5. Тесты должны сохранять отказ при переходе от 600 к 599 секундам
   остатка и при отсутствии записи владения. Если штатная очистка
   не подтверждена, передайте владельцу задания его номер, ревизию,
   этапы и счётчики. Не используйте результаты этой попытки при выпуске.
   Новая квалификация требует отдельного временного стенда, новой
   попытки и полного прохождения проверок с начала.

## Отказ при подготовке файлов кандидата

При `stage=materialize` проверьте `failure_sites` основного шага
`consumer_native` по ревизии запуска. [Драйвер](../../scripts/ci_serving_native.py)
показывает до 12 проверенных мест в исходниках. Если обработчик чтения
заменил ошибку общим отказом, в конце списка могут быть строки исходной
проверки. Пустой список или одна строка общего отказа не объясняют причину.

- В [проверке передачи](../../mlsecops/ci_transfer.py) различайте отказ
  формата пакета и выход за интервал его действия. В
  [проверке резерва](../../scripts/serving_retention.py) отдельно проверяются
  истечение срока предложения и остаток менее 600 секунд. Время начала шага
  не определяет срок действия предложения.
- При таком отказе драйвер ещё не начал `Lifecycle.begin` для потребителя.
  Если отдельный шаг `consumer_cleanup` остановился в
  [загрузчике журнала](../../scripts/ci_serving_recovery.py) с результатом 0/4,
  сохраните оба результата. Ошибка чтения каталога журнала сама по себе
  не объясняет отказ `materialize` и не подтверждает отсутствие ресурсов.

Остановите приёмку. Передайте владельцу номер попытки, ревизию, этапы,
проверенные места отказа и счётчики очистки. Не публикуйте содержимое пакета,
внутренние пути или текст исключения. Не создавайте журнал вручную и
не продлевайте срок. Сначала подтвердите очистку по процедуре выше.

## Отказ в M13, M14 или M15 после M19

В [попытке 5ad556c](../evidence/r1-2026-12-25.md#отказ-перед-m14-при-недостаточном-остатке-срока)
переход после M13 завершился, но резерв времени для начала M14 был
недостаточен. При таком отказе ответственный за запуск проверяет
затраты времени от выдачи предложения до проверки перед этапом.
Не считайте время старта шага GitHub временем выдачи. Не переносите
счётчик M13, архивы или подтверждение очистки между попытками.

1. Сверьте номер попытки и ревизию в [задании](../../.github/workflows/serving-consumer.yml).
   Проверьте `decision_inventory=pass` и значение `stage` у потребителя.
   Ноль в `gate_counts` означает, что счётчик успеха ещё не записан.
2. В новых запусках при отказе на M13, M14 или M15 в `failure_sites`
   доступны до 12 записей с файлом, строкой и категорией ошибки из закрытого
   списка. Сопоставляйте файл и строку
   только с исходниками запущенного коммита. Пустой список или отсутствие
   поля не устанавливают причину отказа.
3. Если последний отказ относится к `serving_retention.window`, различайте
   истечение срока и остаток менее 600 секунд по соответствующей строке.
   Для отказа в `bridge._window` проверяйте срок передачи. Если видна только
   проверка статуса отчёта, она не объясняет, почему отклонён сам отчёт.
   Не выводите внутренний журнал, адреса, содержимое исключений или пакетов.
4. Сверьте `stop_sql`, `consumer_cleanup` и `cleanup_counts` (4 из 4).
   Если очистка или чтение оригиналов не подтверждены, остановите приёмку.
   Воспроизведите отказ автономно командой
   `python -B -W error -m unittest scripts.ci_serving_native_qualification`.
   После исправления нужна новая чистая попытка. Не перевыпускайте
   предложение для старых отчётов и не меняйте минимальный остаток срока.

T21 implementation of the parent-approved wiring contract. Scope: the original
producer, three private M13 transport envelopes, one new owned consumer SQL,
ordinary M13/M14/M15 gates and two Lifecycle transitions, verified cleanup,
private primary retention, context deletion and independent historical replay.
This component is not M18 acceptance or a new proposal authority.

Native validation on exact `422accf7` is now recorded in
[run 44662206137 evidence](../evidence/serving-consumer-native-2026-11-20.md):
M13 514, M14 153, M15 188, cleanup 4/4, retention and independent replay after
consumer context deletion. The implementation/qualification notes below describe
the original increment; this same-job result does not establish cross-job delivery
or full same-candidate M18/R1 acceptance.

On 24 December 2026, [run 51650747052](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/51650747052/job/159655861661)
on `6dcbdccdf3590b7822a988ded3314b3fc1e02cd0` passed M13 (515), M14 (154)
and M15 (188) on one candidate. The five-module preflight covered 785/785
statements and 96/96 branches. Check both the main result and the separate
cleanup result against the [recorded sequence](../evidence/r1-2026-12-24.md).

## Как оценить бюджет времени при повторном отказе перед M14

1. Сверьте `failure_sites` с кодом попытки. В [попытке 1 на d29cb48](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/51733089227/job/159926410929)
   после 515 проверок M13 вызов `_fresh` остановился на
   [проверке резерва](https://github.com/Abrakadabra124/trusted-mlsecops-platform/blob/d29cb48ee8a75da6d18cc68e848a9b33beec2017/scripts/serving_retention.py#L37-L46).
   Срок ещё действовал, оставалось менее 600 секунд. Нагрузка M14 не запускалась.
2. Срок [подписанного предложения](https://github.com/Abrakadabra124/trusted-mlsecops-platform/blob/d29cb48ee8a75da6d18cc68e848a9b33beec2017/scripts/release_native.py#L74-L94)
   составляет 30 минут, обязательный резерв равен 10 минутам. От `issued_at`
   до проверки допустимо `1 800 - 600 = 1 200` секунд включительно.
   Для расчёта остатка вычтите из `expires_at` время самой проверки,
   [округлённое вверх до секунды](https://github.com/Abrakadabra124/trusted-mlsecops-platform/blob/d29cb48ee8a75da6d18cc68e848a9b33beec2017/scripts/ci_candidate_transfer.py#L24-L27).
3. Сравните интервалы журнала в UTC. От старта M23 в 05:57:58 до начала
   шага 26 в 06:10:44 прошло 766 секунд, до сообщения об отказе в 06:19:57
   ещё 553. В сумму `766 + 553 = 1 319` уже входят 625 секунд M23.
   Эти интервалы не дают длительность каждой операции. Предложение выдано
   до M23, а отказ зарегистрирован после проверки. Точный момент проверки
   и остаток неизвестны. Разность `1 319 - 1 200 = 119` секунд не показывает,
   сколько нужно сэкономить.
4. Подтвердите остановку SQL и очистку 4/4. Передайте владельцу интервалы
   и точку отказа для разбора задержек. При пропуске итоговой сверки
   не засчитывайте M16 и M17. После исправления повторите весь запуск
   на одной ревизии без переноса результатов, продления срока или пропуска проверок.

### Как проверить ускорение до M14

В [запуске 51733089227](../evidence/r1-2026-12-25.md#сквозная-проверка-d29cb48)
553 секунды прошли от старта шага 26 до сообщения об отказе. По этому
интервалу нельзя восстановить разбивку по фазам. В новых попытках с диагностикой
проверьте следующие данные.

1. В `consumer_native` с `with-recovery with-isolation` ищите в `stderr`
   отдельную строку JSON с `scope=serving-timing-only` и `release_ready=false`.
   Итог читайте в `stdout`. В `elapsed_seconds` для каждой фазы сохраняется
   первое смещение от старта таймера драйвера в целых секундах от 0 до 5400.
   Вычитайте отметки одной попытки. При пропуске или ограничении сверху
   интервал неизвестен. Различайте первый сбой `failure` и конец замера `total`.
2. Внутри интервала от `recovery` до `producer_offline` оцените сохранение
   обоих отчётов от `M16_report_capture` до `producer_offline`. Если M17 читают
   параллельно с сохранением M16, `M17_report_capture` не показывает старт
   чтения. Не складывайте перекрывающиеся интервалы.
3. Измерьте подготовку от `materialize` до `consumer_cluster` и далее до
   `M13_check`, затем `M13_report_end - M13_report_start` и
   `M14_check - transition_M13`. При пакетной проверке наличия ресурсов
   передаются только адреса без секретов. На синтетических данных вместо
   46 запросов для первого набора имён и 13 для второго потребовалось по 4.
   Образ и хранилище готовьте параллельно только после подтверждения
   нового поколения кластера.
4. При том же составе проверок на сопоставимых чистых запусках ищите
   уменьшение смещения `M14_fresh` и сверяйте выигрыш по фазам. При отказе
   по резерву после `M14_fresh` нет `M14_report_start`. Причину проверьте
   по `failure_sites`. По часам допуска крайний срок проверки равен
   `issued_at + 1200` секунд (срок 1800 с, резерв 600 с).
   Метка `M14_report_start` подтверждает только вызов проверки M14.
   Для приёмки нужны отчёты, остановка SQL, очистка 4/4 и итоговая сверка
   одной попытки.

### Как отличить нехватку времени от сбоя подготовки

В режиме `with-recovery with-isolation` строка `serving-timing-only`
может дополнительно содержать `remaining_seconds`. Это остаток в целых
секундах при первой проверке исходного предложения в `_fresh` перед
каждым из M13, M14 и M15. Источник времени тот же, что у проверки.
Значения доступны только для дошедших до неё этапов с положительным
остатком до 1800 секунд включительно. Пропуск означает отсутствие
измерения. Не заменяйте его нулём. Часы самого задания и его тайм-аут
не определяют срок предложения.

1. Сверьте попытку, ревизию, `failure_sites` и `cleanup_counts`.
   Если проверка резерва остановила этап с остатком 599 секунд, в этот
   момент не хватило одной секунды до порога. Это нижняя граница
   необходимого выигрыша. Следующие проверки и переход к M15 также
   занимают время. Даже при 600 секундах дальнейший отказ допустим.
2. Для M14 определите время подготовки по разности
   `M14_check - transition_M13`. Для M15 используйте
   `M15_check - transition_M14`. Сопоставьте его с длительностью
   каждого отчёта только при наличии обеих отметок начала и конца.
   Для обоих переходов сначала подтверждается удаление старого узла.
   На новом узле загрузка закреплённого образа перекрывается с подготовкой
   хранилища. Перед активацией сверяются идентичность узла, его тома,
   пространство имён, тег и идентификатор образа, а также исходная база.
3. При ошибке дождитесь завершения загрузчика и штатной очистки. Если
   переход остался незавершённым, повторная активация запрещена. При
   несовпадении владельца или очистке меньше 4/4 передайте оператору
   номер попытки и этап. Не удаляйте объекты по одному имени.
   Для отката вернитесь к предыдущей проверенной ревизии в новой
   разрешённой попытке. Не переиспользуйте предложение или отчёты.
4. Для автономной проверки выполните из корня репозитория в закреплённом
   окружении команду ниже. В тестах инфраструктуру заменяют фикстуры.

```powershell
python -B -W error -m unittest scripts.ci_serving_recovery_qualification scripts.ci_serving_native_qualification scripts.ci_serving_job_qualification scripts.serving_retention_qualification
```

Ожидайте `OK`. Эти проверки подтверждают порядок действий и отказ
на границах. Фактическое время запуска и результат M14 и M15 определяет
только полное измерение на одноразовом исполнителе.

### Если M13 прошёл, а M14 остановлен на проверке срока

В [попытке b5c7c74](../evidence/r1-2026-12-25.md#проверка-b5c7c74-и-отказ-до-измерений-m14)
порог 600 секунд сработал перед вызовом M14. На этом пути повышение
тайм-аута задания не меняет срок подписанного предложения.

1. Сверьте ревизию, попытку, исходные счётчики шага 26 и
   `failure_sites`. Для отказа на строке 45 `serving_retention.py`
   в этой версии предыдущая проверка истечения уже пройдена.
   Отсутствие `M14_report_start` означает, что измерений M14 нет.
2. Сравните разницу UTC между стартом M23 и шагом 26, затем смещение
   `M14_fresh` в самом шаге 26. Внутри этой суммы уже учтены передача
   кластера, M13 и переход. После отказа подтвердите `stop_sql=pass`
   и очистку 4/4. Не объединяйте результаты разных попыток.
3. До следующей кампании проверьте [одноразовую передачу из M05](original-producer.md).
   Целевой путь запускает независимые `shared` и `serving` после подтверждения
   остановки источника. Оба должны принять один и тот же подписанный кандидат
   и исходный срок. Нужны [допуск и доказательство прав](store-access-proof.md),
   проверенная защищённая ревизия и отдельное подтверждение получения
   каждого результата. В текущем запуске этот путь не исполнялся.
4. При отсутствии допуска или непроверенном результате остановите выпуск.
   Не выдавайте второе предложение, не продлевайте срок и не подменяйте
   исходные отчёты автономными проверками.

## Проверка сохранённых ресурсов контроллера перед M13, M14 и M15

При отказе на шаге `serving-api-bootstrap` ответственный за запуск проверяет
профиль и ревизию этой попытки. [Проверка контроллера](../../mlsecops/controller_bootstrap.py)
до пакетного чтения сверяет адреса с профилем, проверяет владельца и
идентификаторы в маркере. Неполный список допустим только при `ready=false`
для продолжения прерванного создания.
[Пакетное чтение](../../mlsecops/kube_resource_readback.py) передаёт только версию
API, вид, пространство имён и имя каждого объекта. Порядок ответа не важен.

- При `controller_workspace_mismatch` или `controller_resource_inventory_invalid`
  проверьте принадлежность рабочего каталога, профиль и полноту сохранённого
  списка. Не переносите маркер между профилями или попытками.
- При ошибке чтения, неполном ответе или `controller_resource_identity_or_spec_changed`
  остановите приёмку. В закрытой среде сверьте уникальный идентификатор (UID),
  метку владельца, признак удаления и все поля тела с учётом типов. Из сравнения
  тела исключены только `metadata` и `status`. Не публикуйте объекты, не правьте
  маркер вручную и не применяйте замену для обхода отказа. Подтвердите очистку
  и устраните причину до новой попытки.

При повторном чтении перед обновлением контроллер сверяет объект с сохранённой
версией. Смена UID, владельца, адреса или тела, а также начало удаления
прерывают операцию. Для разрешённого `replace` нужны сохранённый UID и
актуальная `resourceVersion`. Ответ с чужим UID не попадает в маркер.

Контроллер сохраняет `ready=true` только после успешной финальной сверки.
При её отказе, в том числе во время подготовки M23, последняя запись должна
содержать `ready=false`. Уже выполненные изменения при этом не откатываются.
Если после такого отказа видите `ready=true`, остановите запуск и передайте
владельцу ревизию и этап отказа. До продолжения проверьте весь набор объектов
и их принадлежность. Не исправляйте статус вручную.

Автономно запустите
`python -B -W error -m unittest scripts.controller_bootstrap_readback_qualification`.
На синтетических профилях один вызов `verify_saved` требует один запуск
`kubectl` вместо 5 для serving и вместо 10 для publisher и scorer вместе.
Пустой список при прерванном создании не требует запуска. Каждая проверка
читает заново. Чтения перед созданием и заменой остались отдельными.
Один процесс может выполнить несколько запросов к серверу и не гарантирует
атомарного снимка. Выигрыш во времени на стенде не измерялся. Срок 1 800 секунд
и минимальный остаток 600 секунд перед каждым этапом сохранены.

## Проверка M13-M17 на одной модели

В [совместном задании](../../.github/workflows/serving-consumer.yml)
шаг `consumer_native` использует `with-recovery with-isolation`.
Он получает квитанцию M05 от шага `isolation` в переменной
`M05_ORIGINAL_RECEIPT` и возобновляет уже зафиксированное предложение.
Только `with-recovery` соответствует отдельной проверке без ранее созданного
предложения. Без аргументов запускается отдельный сценарий M13, M14 и M15.
Все варианты требуют одноразового GitHub-hosted runner. Задание не использует
секреты приватного хранилища и не публикует архивы.

1. Убедиться, что прошли проверки исходных данных и оценки, а исходный
   кластер удалён по подтверждённым идентификаторам. Не запускать второй
   процесс для уже зарезервированного предложения.
2. Драйвер проверяет закреплённое предложение и формирует закрытые пакеты кандидата,
   исходных отчётов и проверочной выборки. [Сценарий восстановления](../../scripts/ci_recovery_campaign.py)
   на этом же источнике выполняет [M16](m18-canary-primary.md) и
   [M17](m18-recovery-primary.md). Используется одна попытка и один набор
   контрольных сумм. Если проверка источника или срока не проходит, нельзя
   создавать заменяющее предложение в этой попытке.
3. Драйвер проверяет остановку обоих хранилищ перед выдачей порта 15440
   новому потребителю. После остановки обязательны штатные отчёты M16 и M17
   и два отдельных архива первичных данных.
4. В новом хранилище потребитель открывает ранее подготовленные пакеты,
   проверяет M13, M14 и M15. До каждого этапа требуется запас не менее
   600 секунд. Весь срок предложения сохраняется равным 1 800 секундам.
5. После очистки и удаления временной копии проверить все три архива.
   Общий источник определяется по подписанным материалам архива обслуживания.
   Оба остальных архива обязаны пройти повторную проверку с этим источником,
   номером попытки и исходными контрольными суммами. Файл
   `.runtime/ci-serving-native/recovery-private.json` связывает M02, M03,
   M07 и M13-M17. Его статус остаётся `inconclusive` до полной приёмки M18.

Команду выполняет только подготовленный шаг `consumer_native`. Не запускайте
её вторично в той же попытке и не копируйте квитанцию вручную.

```sh
GITHUB_OUTPUT="$GITHUB_WORKSPACE/.runtime/evidence/consumer-outputs.private" uv run --locked python -B -W error -m scripts.ci_serving_native with-recovery with-isolation
```

Чтобы подтвердить прохождение прежней границы, проверьте положительный
счётчик M14 после M13 в результате основного шага этой попытки.
Один только `stage=M14` этого не подтверждает. Между первой проверкой
резерва и измерением выполняются проверки пакетов и повторный контроль срока.

После успешного запуска проверить `stage=complete`, очистку потребителя
4/4 и отдельные шаги остановки и повторной проверки. Только первый результат
основного запуска содержит `recovery.same_candidate=true`,
`recovery.original_reports=8`, `M16=8`, `M17=10` и `release_ready=false`.
Нулевые счётчики отдельной команды очистки не заменяют основной результат.

| Этап отказа | Действие оператора |
| --- | --- |
| `traffic`, `rollback`, `restore` | Проверить этап исходного сценария M16 или M17. Дождаться остановки хранилищ. Сохранить отказ, без выдачи допуска потребителю. |
| `restore_cleanup` | По маркерам владельца подтвердить остановку цели и источника. Не останавливать процессы по одному номеру порта. При неясной принадлежности передать инцидент владельцу. |
| `M13`, `M14`, `M15` | Сверить запас времени и последнюю подтверждённую фазу. При истечении времени не менять часы и срок. Зафиксировать последнюю успешную проверку и результат очистки. |
| `joint_replay` | Сверить исходную попытку, подписанное предложение и полноту всех трёх архивов. Не заменять отсутствующий файл объектом из другого запуска. Сохранить отказ и идентификатор задания. |

## Сверка с критериями M18

До запуска инструментов стенда шаг `criteria` закрепляет
[ожидаемые имена и отказы](final-evidence.md) на исходном коммите.
После успешных `consumer_native`, `stop_sql` и `consumer_cleanup` задание
передаёт прежнюю сумму как `M18_CRITERIA_SHA256`. В версии `23c2868`
сверка одиннадцати отчётов выполняется отдельной командой

```console
uv run --locked python -B -W error -m scripts.m18_criteria verify
```

Оператор проверяет совпадение `criteria_sha256` с начальным значением.
Базовый набор включает 11 уникальных отчётов. Источник предоставляет
M01, M02, M03, M04, M07, M20. Три раздельных архива предоставляют M02, M03,
M07, M13, M14, M15, M16, M17. Для трёх пересечений сверяются исходные байты.
Отдельно проверяются идентификаторы, состояние тестов, отрицательные исходы
и ключи артефактов. Это дополнение к полноценному повторному чтению архивов.

Начиная с `0827428` шаг `intake_complete` выполняет M21 до снятия кластера
и до выдачи предложения. После очистки [функция finish](../../scripts/ci_intake_campaign.py)
вызывает ту же сверку и проверяет двенадцатый отчёт M21 по отдельному архиву.
В этой версии итоговое поле `checked` должно включать все 12 записей.
Требуйте подтверждения `digest_substitution=rejected` на шаге M21.
Отсутствие отчёта нельзя компенсировать результатом другой попытки.

При `criteria-cases` сверить состав сценариев указанного этапа с версией кода.
При `criteria-artifacts` проверить, какой профиль выпуска использован.
При `criteria-negative-outcomes` проверить точную причину отказа. Остальные
ошибки требуют закрытой проверки владельца, версии, структуры и наличия всех
материалов. Сначала убедиться в завершении очистки. При несовпадении остановить
продвижение и передать владельцу номер попытки и этап без исходных пакетов.
Старые отчёты с PID в имени сценария не переписывать.

## Local implementation plan

1. Write orchestration negatives first: authority/pin forwarding, foreign inputs,
   actual freshness, owned SQL, transition order, independent failure cleanup,
   retained primary/context lifetime, output and environment privacy.
2. Reuse existing readers and ownership helpers without changing them. Snapshot
   and restore gate environment; keep GITHUB_OUTPUT and fd 1/2 private. Preserve
   exact original report pins, source identity and stopped producer SQL pin.
3. Measure statements and branches separately for the new driver; run Ruff,
   format and documentation checks, then commit only these three new files.

## Hosted caller interface and prerequisites

The parent workflow owns runner provisioning and scheduling. The following are
hosted commands, not instructions to launch local infrastructure:

```sh
python -B -m scripts.ci_serving_native
python -B -m scripts.ci_serving_native cleanup
```

The Python boundary is `execute(root, cleanup=False)`. It returns the closed public
projection; the CLI emits that projection and returns 0 only on component success.
The lower-level `run(root, producer, progress)` assumes the caller has installed
the same private-output and environment boundaries; ordinary callers use execute.

Required: an exclusively owned Linux GitHub-hosted runner, `GITHUB_ACTIONS=true`,
`RUNNER_ENVIRONMENT=github-hosted`, repository/run ID/attempt/job environment,
clean exact checkout, and the existing `trusted-mlsecops:dev` image resolving to
the pinned source image ID. There is no image rebuild, candidate replacement,
parallel cluster use or cross-job transport here.

`root/.runtime` must contain the original producer workspace, working owned SQL,
the exact completed M02/M03/M07 reports and their original primary files, original
trust private key `keys/trust.pem`, and producer cluster recovery witness. The
driver calls existing `ci_producer_cluster.cleanup` before opening the proposal
window. An existing proposal report or a nonempty `release-proposals` refuses a
second proposal. The original trust key is copied only by the approved candidate
materializer; no signing trust root is regenerated.

## Execution and private files

1. Verify hosted/source/owner guards and producer cluster cleanup. Run the ordinary
   proposal qualification once, freeze its original files, and use the frozen
   reader's exact candidate/source/image identity as authority.
2. Seal candidate, upstream receipts and validation with existing helpers, all
   phase M13. Read only the signed manifest's validation descriptor through the
   producer publisher client. Keep the one ephemeral AES (Advanced Encryption
   Standard) key in process memory; transport context and ciphertext/manifest pins
   remain separate trusted caller arguments, never artifact-derived authority.
3. Stop producer SQL and record its stopped-state pin privately. Materialize the
   candidate and attach upstream reports/CAS (content-addressed storage). Keep
   both contexts open until cleanup and primary retention finish.
4. Explicitly call `storage_pki.initialize(state)` for new consumer SQL TLS
   (Transport Layer Security) credentials. This is separate from the original
   release trust root. Begin Lifecycle, bootstrap SQL at 15440, verify distinct
   workspace/container and exact storage pin, then import candidate and validation
   once through their approved owned-target importers. No imports run after M13.
5. Create the existing serving retention receipt, start M13, and run ordinary
   `acceptance.report(gate, "local-cpu", root, state=state)` for M13/M14/M15.
   Require the matching gate, status pass and integer exit code 0. Preserve exact
   JSON report/admission pins. Between gates use only Lifecycle M13 and M14
   transitions; consumer SQL stays live with the same pin.
6. Verify all four Lifecycle cleanup results while contexts still exist, check
   the unchanged producer stopped pin, and call `ci_serving_retention.retain`.
   After both contexts exit and the consumer path is gone, independently replay
   the exported archive with the original external arguments. Recheck source and
   producer stopped pin. Do not use the older M23-dependent aggregate join.

Private durable driver files live under `.runtime/ci-serving-native`: failed or
successful original M13/M14/M15 reports, `producer-offline.json`,
`retention-private.json` with independent replay arguments/index pin, and the
bounded `retained` archive. Lifecycle witnesses remain separately under
`.runtime/ci-serving-recovery`. Keys and envelopes are not serialized by this
driver. The existing candidate exporter may retain its private plaintext archive;
all transfer artifacts and metadata remain private.

Dependency output, Python stderr/stdout and inherited child fd 1/2 use existing
`ci_consumer_native.private_output`, with actions `serving-run`/`serving-cleanup`.
`GITHUB_OUTPUT` points at
`.runtime/evidence/ci-serving-native-github-output.private`. No workflow artifacts
or public job outputs carry these files. The complete process environment is
snapshotted and restored, including newly introduced gate pins. Each gate receives
the exact original proposal/demo pins; M14/M15 also receive raw keys/trust file
hashes, not freshly signed registry identities.

Public output has only `status`, fixed `stage`, fixed M13/M14/M15 `gate_counts`,
and `cleanup_counts={required:4, verified:0..4}`. Counts alone do not establish
native acceptance. No source/image/container IDs, pins, receipts, envelopes,
exception text or logs are emitted. A private-output close/restore error still
returns fail, even if gate and resource operations completed.

## Failure and recovery

All original transport, proposal, source approval and policy deadlines remain.
After bootstrap and before every gate the driver reuses current-time frozen
checks and transport-context windows, then calls serving retention preflight
with its unchanged 600-second minimum immediately before the gate. The trio may
not fit the original 1800-second proposal window; that is refusal, not renewal.
Historical replay grants no operational window or release authority.

A gate or inner operation error attempts cleanup before contexts exit. An outer
handler retries durable ownership cleanup on entry/exit errors and after consumer
files are gone. The original exception/stage survives cleanup failure. Before
Lifecycle.begin, missing witnesses remain unverified; no resources are adopted.
Producer SQL is stopped on an earlier failure, or its previously captured stopped
pin is checked without stopping/restarting it again. The parent still needs its
always-cleanup for producer failures before driver guards/prerequisites succeed.

The cleanup CLI gets run owner and exact current source/image independently,
loads the existing Lifecycle, and verifies its separate producer offline record.
Missing/foreign witnesses, changed owner/source or incomplete absence fail. Do not
reset records, refresh IDs, delete by name, repeat a proposal, or rerun imports to
repair ambiguity. Preserve private evidence and escalate to the runner owner.
SQL cleanup retains the approved stop-only contract; the disposable hosted runner
owns eventual container/volume/network disposal. Partial imports may have written
the new owned SQL before a later rejection; cleanup is not transactional rollback.

Rollback removes the new workflow caller integration; existing production modules
and legacy gate contracts are unchanged. The later native trio result above
does not establish private cross-job handoff or full same-candidate M18 acceptance.

## Qualification

Use pinned Python 3.12.15 and the repository lock. These commands run offline
qualification fixtures only, not infrastructure. The combined preflight order is:

```powershell
uv sync --locked --no-build --python 3.12.15
uv run --locked python -B -W error -m unittest scripts.ci_recovery_campaign_qualification scripts.ci_serving_native_qualification scripts.ci_serving_job_qualification scripts.ci_serving_recovery_qualification scripts.ci_serving_retention_qualification scripts.serving_campaign_qualification
```

The driver suite uses strict boundary fixtures, real file I/O, original driver
control flow and real private FD capture. It blocks subprocess/network entry
points. Existing transfer/SQL-import cryptographic qualifications run separately;
the combined suite also exercises the real lifecycle and signed retention readers.
Fixtures patch actual imported helper objects, not only `sys.modules` aliases.

## If the preflight reports low branch coverage

On 24 December 2026 [attempt 51649807015](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/51649807015/job/159652682721)
finished both suites (131 and 76 tests) and refused to start the runtime.
The workflow measured the shared driver but omitted the cross-job receiver
suite. A focused Windows run reproduced 26 of 28 branches for
`ci_serving_native.py`. It missed the separate cleanup owner check and the
stopped receiver's SQL observation.

1. Identify the failing module in the preflight log. If the build step was
   skipped there is no container from this attempt to recover.
2. Run the combined command above from the exact revision. Include
   `ci_serving_job_qualification` in the same coverage process as the native
   driver. Check the five module names and both counts for each module in
   [the workflow](../../.github/workflows/serving-consumer.yml).
3. Keep the 95% floor for both lines and branches in every module. A focused
   run of the two driver suites executed 44 tests and covered 28/28 native
   branches plus 4/4 receiver branches. The hosted preflight must still pass.
4. On failure retain the failed attempt ID and stop before provisioning. After
   provisioning, verify both ownership-based cleanup steps even if a gate
   fails. Never use a different run's receipts to complete the original run.
Verified locally with Python 3.12.15: 20 driver tests passed, including 25 injected
failure boundaries through the same pipeline. The ordered combined preflight
passed 73 tests in 227.402 seconds. Branch-enabled coverage measured each
production module separately, with no excluded lines:

| Module | Statements | Branches |
| --- | --- | --- |
| `ci_serving_native` | 225/225 (100%) | 24/24 (100%) |
| `ci_serving_recovery` | 202/202 (100%) | 14/14 (100%) |
| `ci_serving_retention` | 166/166 (100%) | 32/32 (100%) |
| `serving_campaign` | 93/93 (100%) | 12/12 (100%) |

The initial driver absence and the original-pin/inner-cleanup regressions were
observed RED before implementation/fixes. A controlled actual-time check rejects
1200.01 against original expiry 1800 through the existing conservative clock.
Module entry, cleanup after context deletion, primary exception preservation,
partial cleanup, private output exit failure and complete environment restoration
are exercised. Full Ruff check and format-check passed (1137 files); docs check
passed (1197 files, 394 Markdown documents, 2798 local links).

These are controlled local qualifications and author self-review, not independent
review or a hosted M13/M14/M15 run. No Docker/WSL/Kubernetes/SQL/native CI process,
network request, external model, workflow change, publication or push was used
in that author's qualification.

## Parent integration and hosted playbook

Parent repeated the same 73 tests on Python 3.12.15: pass in 220.251 seconds,
with the four per-module statements/branches results above. Separate driver
review approved exact author commit `7e4840d9fcba8ad98c086e17572380d649f9b1ca`.
Workflow review and static checks confirmed 14 ordered steps, 12 valid Bash
blocks and five parsed Python blocks. This is not a hosted trio result.

The [workflow](../../.github/workflows/serving-consumer.yml) uses a public
standard disposable `ubuntu-24.04` runner. It prepares the pinned CPU image,
producer cluster and SQL, runs original M01/M02/M07, verifies producer cluster
cleanup, then calls this driver. Two independent `always()` steps stop source
SQL and invoke this driver's recorded consumer cleanup. It publishes no
artifacts or candidate pins; dependency output and GITHUB_OUTPUT stay private.

From the reviewed source commit in a clean checkout, the existing repository
owner can start the scoped workflow without altering main:

```powershell
git status --short
git rev-parse HEAD
git push origin HEAD:refs/heads/qualify/original-serving-consumer-native
gh run list --repo Abrakadabra124/trusted-mlsecops-platform --branch qualify/original-serving-consumer-native --workflow serving-consumer.yml
```

Require an empty status, then verify the run's exact `headSha`. Do not force-push
over a different attempt or repeat dispatch after an observer timeout. Read
the same run again; the [consumer observation runbook](ci-consumer-native.md) explains this case.
Accept only terminal success with the driver's final `stage=complete`, all three
gate counts, cleanup `required=4, verified=4`, successful separate cleanup CLI,
and verified source SQL shutdown. A missing/skipped/failed step remains refusal.
Record exact source, run/job, durations and the closed projection; keep raw logs,
pins and primary archives private. The 60-minute job limit and original
1800-second proposal/600-second phase requirements remain unchanged.

The native trio runs inside one job. Private transport between jobs, M18
acceptance and R1 release remain open. Retained files survive consumer
deletion on the runner; a separate private lifecycle is still needed to preserve
them after runner disposal.
