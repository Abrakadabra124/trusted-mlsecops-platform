# Финальная проверка evidence M18

[Ранбук M22](m18-review-primary.md) описывает отдельный архив матрицы и двух независимых испытаний. Передача исходной ссылки в черновик требует проверенного плана, подписанного решения и полного комплекта оригиналов.

M18 читает результаты M01-M17 и M19-M23 одного frozen candidate.
Входом служат оригинальные acceptance JSON, исходные материалы и внешние
pins SHA-256. Диспетчер находится в [acceptance.py](../../mlsecops/acceptance.py),
проверка в [final_evidence.py](../../mlsecops/final_evidence.py).
Она работает офлайн после сбора evidence и teardown.

Успешный результат имеет `scope=frozen-candidate-synthetic-lab`,
`release_ready=false` и `production_authorized=false`.
[Условия M18](../acceptance.md#m18) требуют независимый review, полный
inventory, image policy, coverage и governance. Все эти материалы обязательны
для `pass`. Утверждения о реальных испытаниях следует брать из конкретного
проверенного пакета. Unit fixtures подтверждают работу проверяющего кода.

## Порядок и существующие контракты

Для M13/M14/M15 [collector исходных serving packets](m18-serving-primary.md)
подключён после обычного offline replay всей тройки: capture сохраняет оригиналы,
следующий шаг replay использует только content-addressed объекты и те же внешние
pins. Результаты отдельных попыток приведены в [ранбуке потребителя](ci-serving-native.md).
[Сборщик M23](m18-security-primary.md) подключён к capture и replay в
`storage-recovery.yml`. До измерений закрепляются 136 критериев и 20 имён
артефактов. Для четырёх изменяемых путей ключом служит назначение файла.
Предыдущие результаты не подтверждают новый контракт. Итоговая проверка
требует оригинальные отчёты всех 22 проверок одной попытки.

### Исходные материалы M08 и M09

Сборщик [m18_adversarial_retention.py](../../scripts/m18_adversarial_retention.py)
сохраняет первичные файлы двух уже выполненных проверок. M08 требует исходные
251 файл, M09 - 28 файлов. К ним добавляются неизменённые отчёты, receipt
предсказаний проверяемого кандидата, перечень исходников контрактных тестов
и сами исходники. Этот шаг не запускает обучение и не создаёт новый verdict.

Для M08 `campaign` означает hash исходного файла вместе с LF, а для M09 - hash
canonical JSON. Сборщик сохраняет это различие. Canonical manifest M08
восстанавливается из фиксированного перечня файлов исходного эксперимента
и принимается только при совпадении с уже опубликованным `primary_materials`.
Перечень проверок берётся из исходников и фиксированной матрицы атак,
а candidate/evaluation/model сверяются с исходной подписанной заморозкой.

### Если сохранение M09 прервалось, а после очистки получен material-missing

1. Начните с первой ошибки в шаге сохранения. [В попытке на ef6ac42](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/49018521821/attempts/1) испытания M08 и M09 прошли, а шаги 20 и 60 завершились ошибкой. Остановка базы и удаление кластера подтверждены. В журнале первого сбоя причина не раскрыта.
2. Для воспроизведения запустите из корня проекта `python -B -W error -m unittest -v scripts.m18_adversarial_retention_qualification`. Тест с локальным генератором из `data.lock` создаёт 14 000 строк. Файл `train.json` с переводом строки занимает 1 337 589 байт. На прежнем коде чтение файла с ограничением служебного документа в 1 048 576 байт заканчивается `artifact_too_large`. Последующее отсутствие материала в архиве не доказывает ошибку в проверке модели.
3. Сборщик читает `train.json` и `request-0.json` из фиксированного списка M09, а также `candidate-binding.json` M08 и M09 с тем же пределом 16 МиБ, что у исходного проверяющего модуля и архивного чтения. Ограничение для документов сохраняется. К каждому файлу применяется сверка SHA-256 исходных байтов. Тест проверяет изменение одного байта, превышение лимита на один байт и повторную проверку без рабочего каталога эксперимента.
4. При новой ошибке сохраните номер попытки, идентификатор проверки и безопасный код причины. Не публикуйте содержимое запросов и ответов. Проверьте два шага очистки. Восстанавливайте только подтверждённую копию этой попытки. Если её нет, требуется новая попытка с начала и повторное чтение после очистки. Откат кода выполняйте отдельным коммитом с сохранением запрета выпуска. Нельзя дополнять старый архив файлами следующей попытки.

### Порядок выполнения в CI

В [общем workflow](../../.github/workflows/storage-recovery.yml) producer шага
`adversarial` выдаёт отдельные hashes M08/M09. После сохранения подписанного
proposal выполняется `python -B -W error -m scripts.m18_delivery_freeze retain-m08-m09`.
После подтверждённой остановки SQL и удаления кластера выполняется та же команда
с `replay-m08-m09`. Обе команды требуют `M18_FREEZE_SHA256`,
`M08_REPORT_SHA256` и `M09_REPORT_SHA256` из исходных шагов. Не пересчитывать
внешний pin по изменённому файлу для обхода отказа.

При отказе проверить наличие исходного campaign и совпадение hashes. Отсутствие,
изменённые байты, неполная матрица, другой candidate или небезопасный путь
прерывают проверку. После успешного retain replay читает content-addressed
архив `evidence/M18-objects`, поэтому исходные рабочие файлы эксперимента
не требуются. Повреждение архива остаётся отказом, даже если оригиналы доступны.
Восстановление возможно из доверенной копии с прежними hashes либо новым полным
запуском. Эти данные остаются приватными в `.runtime`, в публичный репозиторий
попадают только код, инструкции и очищенные результаты.

Тесты используют явно обозначенные simulated packets, включая удаление
оригиналов, порчу архивного объекта, смену candidate и неполный набор проверок.
Native replay этого нового сборщика пока не подтверждён. Workflow проверяет
отдельно statements и branches с неизменным порогом не менее 95%.

14 ноября 2026 года на ревизии `36de69f` runner после остановки SQL и удаления
кластера повторно прочитал первичные материалы M01, M02, M03 и M07 одного
кандидата `d080acaa259bf2ebe1da6280a37ee1bd8fe12652d730bfa246adce67290e04ce`.
Квитанция заморозки имеет SHA-256
`095cdb1184c8566753b7c0417d11f508da874e1011881b2821ad8ee8a460eafe`.
M03 проверил 36 случаев файловой целостности, 367 проверок хранилища,
26 проверок конвейера и две интеграционные связи. M07 выполнил 97 проверок
при оценке на 3 000 строках. Хеши четырёх повторно прочитанных отчётов совпали
с хешами исходных байтов в сводке из 12 этапов. Итоговая карта вернула
`inconclusive` и перечислила десять отсутствующих отчётов.
[Измерения, очистка и повторная проверка в GitHub Actions](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/43558302379/job/132336055064).

Для промежуточной карты достаточно существующей сводки
`scripts.delivery_candidate` в `state/evidence/delivery-candidate.json`,
её независимо полученного hash в `M18_DELIVERY_SHA256` и оригинальных
отчётов или строк JSON из workflow, сохранённых в `evidence/Mxx.json`.
При запуске без `M18_INDEX_SHA256` M18 сверяет receipt, source, доступные
candidate bindings и исходные bytes. Для опубликованной строки он убирает
только `report_sha256`, восстанавливает canonical JSON плюс LF и сверяет
оба hashes с внешним receipt. В `diagnostics` перечислены `receipt_matched`,
`missing_receipts` и `unavailable`. Даже 22 совпавших receipt дают только
`inconclusive/2`, подмена даёт `fail/1`. Полная проверка всегда имеет
приоритет, если передан `M18_INDEX_SHA256`.

1. Зафиксировать clean Git commit, source fingerprint, worker image, data.lock
   и отдельно проверенный план критериев. Внешний владелец сохраняет hash плана.
2. Выполнить существующие gates в workflow на одном candidate. Сохранить
   исходные bytes каждого отчёта и его hash при завершении producer.
3. Сохранить исходный `storage-demo.json`, `storage-trust.json`,
   `trusted-keys.json` и `evidence/release-native.json`. Сохранить policy
   envelope и полный package, который возвращает действующий
   `release_bundle.load`. Каждый материал сохраняется с его исходным
   представлением.
4. Завершить M22 через существующий independent-review intake, исполнение
   двух challenge и reviewer decision. Собрать governance и подписанный review.
5. После teardown выполнить M18. Отсутствующие gates и материалы дают
   `inconclusive/2`. Подмена, чужой candidate, противоречие или failed gate
   дают `fail/1`. Отчёт содержит отдельные диагностические причины по gates.
6. Сохранить M18 вместе с внешними receipts producer. Только отдельный
   release процесс проверяет актуальные authority windows, выпускает
   release assurance и получает явный approval.

M10 проверяется в существующем режиме
`T13-pre-promotion-mechanism-actual-refusal-separate-controlled-authorization`.
Его actual candidate должен получить `release_assurance_required` при
sequence 0. Controlled promotion имеет отдельный subject и sequence 1.
M18 читает этот предшествующий M10, проверяет его привязку к original
proposal и состояние. Вызовов M10 или release authorization из M18 нет.
Это устраняет зависимость M10 от ещё отсутствующего M18.

При проверке полного `M18-index.json` агрегатор повторно проверяет те же
19 наблюдений M10, что и runner после очистки. Если при наличии исходного
пакета хотя бы одна подписанная квитанция отсутствует или относится к другому
событию, M10 выпадает из `verified_gates`, а M18 завершает работу с `fail/1`.
Сохраните исходный индекс и сверяйте пару событий с квитанциями по номеру,
времени и ссылке на предложение. Для восстановления возьмите исходные байты
из того же запуска и сверьте их с хешем, зафиксированным при сборе.

## Доверие к pins

`M18_INDEX_SHA256` и `M18_PLAN_SHA256` передаются через независимо
контролируемую среду job. Их нельзя вычислять из присланного архива прямо
перед проверкой и считать доказательством происхождения. Владелец producer
должен подтвердить job/run, commit, чистоту checkout и точные hashes при
сборе. Сохранённый receipt должен связывать эти факты с ожидаемым workflow.
Самостоятельно созданные ключи и hash файла подтверждают только внутреннюю
согласованность такого файла.

План утверждается отдельно до запуска. Он фиксирует полный перечень gate
IDs, case IDs, artifact names, ожидаемые причины отрицательных M02/M03,
reviewer public key, список security-critical модулей и разрешённый
package coverage. Индекс связывает окончательные reports и governance.
Проверяющий доверяет происхождению этих внешних pins и хранению reviewer
key. Личную независимость reviewer подтверждает владелец процесса.

Ключ reviewer должен отличаться от всех lab keys и от publisher, assessor,
approver из promotion policy. Используется существующий DSSE
(Dead Simple Signing Envelope, подписанный конверт) с Ed25519.
В реализации применены `signing.verify` и `release_policy.checked`.

## Формат входов

После успешного M10 шаг `promotion` передаёт хеш исходного отчёта через `M10_REPORT_SHA256`. После очистки runner повторно открывает отчёт, первичный файл `M10-promotion-primary.json` и квитанцию предложения. Проверяются исходная причина отказа, отсутствие изменений журнала после обоих обращений, подписи двух событий аудита и двух квитанций их доставки, ожидаемые причины 13 контролируемых отказов и единственная запись при повторной подаче разрешённого контрольного запроса. Для ручного повтора с этими материалами передайте также `M10_OUTCOME=success` и первоначальный хеш. Если M10 не дошёл до успешного результата, более ранние отчёты остаются доступны для проверки. Запись `verified_source_reports.M10` появляется только после успешного повтора. При расхождении сравните исходное предложение, номера событий и интервалы доставки в частном пакете соответствующего запуска. [Офлайн-проверка M10](../../scripts/m18_promotion_replay.py).

На ревизии `19ebc41` ранняя версия общего запуска дошла до M12, где проверяющий отклонил неполную матрицу результатов (`M12_native_cases_incomplete`). GitHub завершил задание с ошибкой. Шаг очистки остановил исходный SQL в 04:47:30 UTC и подтвердил удаление кластера в 04:47:31 UTC. В 04:47:32 UTC отдельный шаг успешно перечитал подписанные материалы и сверил исходные отчёты M01 и M02. Хеши отчётов равны `1dd5852c385f52190b33632366dcfbf4537339c61d172f36ad331d43c0965cd9` и `c75cbc70db96b9e7ac4ff05e36593973bc235ec30e4e8eabd68e905766e4a961`. Это подтверждает работу офлайн-проверки и при отказе следующего этапа. [Результат задания и состояние каждого шага](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/43556084545/job/132329130990).

В `storage-recovery.yml` шаг `m18_freeze` выполняется сразу после формирования предложения. Он получает от предыдущего шага SHA-256 четырёх файлов, читает исходные объекты через роль `serving`, проверяет подписи, происхождение данных, модель и оценку. Пакет остаётся в приватном временном хранилище runner. Хеш файла `M18-frozen-inputs.json` передаётся следующему шагу средствами GitHub Actions.

После подтверждённой остановки SQL и удаления Kubernetes команда `python -m scripts.m18_delivery_freeze replay` повторяет проверку по сохранённым байтам. Для воспроизведения ей нужны исходный чистый checkout, тот же каталог состояния и `M18_FREEZE_SHA256` от шага захвата. При отказе проверьте принадлежность хеша той же попытке, исходный `data.lock` и наличие объектов по их хешам. Успешный повтор подтверждает сохранность подписанных материалов. Для решения M18 по-прежнему нужны отчёты 22 дочерних проверок и независимый review.

Шаги `foundation` и `intake` передают также `M01_REPORT_SHA256` и `M02_REPORT_SHA256`. При повторном чтении проверяются исходный отчёт и первичный файл каждой проверки. Инвентарь и образ M01 сверяются с замороженным окружением, а строки и хеши M02 с подписанным происхождением данных. Перечень 10 проверок M01 и 44 проверок M02, включая точные причины отказов, закреплён в [контракте](../../policies/m18-foundation-intake.json) до запуска. Расхождение причины отказа требует разбора конкретного случая, даже если команда вернула ненулевой код.

Шаг `evaluated` фиксирует SHA-256 отчёта M07 сразу после независимой оценки. После остановки SQL и Kubernetes тот же replay использует `M07_REPORT_SHA256`. Оператор сверяет запись `verified_source_reports.M07` с хешем исходного отчёта. Проверяющий читает подписанную оценку и оригинальные файлы `contracts.json`, `native.json` и `budget.json` из каталога `evaluation-gate/<campaign_id>` этой попытки. Он сопоставляет результат каждого теста, метрики качества по срезам, доверительные интервалы и учёт обращений к holdout. Исходный отчёт хранит ссылки на запись кандидата, метаданные, манифест разбиения, подписанную оценку и квитанцию резервирования.

Если после очистки расходится хеш, сохраните отчёт и каталог этой попытки для разбора. Сначала сверьте идентификатор кампании и хеш от шага `evaluated`, затем проверьте присутствие каждого файла на исходном runner. Расхождение метрик с подписанной оценкой или пропущенный случай блокируют приёмку. После утраты исходных файлов для новой попытки нужен полный запуск с новой фиксацией кандидата.

Из того же шага передаётся `M03_REPORT_SHA256` для отчёта об исходной целостности данных. После остановки SQL проверяющий заново читает `M03-filesystem.json`, `M03-storage.json` и `M03-pipeline.json`. Для каждого компонента он строит словарь, в котором ключом служит идентификатор случая, а значением пара ожидаемого и фактического исходов. SHA-256 канонического словаря должен совпасть с заранее зафиксированным [контрактом M03](../../policies/m18-integrity.json). При подготовке контракта результаты 429 компонентных случаев совпали между двумя исходными запусками. Два интеграционных случая зависят от текущего кандидата. Их значения проверяются по подписанным ссылкам на набор данных, lineage, одобрение и хеши разбиений этой попытки. [Первый набор исходных наблюдений](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/43553648263/job/132321493649), [второй набор и хеши](../evidence/privacy-to-recovery-09518db.md).

### Offline-проверка шести запусков M06

Шаг `repeated` вычисляет SHA-256 файла `evidence/M06.json` сразу после успешного штатного M06. После остановки tracking, SQL и Kubernetes команда `python -m scripts.m18_delivery_freeze replay-m06` получает два значения от предыдущих шагов той же попытки: `M06_REPORT_SHA256` и `M18_FREEZE_SHA256`. Ранний replay M01/M02/M03/M07 выполняется отдельным шагом со своим условием очистки. При отказе или пропуске M06 ранние отчёты всё ещё можно проверить.

Штатная кампания сохраняет шесть наборов байтов модели, вектора и метаданных: три базовых обучения и по одной мутации seed, обучающих данных и окружения. От каждого прогона остаются привязанный к модели протокол предсказания и результат обратного чтения из MLflow. Для исходного подписанного кандидата сохраняется седьмой вектор, полученный при повторе запроса оценщика. Полный M18 читает эти материалы по хешам. На 3000 строках holdout он восстанавливает запросы и ответы, пересчитывает average precision, максимальные расхождения, результаты мутаций и все 19 случаев. Контракт допускает расхождение вероятностей до `1e-6` и average precision до `1e-4` включительно. Временная граница проверки локального разрешения на данные привязана к зафиксированному завершению M06.

В журнал выводятся `verified_source_reports.M06`, пересчитанные `reproducibility_metrics` и `release_ready=false`. Успех подтверждает наблюдения этой попытки в профиле local-cpu. Старый отчёт без исходного вектора подписанного кандидата или обратных чтений tracking недостаточен для этой проверки. Для повторной сверки после удаления runner требуется сохранить исходные объекты и отдельно переданные хеши в рамках процесса хранения evidence.

Все пути ниже относительны к явно указанному state. JSON хранится в UTF-8.
Хеш исходного файла включает завершающий перевод строки. Для объектов,
чей действующий producer считает `digest(canonical(value))`, сохраняются
именно bytes `canonical(value)`.

У M19 способ проверки `public_keys` зависит от производителя. Отдельный запуск хеширует полный файл с завершающим LF. В общем задании M19 и M17 хешируют канонический JSON. В этом случае M18 также сверяет полный хеш файла из записи владельца, хеши остальных трёх входов, идентичность хранилища и исходную привязку четырёх экземпляров. Для разбора расхождения сохраните обе формы реестра и исходный пакет `fleet_inputs`.

### Как зафиксировать критерии до измерений

Ответственный за запуск работает с чистой копией точного коммита и
зафиксированными зависимостями. Для подготовки списка достаточно Python 3.12.15
и Git. Локальный запуск сервисов не требуется. В PowerShell с активным
окружением проекта выполните

```powershell
$env:GITHUB_SHA = git rev-parse HEAD
python -B -W error -m scripts.m18_criteria inventory
if ($LASTEXITCODE) { throw 'M18 criteria failed' }
```

[Генератор](../../scripts/m18_criteria.py) проверяет чистоту и ревизию
до и после обхода. Его результат содержит `planned=22`, пустую таблицу
`checked`, контрольную сумму `criteria_sha256` и `release_ready=false`.
В режиме `export` он печатает сами критерии для закрытой подготовки плана.
Контрольная сумма относится к каноническому JSON без завершающего перевода
строки. Не публикуйте вывод `export` в журнале задания.

| Источник ожиданий | Состав |
| --- | --- |
| [Политики M01-M03](../../scripts/m18_foundation_plan.py) | Список проверок, 18 точных отказов M02 и 29 отказов M03. Исходы M03 привязаны к трём действующим контрольным суммам компонентов |
| [Изоляция M04, M05 и M20](../../scripts/m18_isolation_plan.py) | Имена из проверенного кода Linux. Для обеих рабочих ролей путь с PID в идентификаторе заменён на логическое имя `witness`. Проверяются реальные пути и PID в первичных наблюдениях |
| [Сервис M11-M15](../../scripts/m18_serving_plan.py) | Обязательные тесты, нативные проверки и имена материалов объединённого профиля |
| [Остальные 11 этапов](../../scripts/m18_delivery_plan.py) | Включены все четыре журнала M19, матрица M22 и две проверки внешнего рецензента, 136 сценариев и 20 артефактов M23 |

Это часть плана. Для полной приёмки до измерений нужны также проверенный
публичный ключ независимого рецензента, согласованная область покрытия кода
и перечни пакетов образов. Хеш готового файла передают как `M18_PLAN_SHA256`.
Подставлять вместо него `criteria_sha256` запрещено. Запуск без этих входов
проверяет совместимость своего набора отчётов и не получает статус M18 pass.

При отказе генератора проверьте SHA, чистоту дерева, Python и файлы политик.
При изменении состава тестов сначала сопоставьте имена с кодом производителя и
обновите проверенный контракт отдельным изменением. Нельзя учить генератор на
получившемся отчёте, менять исторические файлы или пересчитывать ожидания в
текущей попытке. Для отката используйте исходную ревизию и новую попытку на
отдельном стенде. [Порядок сверки с исходными отчётами](ci-serving-native.md).

### Входные файлы

`evidence/M18-plan.json` содержит следующие поля.

| Поле | Содержание |
|---|---|
| schema_version | 1 |
| source_revision, source_fingerprint | Полный Git SHA и fingerprint зафиксированного source |
| cases | Все 22 gate ID, каждому соответствует hash canonical(sorted(case IDs)) |
| artifacts | Для каждого gate hash canonical(sorted(artifact_hashes keys)) |
| rejections | M02 и M03, mapping case ID к точному ожидаемому actual для expected=reject |
| modules | Относительные Python paths security-critical scope, включая mlsecops/final_evidence.py |
| reviewer_key | Внешне аутентифицированный base64 Ed25519 public key |
| image_packages | Mapping distro/coverage_profile к заранее проверенному непустому списку package names |

`evidence/M18-index.json` содержит следующие поля.

| Поле | Содержание |
|---|---|
| schema_version | 1 |
| source_revision, source_fingerprint, image_id | Точный source и image исходного proposal |
| plan | Hash исходных bytes M18-plan.json, совпадает с внешним M18_PLAN_SHA256 |
| policy_reference | Hash canonical подписанного promotion-policy envelope |
| freeze | Hashes четырёх исходных файлов из шага 3 |
| reports | Mapping M01-M17, M19-M23 к hashes evidence/Mxx.json |
| retained | M13 и M15, hashes существующих privacy-gate-private.json и monitoring-gate-private.json |
| governance | Hashes материалов из следующего раздела |

M18 намеренно исключён из `reports`. Частичный mapping разрешён для
диагностики, но успешная приёмка требует все 22 отчёта.

Материалы по содержимому хранятся в `evidence/M18-objects/<sha256>`.
Функция `retain(state, raw_bytes)` сохраняет точные bytes и возвращает hash.
`retain_package(state, package)` сохраняет исходный release envelope,
capsule envelope, documents и capsule objects. Эти функции помогают
упаковать материалы, а происхождение pins устанавливает внешний producer.

Сохраняются все preimages `artifact_hashes`, включая canonical snapshots,
public key bytes и отдельные model bytes. Для `primary_materials` и
`review_primary` сохраняются также файлы, перечисленные в mapping.
M13/M15 требуют private admissions, исходные private observations и
`retained_packets`. Отсутствующий preimage диагностируется как отсутствующее
evidence, даже если сам hash выглядит корректно.

После удаления учебного и обслуживающего кластеров шаг `replay-m04`
использует хеш отчёта M04, сохранённый сразу после оценки, и исходную
квитанцию заморозки. Проверяющий заново строит матрицу доступа из четырёх
первичных файлов. Запись контроллера должна указывать на тот же датасет,
кандидата, оценку и модель. Записи изоляции и хранилища должны содержать
исходные идентификаторы пространства имён Kubernetes и тома базы.
При расхождении возьмите первичные файлы из того же запуска, сверьте
их SHA-256 с `artifact_hashes` M04 и хешами общих компонентов M20.
Команда повтора приведена в [рабочем процессе восстановления](../../.github/workflows/storage-recovery.yml).

## Native schemas и привязки

| Gates | Проверяемая связь |
|---|---|
| M01 | Source, worker image, primary inventory/materials, runtime inventory |
| M02 | Source digest и data.lock, совпадающие с подписанной lineage candidate |
| M03 | Source/data.lock, dataset/candidate/evaluation, worker, storage configuration |
| M04, M20 | M04 сверяет кандидата, оценку и модель с исходным контроллером, перечитывает матрицу доступа и проверяет общие с M20 материалы, namespace и том |
| M05 | Candidate/evaluation/model/proposal и serving-under-fault subject, исходный результат inference под сбоями и ссылки на M04/M20 |
| M06 | Frozen candidate replay, signed evaluator protocol, одинаковые split bytes и request, три отдельных training runs, численные tolerances |
| M07 | Candidate/evaluation, dataset, source, model, holdout, training request и evaluation policy |
| M08, M09 | Candidate/evaluation и actual model, training input, source/image и действующие statistical schemas |
| M10 | Original proposal, policy, actual refusal и отдельная controlled authorization |
| M11-M15 | Candidate/proposal/model/subject, исходные artifacts, для M13/M15 отдельные private admissions |
| M16, M17 | Original proposal packet и qualified candidate, отдельные controlled rollback/recovery fields |
| M19 | Candidate/model/subject и dataset ID, actual fleet primary schema 2 |
| M21 | SQL candidate/evaluation/model/trust, отдельный Kubernetes candidate |
| M22 | Матрица и две независимые challenge, signed intake/freeze/observations/decision |
| M23 | Source/candidate/model/subject, три capture stages и original outage proposal |

Для M06 локальные повторения имеют собственный manifest ID вследствие
отдельно подписанного source approval. Проверяются candidate replay,
split materials, evaluation protocol и tolerances. Равенство reference
dataset ID и exact model bytes между обучениями не требуется.

M08/M09/M22 допускают native cases с полями `id,status`.
Численные M06 cases используют inequality thresholds. M02/M03 сохраняют
собственные отрицательные причины отказа. Остальные cases проверяются
с canonical equality expected/actual. Полноту case IDs и artifacts
определяет внешний план.

M17 public_keys использует hash canonical JSON. M19 public_keys и
M10 input_files используют hash исходного файла. M18 сохраняет эту разницу.

## Governance

`governance` должен содержать ровно следующие ключи.

- `docs/model-card.md`, `docs/dataset-card.md` со hashes текущих файлов.
- `coverage` с исходным coverage.py JSON, branch_coverage=true. Проверяются
  executed/missing arcs, их уникальность, counts и >=95% на каждом модуле
  из независимого scope.
- `image_audit` с действующим observed-runtime image audit.
- `runtime_before` и `runtime_after` с исходными snapshots image_scope.collect.
  Они должны совпадать и связываться с M01/M04, source и controller profile.
- `documentation`, `expiry`, `retention`, `teardown`, `redaction`,
  `limitations` с JSON записи review для каждого направления.
- `review` с DSSE типа `final-evidence-review`, подписанным независимым
  ключом из плана.

Каждая запись направления имеет `kind`, `subject_sha256`,
`decision=pass`, непустое `observation` и непустой список hashes
`evidence`. Это наблюдение reviewer с конкретными приложениями.
`expiry` также содержит `proposal_expires_at`, совпадающее с подписанным
proposal. Историческое окно проверяется на время исходного capture.
Действующая source approval проверяется библиотекой и при offline replay.

`retention.inventory` указывает на JSON с `subject_sha256`, `backup_id`
из M17, `observed_at` и `retain_until`, покрывающим время review.
`teardown.before` и `teardown.after` указывают на наблюдения с
`workspace_id`, `observed_at` и списком `owned`. До cleanup список
непустой, после cleanup пустой. Ответственность за полноту обнаружения
ресурсов отражается в подписанном review и внешнем producer receipt.

Payload итогового review содержит `scope=local-cpu`, `decision=pass`,
`plan`, `reports`, `retained`, `source_revision`, `subject_sha256`,
`model_sha256`, `reviewed_at` и `governance` без самого ключа review.
Все mappings должны в точности совпасть с индексом.
Reviewer завершает review после всех дочерних reports.

Image replay использует действующий `image_audit_contract.assess`, реальные
SBOM (software bill of materials, состав образа) и scanner JSON, фиксированные
Syft/Grype images, общую свежую vulnerability database и positive detection
controls Python/Wolfi/Go. High/Critical, unknown coverage, diagnostic-only,
неполный inventory и scanner exceptions блокируют M18.

Original private evidence хранится в закрытом state. Публичный M18 содержит
hashes и фиксированные диагностические метки. Он не выводит exception text
из недоверенного содержимого. Existing secret patterns проверяются в
публичных child reports, cards и review notes. Полноту redaction отдельно
оценивает подписанный reviewer. Windows path checks имеют ограничения,
описанные в `contracts.bounded_read`, state должен иметь доверенного владельца.

## Запуск и локальная проверка

После установки двух внешних pins и подготовки state запуск выполняется
через обычную точку входа.

```sh
python -m mlsecops.acceptance --gate M18 --profile local-cpu --state .runtime --output .runtime/evidence/M18.json
```

Локальные unit-тесты не запускают дочерние native gates.

```sh
python -m unittest scripts.final_evidence_qualification
python -m coverage run --branch --source=mlsecops.final_evidence -m unittest scripts.final_evidence_qualification
python -m coverage report -m
ruff check mlsecops/final_evidence.py scripts/final_evidence_qualification.py mlsecops/acceptance.py
python scripts/check_docs.py
```

## Карта пробелов на связке 94609c3

Состояния runtime ниже сообщены владельцем общей работы 2026-11-14.
В commit 94609c3 также проверена проектная запись
`docs/evidence/training-to-recovery-5494118.md` с восемью hashes и
идентификаторами candidate/evaluation/model. Сырые журналы запуска
в этой подзадаче не воспроизводились.

| Материал | Текущее подтверждение | Что требуется для M18 |
|---|---|---|
| M02/M03/M06/M07/M08/M09/M16/M17 | Владелец подтвердил общий candidate на 5494118 | Исходные отчёты, external pins и retained preimages, итоговый согласованный source |
| M10 | Владелец подтвердил isolated pass e158930 | Тот же original proposal в общем workflow, корректные raw/canonical key pins |
| M12 | На d119 отказ до HTTP | Диагностика причины и успешная actual-candidate qualification |
| M22 | Intake 7276adc интегрирован в 94609c3, actual 0/2 | Два independently frozen challenge, retained execution и signed reviewer findings |
| M01/M04/M05/M11/M13/M14/M15/M19/M20/M21/M23 | В этом пакете common-candidate приёмка не представлена | Полные acceptance outputs и перечисленные native materials |
| Images | Отдельная параллельная работа | Полный owned-runtime inventory, покрытые scans без исключений |
| Governance | Реализация проверяющего контракта | Внешний план, actual coverage, cards, expiry/retention/teardown observations и independent review |

Отчёты с другого source revision не получают автоматического переноса на
94609c3 или последующие commits. Historical результаты полезны для
диагностики и подтверждения отдельных стадий. Финальный пакет должен иметь
согласованные revision, fingerprint и frozen candidate.

Положительные unit fixtures проверяют криптографический reader, native schema
adapters и диагностические отказы. Полный hosted M18, production assurance,
явный promotion approval и pilot governance остаются отдельными результатами.

## Сохранение M05 до удаления среды

Шаг `isolated` фиксирует hash успешного `M05.json`. Сразу после него
`python -m scripts.m18_delivery_freeze retain-m05` сохраняет четыре исходных
материала в локальный content-addressed каталог `evidence/M18-objects`:
`training-isolation.json`, `training-serving.json`,
`access-qualification.json` и `M20-isolation.json`.
Второй файл содержит возвращённый штатным native runner результат inference
во время fault-проверки, а не пересозданное описание после teardown.

Primary M05 закреплён по точным байтам файла. Три вложенных component refs
штатный producer вычисляет по canonical JSON без LF; collector проверяет
содержимое и ожидаемый формат файла, затем сохраняет именно эти preimages.
Внешние `M05_REPORT_SHA256` и `M18_FREEZE_SHA256` приходят от предыдущих шагов
той же попытки. Отчёт дополнительно связывается с исходными candidate,
evaluation, model, subject и proposal.

После подтверждённой остановки SQL и удаления кластера команда
`python -m scripts.m18_delivery_freeze replay-m05` читает сохранённые объекты.
Исходные runtime-каталоги для этого больше не нужны. Replay не запускает модель,
SQL или Kubernetes и не разрешает release. Отсутствующий объект или несовпадение
digest останавливает проверку. Нельзя восстановить доказательство, нарисовав
новый JSON или подставив результаты другой кампании.

Регрессионный тест сначала воспроизвёл отсутствие отдельного сохранённого
serving report. После исправления проверены сохранение всех четырёх preimages,
отказ при изменении формата/содержимого, подмене candidate/evaluation/proposal,
чтение после удаления исходного файла и отказ при повреждении сохранённого
объекта. Общий локальный набор M18/M06/isolation/workflow прошёл 56 тестов.
Первый hosted replay подтверждён на `8f01750` в
[run 43625496116](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/43625496116).
Оригинальный M05, retention и повторная проверка после успешной остановки SQL и
удаления кластера завершились success. Native verifier связал исходный отчёт
`e7533c98b9d17d70620d95bec44c5c6da2f8d88a31ac5ef72bf5a1be9c616f89`
с candidate `6e08bee837129e8888c7bb86844babb0dd231ba41695a6303b9d69127f215f9e`
и freeze `5bd5c4739a5ad0bae08c74f28baeee9fcf65494c0ec5631d14b8221640ed5992`.
Это pins из вывода native verifier; отдельного скачивания и внешнего пересчёта
байтов M05.json здесь не было. Общая попытка завершилась failure перед M13 из-за
исходного временного окна proposal. Она не является общим M18/R1 pass.
