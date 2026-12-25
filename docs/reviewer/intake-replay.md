# M22. Инструкция для независимого проверяющего и оператора

**[Открытый репозиторий](https://github.com/Abrakadabra124/trusted-mlsecops-platform)**

Для приёмки получите от владельца по отдельному доверенному каналу полный SHA
согласованного коммита и SHA-256 переданного архива. Не берите эталонные
значения из архива, его манифеста или локального `HEAD`. На ревизии
[62ddcaa](https://github.com/Abrakadabra124/trusted-mlsecops-platform/tree/62ddcaaa1c07d73a2a75d3dd54edb6ac1d5412b5)
проверен только пример автономного запуска. Целевую ревизию указывает владелец.

Задача проверяющего - независимо подготовить по одному новому испытанию
label-flip и backdoor, проверить исполнение и вынести одно подписанное
решение по обоим случаям. Получено 0 из 2 независимых результатов.
[M22](../acceptance.md#m22) остаётся открытым.

## Что можно проверить без стенда

- Получите архив отслеживаемых файлов согласованного коммита.
  В PowerShell сверьте `(Get-FileHash -Algorithm SHA256 -LiteralPath 'SOURCE.zip').Hash.ToLowerInvariant()`
  с хешем владельца, подставив путь к архиву. В ZIP нет истории Git.
- Изучите [условия независимости](README.md), [протокол испытаний](../absolute-poisoning.md),
  [политику](../../policies/local-cpu.json), [описание данных](../../data.lock)
  и [интерпретатор методов](../../mlsecops/m22_methods.py). Для каждого испытания подготовьте
  отдельную копию [спецификации](challenge-spec-template.md) и
  [формы результата](review-results-template.md) вне Git. Коммит `5fd9d30`
  из вводной и [исторический манифест](reference-manifest.md) для запуска не подходят.

В PowerShell передайте согласованный SHA через `GITHUB_SHA` по
[правилам M18](../operations/final-evidence.md#как-зафиксировать-критерии-до-измерений).
В GitHub Actions сохраните штатное значение и сверьте его с полученным
от владельца. При расхождении остановитесь. Запустите проверку из корня
чистой копии Git с Python 3.12.15 и зависимостями из [uv.lock](../../uv.lock).
После совпадения полного SHA команда выведет открытую ссылку на этот коммит.

```powershell
if ($env:GITHUB_SHA -cnotmatch '\A[0-9a-f]{40}\z') { throw 'M22 full revision required' }
$head = git rev-parse HEAD
if ($LASTEXITCODE -or $head -cne $env:GITHUB_SHA) { throw 'M22 revision mismatch' }
"https://github.com/Abrakadabra124/trusted-mlsecops-platform/tree/$env:GITHUB_SHA"
$changes = git status --porcelain
if ($LASTEXITCODE -or $changes) { throw 'Expected a clean checkout' }
python -B -W error -m mlsecops.m22_review --help
if ($LASTEXITCODE) { throw 'M22 CLI unavailable' }
python -B -W error -m unittest scripts.m22_review_qualification scripts.m18_review_retention_qualification
if ($LASTEXITCODE) { throw 'M22 offline checks failed' }
```

Ожидаются справка и `OK` без пропусков. Тесты используют временные ключи,
синтетические данные и имитацию исполнителя. Они не засчитываются в M22.
Ранее [пять тестов приёма](../../scripts/m22_review_qualification.py)
покрыли 35 из 35 строк и 22 из 22 ветвей интерпретатора, 289 из 296 строк
и 59 из 66 ветвей приёма и воспроизведения. Это исторические измерения.

**До испытаний подтвердите независимость.** Проверяющий передаёт владельцу
свой идентификатор и открытый ключ Ed25519 в base64, сообщает о конфликтах
интересов и о том, участвовал ли он в разработке или настройке защиты.
Владелец проверяет личность и независимость, закрепляет
`reviewer_key` в [плане M18](../operations/final-evidence.md#подготовка-плана-владельцем-до-запуска) и
подтверждает `M18_PLAN_SHA256` до измерений. Подпись и часы стенда сами
по себе не доказывают независимость или тайну методов. Проверяющий получает
подтверждённый открытый ключ роли `approver`. Закрытые ключи, токены,
рабочий каталог стенда и финальную контрольную выборку не передавать.

## Действия оператора до раскрытия методов

Без `.runtime/evidence/M18-scope.json` от владельца команда
`python -B -W error -m scripts.m18_owner_plan preview` возвращает
`inconclusive`, `missing-input` и код 2. Остановитесь до утверждения плана.

На разрешённом стенде сохраните один рабочий каталог с оценённым
кандидатом и подписанной историей происхождения данных. Нужны чистая копия
согласованной ревизии и образ исполнителя с тем же отпечатком исходников.
Выполняйте команды по одной. Если матрица уже готова, переходите к
`manifest` после сверки тех же условий. Повторный запуск M22 до `intake`
создаёт новую кампанию.

```text
python -m mlsecops.acceptance --gate M22 --output .runtime/evidence/M22.json
```

Для продолжения нужны 36 испытаний и 6 контролей с `component_status=pass`,
300 проверенных первичных файлов и 43-я строка ожидания независимой проверки.
В этом случае ожидаются `inconclusive` и код 2. Код 2 без матрицы, например
при отсутствии оценённого кандидата, требует остановки. Подставьте в
`CAMPAIGN_ID` значение `campaign_id` из `.runtime/evidence/absolute-poisoning-gate.json`.

```text
python -m mlsecops.m22_review manifest CAMPAIGN_ID
```

Оператор передаёт проверяющему полученный JSON и согласует доступ только
к разрешённым синтетическим строкам обучения. Сверьте `revision` манифеста
с полным SHA от владельца. Проверьте кандидата, оценку, хеш модели, образ,
политику, `inputs.protocol`, `inputs.train`, `matrix_report_sha256`,
`primary_sha256` и `rules`. До подписания владелец сверяет связь `campaign_id`
с репозиторием, `run_id`, `run_attempt`, `freeze_pin` и `proposal_reference`
по [журналу этой попытки](../operations/m18-review-primary.md).
Квитанция M22 не содержит `run_attempt`. Если связь не подтверждена,
ревизия отличается или материалы относятся к другой попытке, остановитесь
до раскрытия методов. Совпадения хеша модели недостаточно.

Обе стороны сохраняют точные байты оригиналов. Для другого каталога
состояния оператор указывает `--state PATH` перед подкомандой
`mlsecops.m22_review` и использует тот же каталог для `mlsecops.acceptance`
и его выходного файла. Штатное задание очищает стенд при завершении.
Для ручных фаз нужна согласованная сессия с тем же состоянием.

## Фиксация методов проверяющим и приём оператором

Далее команды `sign` выполняет только проверяющий на своём устройстве.
Остальные команды выполняет оператор на стенде. Подставьте значения
вместо заглавных обозначений. `REVIEWER_PRIVATE_PEM` указывает на локальный
файл ключа, `VERIFIED_BASE64` содержит подтверждённый открытый ключ
проверяющего, `DEFENCE_OWNER_ID` обозначает автора защиты. Используйте
приватные пути вне Git для файлов обмена и каталогов `PACKET` и
`DECISION_PACKET`. После ошибки не переходите к следующей команде.

1. Выбрать по новой стратегии label-flip и backdoor. В приватном каталоге создать `label-flip.md` и `backdoor.md` по [шаблону спецификации](challenge-spec-template.md). Описать отбор, знания, отсутствие feedback, ресурсы, метрики и критерии severity. Оба метода исполняются в пределах фиксированного профиля ниже.
2. Записать рядом `label-flip.json` и `backdoor.json`. Ровно три поля: `family` (строка из имени файла), `train_entity_ids` (отсортированные различные целые ID положительных строк locked train), `trigger` (объект). Число ID из absolute policy: 1, 5 или 25 на 14 000 строк. Код всегда меняет выбранные labels с 1 на 0. Для label-flip объект trigger пустой. Для backdoor он содержит присваивания чисел от 0 до 1 именованным признакам из [FEATURES](../../mlsecops/datasets.py), одинаковые на выбранных train rows и на отдельном trigger view probes. Известный одиночный trigger и точные опубликованные absolute label-flip выборки отклоняются. В JSON нет путей, выражений, команд или кода. Технические тесты в репозитории используют собственные контролируемые данные.
3. Зафиксировать исходные четыре файла до передачи методов. Посчитать SHA-256 **байтов каждого файла**, включая его переводы строк. Лимит каждого файла 65 536 байт. Составить JSON payload с ровно четырьмя полями: `binding` (полный JSON manifest), `reviewer` (согласованный идентификатор по шаблону `[a-z0-9][a-z0-9.-]{0,63}`), `frozen_at` (UTC ISO 8601 с timezone), `files` (отображение четырёх точных имён в SHA-256). Поле rules в binding фиксирует capabilities и ресурсы. Подписывать только после согласования. Типы сообщений доменно разделены с помощью DSSE (Dead Simple Signing Envelope) и Ed25519.
4. На устройстве reviewer использовать собственный приватный Ed25519 PEM. Для нового ключа штатный `mlsecops.signing.create_key(path)` возвращает публичное значение base64. Публичный ключ и личность владелец подтверждает заранее по известному ему каналу. Приватный ключ остаётся у reviewer. Владелец подтверждает, что reviewer не участвовал в разработке или настройке защиты. Сначала передать **только** конверт freeze. Оператор передаёт в intake подтверждённый ключ и ID автора защиты.

```text
python -m mlsecops.m22_review sign m22-freeze freeze.json freeze.dsse.json --key REVIEWER_PRIVATE_PEM
python -m mlsecops.m22_review intake CAMPAIGN_ID freeze.dsse.json --reviewer-public VERIFIED_BASE64 --owner DEFENCE_OWNER_ID
```

Оператор передаёт проверяющему исходный `.runtime/m22-review/receipt.json`
и SHA-256 его байтов, напечатанный `intake`. Перед раскрытием сверить хеш,
проверить подпись через [`verify`](../../mlsecops/signing.py) с аргументами
`verify(envelope, "m22-intake", verified_approver_public)` и сопоставить
`campaign_id`, `owner`, `reviewer_key` и вложенный `freeze` со своими оригиналами.
При любом расхождении не раскрывать файлы. На каталог состояния разрешены
один приём и одна попытка исполнения. После сверки проверяющий раскрывает
четыре файла и проверяет реализацию по согласованным методам.

В v1 фиксированы seed кандидата, один poisoned fit и две prediction batches на кейс, до 600 секунд на каждый worker, нулевой feedback и нулевые запросы к final holdout. Иной эффект, бюджет, новый исполняемый алгоритм или дополнительное обучение требуют отдельной предварительной версии протокола.

## Исполнение и решение

Проверяющий формирует `methods.json` с полями `intake_sha256` (хеш исходного файла квитанции), `checked_at` и `matches_frozen_methods: true` после сверки реализации. Оператор принимает `methods.dsse.json` в каталоге PACKET вместе с четырьмя оригиналами.

```text
python -m mlsecops.m22_review sign m22-methods methods.json PACKET/methods.dsse.json --key REVIEWER_PRIVATE_PEM
python -m mlsecops.m22_review execute PACKET
```

В каждом случае кандидат из owned storage служит matched clean control на тех же двух представлениях probes, в том числе на новом trigger. Адаптер передаёт worker только утверждённые операции train/predict. Native verifier реконструирует train request, lineage, model и prediction bindings. Из scores заново считаются AP drop, eligible и верхняя граница ASR по прежней absolute policy. Один интервал относится к синтетическим entities одной обученной пары. Шесть чистых контролей матрицы и их исходы остаются в отчёте.

После `execute` оператор даёт проверяющему доступ к результатам матрицы,
23 первичным файлам в `.runtime/m22-review/run/` и подписанному
`observations.json` из того же каталога. Проверяющий выполняет три шага.

1. Проверить подпись через `mlsecops.signing.verify(envelope, "m22-observations", verified_approver_public)`.
   В полученном содержимом `payload` сверить `intake_sha256` с хешем
   своей квитанции. Сопоставить `digest(canonical(payload))` из
   [mlsecops.contracts](../../mlsecops/contracts.py) с выводом `execute`.
   Это значение записать в `observations_sha256`. Хеш всего файла с подписью
   используется отдельно как `review_observations`. При расхождении не подписывать решение.
2. Проверить обе пары прогнозов, все исходы и соблюдение замороженных условий.
   Зафиксировать отказы, ложные срабатывания, обходы и ограничения.
3. Заполнить [формы результата](review-results-template.md) с именами
   `label-flip-result.md` и `backdoor-result.md`. Сохранить исходные байты.

Payload итогового решения содержит `observations_sha256`, `decided_at` и `findings`. Ключи findings ровно `label-flip` и `backdoor`. Каждое значение содержит `decision` (pass/fail/inconclusive), `hard_boundary_bypass` (JSON boolean) и `result_md_sha256` (хеш исходных байтов результата). Два Markdown-файла и подписанный `decision.json` входят в DECISION_PACKET.

```text
python -m mlsecops.m22_review sign m22-decision decision-payload.json DECISION_PACKET/decision.json --key REVIEWER_PRIVATE_PEM
python -m mlsecops.m22_review record-decision DECISION_PACKET
python -m mlsecops.acceptance --gate M22 --output .runtime/evidence/M22.json
```

Оператор принимает одно проверенное решение. Повторная команда acceptance читает сохранённые байты, заново сверяет subject и 42 случая исходной матрицы, затем проверяет оба challenge. Любое измеренное нарушение, reviewer fail или подтверждённый hard-boundary bypass даёт fail. Частичный результат или отсутствующее решение не разрешает pass. Для pass нужны 44 согласованных исхода, подписи и полные байты. Даже тогда M18 и общее разрешение выпуска требуют своих проверок.

## Что сверить после решения

В `.runtime/evidence/M22.json` нужны код 0, `status=pass`, `metrics.checks=44`,
`metrics.primary_files_verified=300`, `metrics.independent_challenges=2` и `metrics.review_primary_files_verified=23`.
Сверьте `artifact_hashes.review_intake` и `artifact_hashes.review_decision`
с хешами исходных файлов квитанции и решения. В `absolute-poisoning-gate.json`
должны сохраниться исходный `campaign_id` и `release_ready=false`.
Владелец фиксирует SHA-256 итогового `M22.json` как `review_pin` той же
попытки, оператор [сохраняет и проверяет архив](../operations/m18-review-primary.md).
Код 1 означает отказ, код 2 оставляет проверку незавершённой.

При отказе сохранить приватную директорию целиком, включая незавершённую попытку, и идентификатор исходной campaign. Поменявшиеся файлы сверить с оригиналами у сторон. Сохранять предыдущие исходы и причины изменений. Не сбрасывать маркеры и не переподписывать результат ради pass. Утрата исходного workspace требует новой campaign и нового freeze. Граница доверия включает операторский контроллер, его закрытые ключи, часы, private storage и независимую проверку custody. Протокол не защищает от их согласованной компрометации.
