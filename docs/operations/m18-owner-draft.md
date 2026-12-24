# Сборка закрытого черновика M18 из 12 архивов

## Подготовка одной попытки

1. Оператор сверяет `git rev-parse HEAD` с утверждённой ревизией и проверяет,
   что `git status --porcelain` ничего не выводит. Нужны один кандидат,
   один образ и одна попытка запуска. Сохраните исходные архивы, квитанции
   и внешние согласования раздельно, без публикации в репозитории.
2. Владелец передаёт по независимому каналу хеши точных байтов двух файлов.
   Задайте в окружении `M18_PLAN_SHA256` для `.runtime/evidence/M18-plan.json`
   и `M18_JOIN_SHA256` для `.runtime/evidence/M18-join.json`. План утверждают
   до измерений, включая `reviewer_key` независимого проверяющего M22.
   Не вычисляйте доверенные значения из проверяемой копии.
3. Разместите каждый полный архив в `.runtime/m18-join-inputs/<role>` по
   [списку ролей](../../scripts/m18_all_reports_qualification.py) ниже.
   У каждой роли своё хранилище объектов по хешу (CAS). Не объединяйте
   каталоги, не связывайте их ссылками и не восполняйте пропуски из соседнего
   архива или основного CAS. Сборщик повторно читает каждую группу отдельно.

При переносе в отдельную копию используйте подтверждённые каталоги
той же попытки. Ни наличие каталога, ни совпадение его имени не доказывают
происхождение данных. Сопоставьте их с внешними хешами и владельцами.

| Исходный каталог внутри `.runtime/` | Роль в `m18-join-inputs/` |
| --- | --- |
| `m18-pair/<run_id>-<run_attempt>/serving` и `shared` из [проверки пары](../../scripts/ci_primary_draft.py) | `serving` и `shared` соответственно |
| `m18-isolation-originals` и `m18-adversarial-originals` | `isolation` и `adversarial` |
| `m18-M06-originals` и `m18-M10-originals` | `repeat` и `promotion` |
| `m18-M16-originals` и `m18-M17-originals` | `canary` и `recovery` |
| `m18-M19-originals` и `m18-M21-originals` | `inventory` и `intake` |
| `m18-M23-originals` | `security` |
| Отдельный каталог, переданный в [сборщик M22](m18-review-primary.md) | `review` |

Команда не переносит оригиналы автоматически. Для M06 и M10 нужны
обе самостоятельные копии, включая исходные отчёты и все прочитанные
объекты. Сохраните также квитанции и файлы `evidence/M06.json` и
`evidence/M10.json` для штатной проверки после очистки в исходном задании.
Не дополняйте ими повреждённую копию. Если комплект одной попытки неполон,
прекратите сборку до восстановления из проверенного архива.

## Карта M18-join.json

На верхнем уровне ровно 16 полей. Укажите число `schema_version=1`,
`plan_pin`, равный `M18_PLAN_SHA256`, и все поля таблицы. Это аргументы
[assemble_draft](../../scripts/m18_combined_retention.py) за исключением
`root`, параметра проверки `expected_draft_pin` и путей `*_archive`.
Не добавляйте обёртку или пути к архивам. Все десять групп
после первых двух обязательны, значения `null` недопустимы.

| Роль | Отчёты | Поля верхнего уровня | Значение или ключи карты SHA-256 |
| --- | --- | --- | --- |
| `serving` | M02, M03, M07, M13, M14, M15 | `serving_index_pin`, `serving_owner` | Хеш индекса архива и данные владельца |
| `shared` | M11, M12 | `shared_index_pin`, `shared_owner` | Хеш индекса архива и данные владельца |
| `isolation` | M01, M04, M05, M20 | `isolation_pins` | `M01`, `M04`, `M05`, `M20` |
| `adversarial` | M08, M09 | `adversarial_pins` | `M08`, `M09` |
| `repeat` | M06 | `repeat_pin` | Хеш отчёта |
| `promotion` | M10 | `promotion_pin` | Хеш отчёта |
| `canary` | M16 | `canary_pins` | `report`, `traffic_packet`, `rollback_packet` |
| `recovery` | M17 | `recovery_pins` | `report`, `recovery_packet` |
| `inventory` | M19 | `inventory_pins` | `report`, `primary`, `fleet_inputs`, `workspace`, `sql` |
| `intake` | M21 | `intake_pins` | `start`, `capture`, `report` |
| `review` | M22 | `review_pin` | Хеш исходного отчёта независимой проверки |
| `security` | M23 | `security_pins` | `index`, `report`, `proposal`, `sources`, `inventory`, `outage`, `transition`, `workspace` |

Сверьте обе карты владельца с [исходной фиксацией](../../scripts/frozen_candidate_transfer.py).
В них должны совпасть четыре поля.

- `freeze_pin` содержит хеш квитанции.
- `freeze` связывает четыре имени из [FILES](../../mlsecops/performance_delivery.py)
  с хешами файлов. Для `evidence/release-native.json` нужен тот же хеш, что и в `security_pins.proposal`.
- `expected` содержит `image_id`, `source_revision`, `source_fingerprint`,
  `candidate_reference`, `evaluation_reference`, `proposal_reference`, `subject_sha256`, `model_sha256`.
- `run_owner` содержит `repository`, `run_id`, `run_attempt`, `producer_job`.

В `report_pins` каждой роли укажите хеши отчётов по номерам из её строки таблицы.

- [serving_owner](../../scripts/ci_serving_retention.py) дополнительно содержит
  `admission_pins` для M13, M14, M15, `consumer_storage_pin` и `transitions`.
  В двух переходах `before` и `after` содержат `namespace` и `volume` трёх
  разных поколений. Первый `after` совпадает со вторым `before`, оба значения
  `source_sql` равны `consumer_storage_pin`.
- [shared_owner](../../scripts/m18_shared_retention.py) дополнительно содержит
  `actual_pin` и `native_pin` для ранней и полной записей M11/M12.
  В полной записи `early_sha256` должен совпадать с `actual_pin`.

## Сборка и остановка

Из корня чистой копии задайте `GITHUB_SHA` равным проверенной ревизии.
Запустите команду в [подготовленном окружении](r1-acceptance-handoff.md).

```console
python -B -m scripts.m18_owner_draft assemble
```

- **Код 2, `status=inconclusive`.** Проверьте наличие внешних хешей, плана,
  карты, архивов и оригиналов внутри каждой роли. Запросите недостающие
  байты у их владельца для той же попытки.
- **Код 1, `status=fail`.** При подмене или расхождении сохраните комплект
  без изменений. Сверьте хеши, общие поля владельцев, план и подпись M22.
  Сообщите владельцу код и роль без закрытых данных.
- **Код 0, `scope=M18-draft-only`.** Ожидайте `reports=22`, `draft_sha256`,
  `status=inconclusive`, `release_ready=false` и `production_authorized=false`.
  Код 0 подтверждает только сборку черновика.

При отказе или неполном результате остановитесь. Если в каталоге остался
объект после прерванной записи, не используйте его имя в роли внешнего
подтверждения. Повторите сборку в чистой
копии с проверенными оригиналами. Если их восстановить нельзя, передайте
владельцу решение о новой попытке.

## Передача владельцу индекса

В `.runtime/m18-combined-drafts/` храните объект
`evidence/M18-objects/<draft_sha256>` и отдельную квитанцию
`receipts/<draft_sha256>.json`. Владелец независимо сверяет хеш объекта
и подтверждает `M18_DRAFT_SHA256` по внешнему каналу. Не подставляйте
вывод команды автоматически. Для новой копии используйте
[восстановление из 12 архивов](m18-owner-restore.md).
Для [подготовки индекса](m18-owner-index.md)
отдельно нужны оригиналы, файлы фиксации, материалы governance и основной
CAS `.runtime/evidence/M18-objects/` с объектом `freeze_sha256` этой попытки.
Итоговая проверка M18 и согласование выпуска остаются отдельными этапами.
