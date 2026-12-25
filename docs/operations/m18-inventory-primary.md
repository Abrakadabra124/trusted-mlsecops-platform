# M19. Проверка четырёх развёртываний после очистки

Оператор [задания восстановления](../../.github/workflows/storage-recovery.yml)
сверяет одну ревизию, `GITHUB_RUN_ID`, `GITHUB_RUN_ATTEMPT` и исходное
подписанное предложение. [Результат на 46f4d6f](../evidence/t21-security-inventory-replay-2026-12-13.md)
относится к той попытке. Новая интеграция с [M18](r1-acceptance-handoff.md)
ещё не подтверждена на стенде.

## Проверка доверия при переключении трафика

В режиме M19 [стабильная модель](../../scripts/canary_stable_native.py) и
[кандидат](../../scripts/canary_candidate_native.py) используют отдельные
[соединения](../../mlsecops/trust_session.py) для чтения состояния доверия.
Соединение можно повторно использовать до пяти секунд. При каждом обращении
движок проверяет клиентские материалы, заново запрашивает документ и проверяет
его подпись. Решения о доверии не кэшируются. Контрольные чтения сразу после
записи и отзыва у кандидата идут через независимые соединения.

1. При проверке отзыва сохраните исходный порядок трафика и отката.
   [Проверка повторной загрузки](../../scripts/canary_rollout_native.py)
   должна дать именно `trust_artifact_revoked`. Истечение срока или
   недоступность хранилища не подтверждают срабатывание отзыва.
2. При `trust_session_cleanup_unconfirmed` проверьте закрытие соединений
   обоих движков до очистки соответствующего хранилища. Не продолжайте
   приёмку при непроверенной очистке. Не переносите пакет в другую попытку.
3. В чистой копии запустите автономные тесты с синтетическими ответами.
   Результат показывает корректность чтений и обработки ошибок. Выигрыш
   во времени измеряйте на шаге `inventory_original` общего задания.

```console
python -B -W error -m unittest scripts.canary_candidate_native_qualification scripts.canary_stable_native_qualification scripts.canary_rollout_native_qualification scripts.trust_session_qualification scripts.inventory_gate_qualification.DatasetRollback
```

## Как сверить M19 в общей цепочке

В [serving-consumer.yml](../../.github/workflows/serving-consumer.yml) используются
другие имена шагов. Держите результаты двух процессов раздельно.

1. После M05, удаления кластера и проверки M10 шаг `inventory_original`
   [собирает наблюдения](../../scripts/ci_inventory_measure.py) на исходном
   хранилище. Предложение должно оставаться действительным. Тот же кандидат
   участвует в дальнейшем восстановлении. Вспомогательные сценарии не заменяют его.
2. [Приватная квитанция](../../scripts/ci_inventory_campaign.py) связывает
   попытку, контрольную сумму M05 и снимок предложения с четырьмя хешами.
   Это первичные наблюдения, входы четырёх развёртываний, рабочая область
   и маркер SQL. При сбое не повторяйте сбор в той же рабочей области.
3. Проверьте `consumer_native`, `stop_sql`, `consumer_cleanup` и повторную
   остановку tracking по независимому наблюдению. Дождитесь сверки M21, M05,
   M06 и M10. Только после этого [проверка M19](../../scripts/ci_inventory_replay.py)
   формирует отчёт, сохраняет его с исходными файлами и читает архив заново.
4. Сверьте `checked.M19=14` и исходный хеш критериев. Один успешный шаг
   `inventory_original` проверку M19 не завершает. Итоговая M18 по-прежнему
   требует полную приёмку и входы владельца.

## Что проверить в задании

1. Пока исходная база работает и предложение действительно, `inventory_inputs`
   запускает [`scripts.inventory_fleet_materials --existing`](../../scripts/inventory_fleet_materials.py).
   Он сохраняет `current` и добавляет сценарии `previous` и `independent`.
   Сверьте [входы владельца](asset-graph-troubleshooting.md#m19-на-исходном-кандидате-общего-delivery)
   и хеш `.runtime/evidence/M19-fleet-inputs.json` в `M19_FLEET_INPUTS_SHA256`.
2. [Сборщик](../../scripts/inventory_deployment_native.py) на шаге `inventory_capture`
   фиксирует наблюдения в `.runtime/evidence/M19-inventory-private.json`.
   Хеш этого пакета передаётся как `M19_PRIMARY_SHA256`.
3. Проверьте успех обоих шагов, остановку базы в `stop_sql` и удаление кластера
   в `stop_cluster`. Если задание не отменено, `inventory_gate` может проверить
   M19 даже после отказа перед M13. Сохраните значение `M19 report SHA-256`
   для файла `.runtime/evidence/M19.json`. Общий отказ остаётся в силе.

## Как отличить полный граф

В [первичном пакете](../../mlsecops/inventory_gate.py) нужна `schema_version=2`.
Сверьте четыре файла `.runtime/evidence/M19-fleet-<campaign>/<role>.jsonl`
по разным хешам `artifact_hashes.<role>_fleet_journal` из отчёта.
Журналы трафика `candidate_journal` и `stable_journal` проверяются дополнительно.

| Проверка | Ожидаемое наблюдение |
| --- | --- |
| [Граф и снимок](../../mlsecops/inventory_fleet.py) | 17 объектов, включая 2 набора данных, 3 модели и 4 развёртывания с разными контейнерами, сеансами и портами. Среда исполнения и политика общие. |
| Отзыв общего набора | В `metrics` списки `expected` и `actual` совпадают по всем 10 объектам. Через `deployment_roles` сопоставьте `blocked` с `previous`, `primary`, `canary`. Все три возвращают HTTP 503 в пределах [60 секунд](../../policies/local-cpu.json) от начала отзыва. Затем `independent` из `unaffected` возвращает HTTP 200 с верным прогнозом. |
| Отчёт [M19](../acceptance.md#m19) | Для полного профиля нужны `status=pass`, `metrics.checks=14` и [24 ключа артефактов](../../scripts/m18_delivery_plan.py) общего задания. Пакет версии 1 с одним наблюдением даёт 9 проверок и `inconclusive/2`. Числа из `metrics.fixture` не подтверждают наблюдения. |

## Сохранение и повторное чтение

После успеха `inventory_gate` и `m18_freeze` проверьте две команды задания.
Вторая выполняется после успешного `inventory_primary`. Обе требуют
[шесть исходных хешей](asset-graph-troubleshooting.md#повторная-проверка-четырёх-развёртываний-без-стенда)
и подписанные материалы той же попытки. `M19_WORKSPACE_SHA256` и
`M19_SQL_SHA256` относятся к полным файлам `workspace.json` и `storage.json`.

```console
uv run --locked python -B -W error -m scripts.m18_delivery_freeze retain-m19
uv run --locked python -B -W error -m scripts.m18_delivery_freeze replay-m19
```

[Читатель](../../scripts/m18_inventory_retention.py) пересчитывает граф, снимок,
отказы и метрики из `.runtime/m18-M19-originals`. В обоих результатах сверьте
`source_revision`, `candidate_reference`, `evaluation_reference`, `model`,
`release_subject`, `proposal_reference` и `frozen_inputs_sha256` с исходной
фиксацией. Хеш `verified_source_reports.M19` должен совпасть с `M19_GATE_SHA256`
из `inventory_gate`. Поле `release_ready` остаётся `false`.

**При потере журнала, расхождении хеша, графа или владельца остановите
передачу в M18.** То же правило действует при `fail`, `inconclusive` или
неподтверждённой очистке. Проверьте состояние своих ресурсов. Сохраните архив
приватно, передайте владельцу номер попытки и этап отказа. Не меняйте хеши
и не дополняйте архив материалами другой попытки. При потере оригиналов
начните новую кампанию. [Офлайн-тест повреждения каждого журнала](../../scripts/r1_m19_journals_qualification.py)
использует синтетические данные.
