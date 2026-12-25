# Private original M11/M12 primaries for later M18

Неделя 13, T21 «Сквозной release acceptance»: collector и offline reader исходных
M11/M12 preimages. Это подготовка оригинального evidence, не полная приёмка M18,
не новый gate report и не разрешение выпуска. Native integration принадлежит
parent consumer driver; этот модуль не запускает инфраструктуру.

Код: [m18_shared_retention.py](../../scripts/m18_shared_retention.py).
Проверки: [qualification](../../scripts/m18_shared_retention_qualification.py).

## Причина и решение

На baseline `bf4ba7e` shared capture/late сохраняют исходные private observations,
а shared receipt возвращает сводку с хешами. Consumer materializer удаляет всё
временное представление при выходе из context. Одна сводка после этого не даёт
preimages для обычных file readers или будущего M18 object store.

Collector читает только согласованный allowlist и подписанную frozen closure,
сохраняет точные bytes в content-addressed storage (CAS, объекты с именем SHA-256)
и проверяет восстановленное представление. Повторное измерение gates и перенос
всего runtime не нужны. Reader требует первоначальные внешние pins; private
index не является источником доверия к самому себе.

План реализации: negative tests для missing/tampered/repinned inputs; сбор точных
preimages; historical semantic replay; проверки bounded I/O и owned cleanup;
per-module line/branch coverage и документация. M18 acceptance/PRIMARY, existing
M11 archive и native driver этим изменением не редактируются.

## API и место вызова

Оба API принимают `pathlib.Path`. `root` - clean checkout того же producer source.
`state` - ещё существующее consumer temporary view. `destination` - новый каталог
внутри `root/.runtime`, снаружи `state`. Каталог не должен существовать; collector
не перезаписывает предыдущий результат. Родитель отвечает за приватность и
retention внешних pins и файлов. POSIX directories создаются private, файлы 0600;
Windows требует корректного private ACL родительского `.runtime`.

```python
from scripts.m18_shared_retention import retain, replay

# Inside consumer materialize context, AFTER both M11/M12 reports and cluster cleanup.
arguments = dict(
    **owner,  # freeze_pin, freeze, expected, run_owner from the trusted caller
    report_pins=report_pins,  # exact raw evidence/M11.json and evidence/M12.json hashes
    actual_pin=actual_pin,  # original shared-serving-actual.json bytes
    native_pin=native_pin,  # original shared-serving-native.json bytes
)
index_pin = retain(root, state, destination, **arguments)
checked = replay(root, destination, index_pin=index_pin, **arguments)
assert checked["release_ready"] is False
# Keep index_pin and arguments privately, then allow consumer context cleanup.
```

`retain` возвращает строку SHA-256 private index. `replay` возвращает dict с
`scope`, `classification`, `release_ready=False` и результатом обычного
`shared_serving_receipt.receipt()` в поле `receipt`. API ничего не печатают.
Не выводить `index_pin`, `arguments`, возвращённый receipt или raw exceptions в
публичный stdout, GitHub outputs/artifacts либо summary. CLI публикации нет.

Все аргументы обязательны. `freeze` имеет исходные четыре file pins; `expected`
содержит точную `frozen_candidate_transfer.IDENTITY`, включая source/image и
candidate/evaluation/proposal/model/subject. `run_owner` содержит repository,
run_id, run_attempt, producer_job исходного freeze. Shared producer записывает
только GITHUB_RUN_ID, GITHUB_RUN_ATTEMPT, GITHUB_JOB: первые два сверяются с
run_owner, consumer job не приравнивается к producer_job. Repository передаёт
доверенный caller; shared packet не содержит отдельного repository observation.

## Точный набор и формат

Пути относительно `state`; epoch берётся из externally pinned actual packet,
проверяется как 32 hex characters. Никакого recursive glob consumer state.

| Набор | Файлы |
| --- | --- |
| Shared | `evidence/shared-serving-actual.json`, `evidence/shared-serving-native.json` |
| Campaign | `candidate-inference/<epoch>/config.json`, `request.json`, `reference.json`, `probe.json`, `root-rotation.json`, `independent-authorities.json`, `outage.json`, `blackhole.json`, `policy-change.json`, `key-revocation.json`, `model-revocation.json` |
| M11 | `evidence/trust-frozen.json`, `evidence/kubernetes-serving.json`, `evidence/release-key-native.json`, `evidence/release-key-serving.json`, `evidence/trust-contracts.json`, `evidence/M11.json` |
| M12 | `evidence/inference-native.json`, `evidence/inference-contracts.json`, `evidence/M12.json` |

Итого 22 именованных файла. Producer `write_json` записывает canonical JSON с LF;
сохраняются именно эти bytes, включая LF. M11 `method_materials` и M12
`contract_materials` - два дополнительных canonical preimages без LF, построенных
из того же source snapshot. Их хеши должны совпасть с уже записанными artifact
hashes; пересчёт source не разрешает изменить report pin. Полный original probe
сохраняется целиком; выборка M12 cases существует только в памяти reader.

Существующий `frozen_candidate_transfer.checked_files` читает четыре исходных
freeze files, `evidence/M18-frozen-inputs.json` и точную signed package closure:
policy reference, proposal envelope, capsule, `release_bundle.DOCUMENTS`, все
capsule descriptors. `trusted-keys.json` содержит публичные verification keys и
необходим для проверки. Private keys, kubeconfig, credentials, logs и raw
train/holdout/validation files не выбираются. Signed split manifests сохраняются
как исходные metadata в closure, без чтения самих выборок.

В `destination/evidence/M18-objects/<sha256>` находятся все точные preimages и
сам private index. Index связывает исходные paths с hashes и objects с размерами,
сохраняет внешние owner pins. Каждый M11/M12 `artifact_hashes` обязан иметь
preimage; лишние или отсутствующие refs отвергаются. Отдельной копии named files
в destination нет. Временный rehydrate создаёт их для ordinary readers и удаляет
только собственный каталог при успехе или исключении.

Ограничения: каждый объект не более 16 MiB; полный retained набор с index не
более 256 MiB; сам index не более 1 MiB; число paths не более 64 frozen + 22 shared;
два canonical maps не добавляют named paths. Более строгие исходные ограничения
frozen closure остаются в силе. Большой native packet отклоняется, не обрезается.

## Историческая проверка после cleanup

Reader проверяет clean source revision/fingerprint до и после обработки и
повторно вычисляет обе source maps. Signed frozen reader проверяет оригинальный
package на исходном capture timestamp. `shared.retained`, `trust_delivery.retained`,
trust/inference reconcile и shared receipt проверяют исходный permit, proposal,
candidate, source/image, original observations, authority transitions и reports.
M11 signer observations и исходные report cases/metrics также сверяются.

Истечение proposal после завершённой qualification не запрещает историческое
чтение. Текущий minimum 600-second operational window не вызывается. При этом
исходный permit должен иметь правильную подпись, исходные issued/expires и
допустимые recorded execution times. Новые proposal, permit, подпись, ключ,
approval или gate report не создаются. Для нового выполнения или promotion
необходимы отдельные актуальные проверки, которые этот reader не заменяет.

`shared.lookup/capture/late` и обычные gate `qualify` требуют живую инфраструктуру
и здесь не вызываются. Offline reader не использует Docker, SQL, cluster owner
lookup или `offline_pin()` с Docker inspect. Он не подтверждает заново факт
реального native исполнения или cleanup, а проверяет сохранённые наблюдения и
их bindings. Parent обязан выполнить cleanup до retain.

## Отказы, восстановление и rollback

Missing/tampered bytes, noncanonical named JSON, altered maps, wrong external
pins, mixed candidate/source/image/run-attempt, repinned inconsistent references,
лишние index/CAS entries и неверные historical timings дают отказ. До успеха
reader collector не возвращает index pin. Ошибка записи или конечной проверки
удаляет только эксклюзивно созданный destination; соседние данные сохраняются.

Начать диагностику с сохранности первоначальных pins и private inputs. Не
подменять pins хешами повреждённых файлов, не refreeze/reseal для обхода отказа.
Если context ещё открыт, устранить проблему с диском/путём и повторить в новом
owned destination. Если original view уже удалён и retained copy нет, evidence
не восстановлено: campaign нельзя объявить пригодной для M18 по summary.
Escalation владельцу parent: утрата originals, превышение лимита, mismatch
источника или отказ обычного verifier. Не удалять единственную retained копию.

Повторный `replay` read-only и не меняет retained bytes. Повторный `retain` в тот
же destination отказывает даже для того же содержимого; существующий результат
проверять через replay. Rollback интеграции исключает вызов нового helper, но
сохраняет private evidence и не переводит обязательные gates в pass.

## Проверка и пределы доказательств

```bash
python -B -W error -m unittest scripts.m18_shared_retention_qualification
python -m coverage run --branch --source=scripts.m18_shared_retention -m unittest scripts.m18_shared_retention_qualification
python -m coverage report --fail-under=95
python -B scripts/check_docs.py
```

Отдельно проверять line и branch percentages по coverage JSON, каждый не ниже
95%. Общий coverage percentage не заменяет эти два порога. Qualification
использует реальные fixture signatures, frozen readers, shared.retained,
trust/inference reconcile и object I/O; native observations синтетические,
source cleanliness для подписанных fixture roots контролируется тестом.
Это компонентное доказательство. Native consumer, Linux permissions и полный
M18/index assembly требуют отдельной проверки parent после интеграции.

Локальная qualification 2026-11-20: Windows, Python 3.12.14 и уже установленные
project dependencies; строгий запуск с `-B -W error` прошёл 24/24 tests, 0 skips,
340.749 s. Coverage collector: 196/196 statements, 34/34 branches, оба 100%.
Отдельно пройдены `ruff check`, форматирование и `check_docs.py`. Positive case
удаляет весь consumer state в owned fixture и повторяет object-only replay после
истечения proposal; subprocess, live lookup и operational window при этом
запрещены тестом. Native qualification и target Python 3.12.15/Linux этим локальным
результатом не заявлены. Никаких скачиваний, запуска кластера/SQL или публикации.

## Офлайн-сборка восьми отчётов одного кандидата

[Сборщик](../../scripts/m18_combined_retention.py) соединяет M11 и M12 с
[шестью отчётами из serving-архива](m18-serving-primary.md).
Ответственный за сборку передаёт два исходных каталога внутри приватного
`.runtime` чистого checkout кандидата. Каталоги должны быть раздельными.
На время проверки исключите параллельную запись в архивы, план и каталог
результата. На Windows права доступа задаёт владелец родительского каталога.

Для каждого архива нужны исходный SHA-256 индекса и полный набор внешних
аргументов соответствующего `replay`. В `serving_owner` и `shared_owner`
передайте эти аргументы без `index_pin`. Владелец получает их из доверенного
канала, отдельно от проверяемых объектов. Обязаны совпасть `freeze_pin`,
четыре хеша `freeze`, все поля `expected` и `run_owner` вплоть до репозитория,
номера запуска, попытки и задания производителя. Имена заданий потребителей
могут различаться. Общая ревизия сама по себе не связывает два запуска.

Заранее закрепите SHA-256 файла `.runtime/evidence/M18-plan.json` у владельца
плана. В архивах нет независимого подтверждения времени утверждения плана.
Сборщик сверяет одни и те же байты плана с обеими группами. Таблицы `cases`
и `artifacts` должны охватывать 22 дочерних критерия. Для всех восьми отчётов
проверяются хеши перечней проверок и имён артефактов, для M02 и M03 также
точные причины отказов из `rejections`. Сохранённая сводка или старый черновик
не заменяют ни один из двух вызовов `replay`.

В доверенном локальном процессе с исходными аргументами вызовите

```python
from mlsecops import final_evidence as final
from mlsecops.contracts import decode
from scripts.m18_combined_retention import assemble_draft

result = assemble_draft(
    root,
    serving_archive,
    shared_archive,
    serving_owner=serving_owner,
    serving_index_pin=serving_index_pin,
    shared_owner=shared_owner,
    shared_index_pin=shared_index_pin,
    plan_pin=plan_pin,
)
output = root / ".runtime/m18-combined-drafts"
draft = decode(final.blob(output, result["index_sha256"]))
assert draft["status"] == "inconclusive" and draft["release_ready"] is False
assert set(draft["reports"]) == {"M02", "M03", "M07", "M11", "M12", "M13", "M14", "M15"}
assert set(draft["retained"]) == {"M13", "M15"}
```

Сохраните `index_sha256` приватно. В каталоге результата лежат только объект
черновика и квитанция `receipts/<index_sha256>.json` с хешами обоих исходных
индексов и плана. Читайте M11/M12 и их артефакты через `final.blob(shared_archive, pin)`,
остальные шесть отчётов, их артефакты и обе ссылки `retained` через
`final.blob(serving_archive, pin)`. Повтор с теми же входами заново проверяет
оба архива и возвращает прежний хеш. Не публикуйте аргументы, хеши, квитанцию
или текст исключений.

При отказе сначала сверьте внешние хеши, попытку запуска и источник. Если
объект утрачен, восстановите соответствующий архив из проверенной резервной
копии. Не подставляйте объект из соседнего архива и не пересчитывайте план
по полученным отчётам. При прерывании записи объект без квитанции непригоден
для передачи. Повторите полную проверку. Конфликт существующей квитанции или
повреждение черновика требует разбора с владельцем, сборщик их не исправляет.
Для отката прекратите использовать результат и сохраните оба оригинала.
Индекс `evidence/M18-index.json` и прежние черновики остаются без изменений.

Локальная [квалификация](../../scripts/m18_combined_retention_qualification.py)
запускается командой `python -B -W error -m unittest scripts.m18_combined_retention_qualification`.
Используются подписанные тестовые материалы и контролируемые наблюдения.
Базовый вызов выше даёт восемь отчётов. Ниже разобраны два варианта
расширения этого набора, с M16 и M17 или с M08 и M09.

## Как сверить M11 и M12 после M13-M17

Сначала проверьте состав квитанции. Два пути возвращают по восемь отчётов
и имеют шесть общих номеров.

| Путь | Что перечитывается после очистки |
| --- | --- |
| [Пара архивов](ci-primary-recovery.md) | `serving` с M02, M03, M07, M13-M15 и `shared` с M11, M12 |
| [Обслуживание и восстановление](../../scripts/ci_recovery_campaign.py) | Те же шесть номеров из `serving`, M16 из `canary` и M17 из `recovery` |

В [журнале измерений](../evidence/r1-2026-12-25.md) проверка M11 и M12
на `4af0bd6` и запуск M13-M17 на `6f3f23d` относятся к разным попыткам.
[Проверка отдельного задания](../../scripts/ci_shared_criteria.py) подтверждает
только его архив. [Общий запуск с восстановлением](../../.github/workflows/serving-consumer.yml)
не получает этот архив. Для параллельных заданий `shared` и `serving`
[передача кандидата](../../.github/workflows/candidate-cross-job.yml) требует
[подтверждения прав на приватное хранилище](store-access-proof.md).
Этот путь сам по себе не собирает M16 и M17.

1. Сверьте `serving_owner` и `serving_index_pin` из
   `.runtime/ci-serving-native/recovery-private.json` с `authority` и `index_pin`
   из соседнего `retention-private.json`. При отсутствии исходного `shared`
   той же попытки остановитесь. Сохраните оригиналы и передайте владельцу
   кампании номер попытки и список недостающих архивов.
2. В вызов `assemble_draft` выше добавьте раздельные `canary_archive` и
   `recovery_archive` с проверенными `canary_pins` и `recovery_pins`
   [той же попытки](m18-owner-draft.md). Перед чтением плана сборщик сверяет
   общие поля и проверяет обе роли. Для `freeze` обязательны четыре явных
   хеша, для `run_id` и `run_attempt` требуются положительные целые числа.
3. При `combined-owner` расходятся внешние данные ролей. При
   `shared-run-attempt` исходное наблюдение M11/M12 расходится с номером
   запуска или попытки, даже если оба индекса согласованы. В обоих случаях
   остановите сборку и проверьте происхождение архивов по журналу производителя.
   Не меняйте номера или хеши для устранения расхождений.
4. В примере выше замените проверку состава восьми отчётов на сверку
   всех десяти хешей. Для `recovery_receipt` используйте проверенную
   квитанцию восстановления из шага 1.

```python
originals = recovery_receipt["reports"]
assert set(originals) == {"M02", "M03", "M07", "M13", "M14", "M15", "M16", "M17"}
assert set(shared_owner["report_pins"]) == {"M11", "M12"}
assert draft["reports"] == originals | shared_owner["report_pins"]
```

Черновик сохраняет `status=inconclusive` и `release_ready=false`.
[Приёмка M18](r1-acceptance-handoff.md) требует все 22 оригинала.

## Расширение до десяти отчётов с M08 и M09

Для добавления к этим десяти отчётам M01, M04, M05 и M20 используйте [отдельный архив изоляции](m18-isolation-primary.md). Исторические результаты ниже относятся к версии на десять отчётов.

Этот режим добавляет к восьми исходным проверкам два отчёта об устойчивости модели и обучении. Он нужен для восстановления после утраты рабочих каталогов. Результат является частным черновиком, который нельзя использовать как разрешение на выпуск.

### Что подготовить

1. Получите внешние SHA-256 исходных M08 и M09 по доверенному каналу. Сохраняйте план до испытаний, отдельно от результатов. Оба отчёта должны относиться к той же модели, данным, ревизии и оценке, что и подписанное предложение.
2. Пока рабочие файлы каждого испытания доступны, вызовите [retain](../../scripts/m18_adversarial_retention.py) с аргументами `root, state, values, gate, pin`. Передавайте значения, проверенные при чтении подписанного предложения. Для `gate` используйте `M08` или `M09`, для `pin` передайте внешний SHA-256 отчёта. Помимо файлов исходной проверки сохраняются сами байты отчёта. Для представления с полем `report_sha256` восстанавливается канонический JSON с переводом строки, который должен совпасть с внешним хешем.
3. Храните эти объекты только в приватной области внутри `.runtime`. Каталог с `evidence/M18-objects` для M08 и M09 должен лежать отдельно от двух предыдущих архивов и каталога вывода. Не переносите в него целиком рабочие каталоги, ключи или журналы. До удаления временных файлов проверьте все ссылки вызовом `replay(root, archive, values, gate, pin)` для каждой проверки.
4. После остановки источника вызовите тот же сборщик с двумя дополнительными аргументами. Для воспроизведения нужны переменные из предыдущего раздела и внешние хеши, которые не разрешается извлекать из самого черновика.

```python
result = assemble_draft(
    root,
    serving_archive,
    shared_archive,
    serving_owner=serving_owner,
    serving_index_pin=serving_index_pin,
    shared_owner=shared_owner,
    shared_index_pin=shared_index_pin,
    plan_pin=plan_pin,
    adversarial_archive=private_gate_archive,
    adversarial_pins={"M08": m08_pin, "M09": m09_pin},
)
draft = decode(final.blob(root / ".runtime/m18-combined-drafts", result["index_sha256"]))
assert set(draft["reports"]) == {
    "M02",
    "M03",
    "M07",
    "M08",
    "M09",
    "M11",
    "M12",
    "M13",
    "M14",
    "M15",
}
assert draft["status"] == "inconclusive" and draft["release_ready"] is False
```

Сборщик заново открывает материалы подписанного предложения, извлекает из них ожидаемые входы обучения и проверяет цепочку каждого отчёта. Отдельно проверяются списки испытаний и артефактов из плана. В квитанции добавляется `adversarial_reports`. В открытый репозиторий не загружаются квитанция, черновик и объекты.

### Как действовать при отказе

- Если пришёл один хеш из двух или появился посторонний ключ, остановите сборку десяти отчётов. Не переходите автоматически к меньшему набору.
- При `shared-artifact-inventory` сравните исходные файлы методики с зафиксированной версией. При проверке M11 учитываются все Python-файлы в каталогах `scripts` и `mlsecops`. В тестах добавление файлов после формирования M11 вызвало правильный отказ. Теперь тестовый набор полностью готовится до фиксации. В реальной процедуре используйте точную версию, не меняйте уже выданные хеши.
- При `candidate-inputs` проверьте модель, вход обучения и оценку по подписанному предложению. Пересчёт SHA-256 изменённого отчёта не исправляет несоответствие.
- При потере объекта восстановите его архив из проверенной резервной копии и повторите весь вызов. Даже совпадающий объект в другом каталоге не заменяет утраченное доказательство. При откате прекратите использование черновика и сохраните исходные архивы. Итоговый индекс M18 не перезаписывается.

### Проверка кода

```bash
python -B -W error -m coverage run --branch --source=scripts.m18_combined_retention,scripts.m18_adversarial_retention -m unittest scripts.m18_combined_retention_qualification scripts.m18_adversarial_retention_qualification
python -B -W error -m coverage report -m
```

На Windows в двух проверяемых модулях выполнены 23 теста, 218 из 218 исполняемых строк и 50 из 50 ветвей. Данные синтетические. Здесь нет нового обучения, приёмки реальной модели или независимой квитанции M22. Для полного комплекта требуются все 22 проверки на одном кандидате.
