# CP2. Как проверить состав системного образа узла kind

Оператор CP2, [задача T02](../../tasks/todo.md#t02). Для проверки сохранённой
описи стенд не нужен.

**Результат аудита.** В [задании GitHub 159901684252, запуск 51725386299](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/51725386299/job/159901684252)
на `60173d5ddae5188b4943a90877b7a46074b19ffd` аудит вернул `fail`,
`release_ready=false`. Просканированы 14/14 наблюдаемых образов, покрытие
подтверждено для 12/14. По всему отчёту осталось 205 различных блокирующих
идентификаторов. У узла kind и [Cilium Agent](r1-cilium-provenance.md)
полнота состава не подтверждена. По одной проекции пакетов пересчитать
показатели задания нельзя. [Аудит 24 декабря на 6dcbdcc](../evidence/r1-2026-12-24.md#cp2-состав-работающей-платформы)
относится к другой попытке.

**Что удалось повторить.** Вне Git сохранена построчная опись Syft.
У объекта узла из этой проекции совпали SHA-256 всех 878 строк вместе
с метаданными и отдельный SHA-256 82 строк `/usr/bin/kubectl`.
[Независимая сверка kubectl](node-candidate.md#проверка-kubectl-в-системном-образе-узла)
с релизным файлом и метаданными сборки Go относится только к этому пути.
За её пределами **796 строк**. Для проверки полноты всё ещё нужны
[исходные материалы образа](../evidence/kind-node-1.36-2026-11-22.md)
и независимая опись его файлов. Совпадение наблюдений не выявляет файлы,
которые каталогизатор мог пропустить в обоих случаях.

## Как повторить сверку без стенда

Из корня копии, содержащей [скрипт сверки](../../scripts/image_node_observation_qualification.py),
используйте Python 3.12 из подготовленного окружения проекта. Выберите
один вход. Передайте путь к локальному файлу JSON до 16 МиБ без ссылок
и переходов через `..`. Храните входы вне Git. Команда только читает файл.

### Исходный отчёт

Возьмите у владельца `image-audit.json` указанного задания. Сверьте
источник с шагом публикации [штатного аудита](../../.github/workflows/runtime-image-audit.yml).
Поле `run_id` принадлежит самому аудиту. Номера запуска и задания GitHub
из него получить нельзя. Режим `report` проверяет область аудита,
ревизию, `source_dirty=false`, отказ выпуска и единственность компонента
узла по роли и конфигурации. Он читает его `package_observation`.

```powershell
$Report = Read-Host 'Путь к исходному image-audit.json'
python -B -W error -m scripts.image_node_observation_qualification report $Report
if ($LASTEXITCODE -ne 0) { throw 'Сверка отчёта остановлена' }
```

### Сохранённая проекция

Запросите у владельца файл той же попытки.
Режим `projection` проверяет целые `run=51725386299` и `job=159901684252`,
полную `source_revision` и `release_ready=false`. Он берёт только
`observations.kind`. Эти поля связывают запись с заданием, но сами
по себе не удостоверяют автора файла.

```powershell
$Projection = Read-Host 'Путь к сохранённой проекции JSON'
python -B -W error -m scripts.image_node_observation_qualification projection $Projection
if ($LASTEXITCODE -ne 0) { throw 'Сверка проекции остановлена' }
```

### Что проверяет команда

Оба режима сверяют `image_id` с `CONFIG`. Функция
[exact_observation_matches](../../scripts/image_audit_contract.py) сортирует
только массив `packages` по [canonical](../../mlsecops/contracts.py) и
сравнивает SHA-256 всего канонического объекта с `OBSERVATION`. Для
`ROWS_SHA` отдельно хешируется канонический массив полных строк с путём
`/usr/bin/kubectl`, отсортированных тем же способом. Повторы сохраняются.
Оба эталона приведены [в таблице образа](#как-выбрать-образ).

Код 0 означает совпадение описи. В выводе остаются `scope=kind-observation-only`
и `release_ready=false`. Код 2 означает отказ. При ошибке чтения проверьте
файл, режим и принадлежность заданию. При расхождении описи действуйте
по [диагностике](#диагностика-отказа). Не заменяйте эталоны.

### Что осталось за пределами kubectl

В проверенной описи 718 строк Go. У каждой ровно один путь. После исключения
82 строк kubectl счётчик `other_go_by_path` даёт следующее разбиение.

| Путь внутри образа | Строк Go |
| --- | ---: |
| `/usr/bin/kubelet` | 136 |
| `/usr/local/bin/containerd` | 127 |
| `/usr/bin/kubeadm` | 96 |
| `/usr/local/bin/crictl` | 82 |
| `/usr/local/bin/ctr` | 72 |
| `/usr/local/bin/containerd-shim-runc-v2` | 34 |
| `/usr/local/bin/containerd-fuse-overlayfs-grpc` | 26 |
| `/usr/local/sbin/runc` | 25 |
| `/opt/cni/bin/host-local` | 11 |
| `/opt/cni/bin/portmap` | 10 |
| `/opt/cni/bin/ptp` | 10 |
| `/opt/cni/bin/loopback` | 7 |
| **Всего по 12 путям** | **636** |

Ещё 160 строк Debian (`type=deb`) учтены по одному разу на запись,
даже если путей несколько. Проверка суммы даёт `82 + 636 + 160 = 878`.
Количество строк не определяет число уникальных зависимостей или находок.

На Windows режим `projection` проверен на сохранённой описи. Для режима
`report` использован синтетический отчёт. Исходный файл задания при
этой сверке не читался. Тесты можно повторить без приватных данных.

```powershell
python -B -W error -m unittest scripts.image_node_observation_qualification
```

Тесты проверяют оба формата, сохранение повторов и отказ при неверном
задании, двух кандидатах на роль узла, изменении строки, неоднозначном пути
или подмене эталона kubectl.

## Как выбрать образ

Из корня копии прочитайте закреплённые значения в Windows PowerShell.

```powershell
git rev-parse HEAD
Select-String -Path infra/kind.yaml -Pattern '^\s+image:' -Encoding UTF8
Select-String -Path scripts/image_node_openssl.py -Pattern '^(AMD64|CONFIG|LAYERS|OBSERVATION) =|^    "sha256:' -Encoding UTF8
Select-String -Path scripts/image_node_kubectl_inventory.py -Pattern '^(BINARY|COUNT|ROWS_SHA|REVISION) =' -Encoding UTF8
```

В [конфигурации](../../infra/kind.yaml) ожидается одна запись `nodes[0].image`
с именем `kindest/node:v1.36.4`. Сверьте её с `IMAGES["baseline"]` в
[описании сборки](../../scripts/image_node_candidate.py) и с
[константами штатного узла](../../scripts/image_node_openssl.py).

| Объект | SHA-256 |
| --- | --- |
| Индекс образа | `099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed` |
| Дочерний манифест `linux/amd64` | `597367624b4748b74b98e4fe2d661cd78063d02ecdaca702fd90572375b83e67` |
| Конфигурация образа (`CONFIG`) | `0fa975026f71246c4e4744409d43e2e5884bb6e960851b438e50f455808c16f4` |
| Наблюдение `OBSERVATION`, эталон из `45030124975` | `cc0a096d336ebfd066edf84620be5f8ff8108cc83e722a1f922f2074df96f684` |
| 82 строки kubectl, `ROWS_SHA` из `45050360085` | `4a7be190380a4efe3b00c17ab5b7af9953600e717d6f7fea6980534e2f20cbda` |

Поля `etcd` и `dns` в `kubeadmConfigPatches` задают другие образы.
Контроллеры и [компоненты Kubernetes](../../scripts/image_kubernetes_inventory.py)
проверяются по собственным конфигурациям. Запись `k8s.io/kubelet` в
[реестре модулей](../../scripts/image_kubernetes_aliases_registry.json)
не доказывает состав файла `kubelet` на узле. Исключите также
`kindest/base`, [сборки узла и клиента 1.36.8](../evidence/cp2-refresh-2026-12-12.md#узел-и-клиент-kubernetes)
и кандидатов с заменой OpenSSL или runc. Совпадение 850 строк вне замен
в [парном сравнении](../../scripts/image_node_patches.py) показывает только
границы изменений.

## Сверка runc и kubeadm по двум заданиям

В [задании 159924237811, запуск 51732398576](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/51732398576/job/159924237811)
на `d29cb48ee8a75da6d18cc68e848a9b33beec2017` прошёл шаг
`Read runc and kubeadm build metadata from the cached stock image`.
**Задание в целом не прошло.** Проверка kubectl остановилась на
`control-module` с ошибкой `invalid_json`. [Условие запуска шага](../../.github/workflows/kind-kubectl-inventory.yml)
позволяет собрать диагностику после такого отказа. Её результат
`inconclusive`, `diagnostic_only=true`, `release_ready=false`.

[Сборщик](../../scripts/image_node_go_evidence.py) прочитал оба файла
из слоёв `stock.tar` для закреплённого образа `linux/amd64` без их запуска.
Сверены индекс, манифест, `CONFIG` и упорядоченные `LAYERS`.
В журнале этого шага возьмите объект JSON непосредственно перед строкой
`kind_go_evidence_sha256=`, без префиксов журнала и самой строки.
SHA-256 канонического объекта
`dedc5f5d691199944f7da57d5645896650137250707fe8a55e45f6614870e8fd`.

Сравнили пары «имя, версия» из `files[путь].modules` с полями `name`
и `version` в `observations.kind.packages` для того же единственного пути из
[проекции задания 159901684252](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/51725386299/job/159901684252)
на `60173d5`. Имена совпали без пропусков и дублей. Подсчёт включает
основной модуль и стандартную библиотеку.

| Путь | Основной модуль | Go | Строк Go / Syft | Имя и версия совпали | `(devel)` / `UNKNOWN` |
| --- | --- | --- | ---: | ---: | ---: |
| `/usr/local/sbin/runc` | `github.com/opencontainers/runc v1.4.3` | `go1.26.7` | 25 / 25 | 25 | 0 |
| `/usr/bin/kubeadm` | `k8s.io/kubernetes v1.36.4` | `go1.26.5` | 96 / 96 | 84 | 12 |

У 12 модулей kubeadm Syft указал `UNKNOWN`. В метаданных Go для тех же
имён стоит `(devel)`. Сборщик отклоняет явные строки замены `=>`.
Локальные замены в исходниках проверяются отдельно по
[go.work и go.mod ревизии kubeadm](../evidence/image-kubernetes-provenance-2026-11-20.md#почему-tag-to-version-замена-не-принята).
Все 12 имён есть в [реестре](../../scripts/image_kubernetes_aliases_registry.json)
с путями `staging/src/k8s.io/...`. Ревизия реестра совпала с ревизией
kubeadm. Само значение `(devel)` не доказывает замену. [Правило привязки](../../scripts/image_kubernetes_aliases.py)
для конфигурации узла возвращает `None`. Версию `v0.36.4` этим строкам
не присваиваем.

### Контрольные суммы и повторение

Для обоих бинарников сборщик указал `vcs_modified=false`. Ревизия runc
`bb14dabeb7185bb72c8c86735d090dcb20f36587`, для kubeadm
`bb826b1d48562f110659e64e8ec444327433db95`.

Теперь [парсер](../../scripts/image_node_go_evidence.py) отклоняет
несовпадение с ревизией соответствующей программы и любое значение `vcs.modified`,
кроме точного `false`. Для автономной сверки в закреплённом окружении
запустите `python -B -W error -m unittest scripts.image_node_go_evidence_qualification`.
Ожидайте `OK`. При расхождении с наблюдением оставьте опись неполной,
проверьте источник файла, версию Go и принадлежность слоя образу.
Не переносите эталон кандидата runc v1.4.4 в штатный v1.4.3.
Соответствие метаданных не заменяет независимую проверку бинарника.

| Что хешируется | SHA-256 runc | SHA-256 kubeadm |
| --- | --- | --- |
| Байты исполняемого файла | `cd10ed79df34b18565ab59e0f877ce2533b33d76f5e8321fb3afb960cf139e48` | `10d054585907f2c8bb823c84f6a66b3bd2a474c3d795475f04e9a44f78650fe6` |
| Вывод `go version -m` без первой строки | `075b33d2c909a2697d8ca8a503e66cfc0f019f73cd82a9055c0e962dd67ea64d` | `98ea8478ac8c502b77da2e389811735db83e338963b3d7df3331d6a17d2cffae` |
| Канонический массив `modules` | `d0fbdeaab1d7370ca1929cdaff168357c4419a6b6c9c2bcce31a42b52f420781` | `7fb964a6949f180ecb13611e11442dcb27fc13742fcc5281a1e26061910df04f` |
| Полные строки Syft по пути, сортировка по `canonical` | `e9a8b35e07603098f1489c9a1ebbe4582dc0bf3e3864c4d79b9cf252bc838484` | `3d4a9d0e19c0e82340cb656964d43fa246d39cec2602cfc993b48d29f5ea258f` |

В PowerShell из корня проекта передайте два сохранённых JSON. Команда
проверяет хеш отчёта, пересчитывает две последние строки таблицы и выводит
для каждого пути число записей, точных совпадений и расхождений.
Хеши в первых двух строках взяты из отчёта. Для их пересчёта нужны
исходные файлы и вывод Go.

```powershell
$GoEvidence = Read-Host 'Файл диагностики 51732398576'
$Projection = Read-Host 'Файл проекции 51725386299'
@'
import sys
from collections import Counter
from mlsecops.contracts import bounded_read, canonical, decode, digest, read_json
from scripts import image_kubernetes_aliases as aliases, image_node_openssl as node
from scripts.image_node_observation_qualification import qualify

def check(ok):
    if not ok:
        raise SystemExit("kind evidence mismatch")

go, projection = map(read_json, sys.argv[1:])
check(digest(canonical(go)) == "dedc5f5d691199944f7da57d5645896650137250707fe8a55e45f6614870e8fd")
qualify("projection", projection)
obs = projection["observations"]["kind"]
check(go["node_config"] == obs["image_id"] == node.CONFIG)
check(go["node_manifest"] == node.AMD64 and go["node_index"] == node.IMAGES["baseline"])
check(go["diff_ids"] == list(node.LAYERS))
raw = bounded_read("scripts/image_kubernetes_aliases_registry.json")
check(digest(raw) == aliases.proof_digest())
registry = decode(raw)
staging = {m["module"] for m in registry["modules"]
           if m["source_path"] == "staging/src/" + m["module"]}
check(registry["source_revision"] == go["files"]["/usr/bin/kubeadm"]["revision"])
check(go["files"]["/usr/local/sbin/runc"]["revision"] == "bb14dabeb7185bb72c8c86735d090dcb20f36587")
check(aliases.resolve(obs, node.CONFIG) is None)
for path, size, exact in (("/usr/local/sbin/runc", 25, 25), ("/usr/bin/kubeadm", 96, 84)):
    f = go["files"][path]
    check(f["vcs_modified"] is False)
    rows = [r for r in obs["packages"] if path in r["paths"]]
    check(len(rows) == len(f["modules"]) == size)
    check(all(r["type"] == "go-module" and r["paths"] == [path] for r in rows))
    check(digest(canonical(f["modules"])) == f["modules_sha256"])
    a = Counter(map(tuple, f["modules"]))
    b = Counter((r["name"], r["version"]) for r in rows)
    check(len({k for k, v in a}) == len({k for k, v in b}) == size)
    check((a & b).total() == exact)
    left, right = a - b, b - a
    check(all(v == "(devel)" and k in staging for k, v in left))
    check(Counter((k, "UNKNOWN") for k, v in left.elements()) == right)
    print(path, size, exact, left.total(), digest(canonical(sorted(rows, key=canonical))))
    print(f["revision"], f["elf_sha256"], f["buildinfo_sha256"], f["modules_sha256"])
'@ | python -B -W error - $GoEvidence $Projection
if ($LASTEXITCODE -ne 0) { throw 'Сверка остановлена' }
```

В двух заданиях исследован один образ. Из 121 пары «имя, версия» дословно
совпали 109. Для независимого подтверждения происхождения файлов нужна
сверка с доверенными релизными файлами или воспроизводимой сборкой этих версий.
Подпись [кандидата runc v1.4.4](../../scripts/image_node_runc.py)
и [архив Kubernetes v1.36.8](../../scripts/image_node_candidate.py) к ним
не относятся. Обе группы входят в те же 636 строк Go за пределами независимой
сверки kubectl. Покрытие CP2 остаётся 12/14, выпуск закрыт.

## Чеклист недостающих материалов

Для независимой проверки запросите материалы одной попытки аудита. Проверяйте
их в закрытом каталоге. В репозиторий не переносите архивы, сырые отчёты,
снимки среды и журналы.

- [ ] **Идентичность узла.** В `.runtime/evidence/image-audit.json` проверьте
  `scope=observed-runtime-image-audit-only`, `source_revision`, `source_fingerprint`,
  `policy_digest` и `run_id`. В `.runtime/image-audit/<run_id>/` сопоставьте
  `runtime-before.json` и `runtime-after.json` после канонизации. Нужен один
  контейнер с ролью `kind-node` и `image_id`, равным `CONFIG` (`sha256:` и хеш из таблицы).
  Найдите единственную цель с этим `reference`. Допустимый `config_id` цели
  равен `null` или `CONFIG`. По имени цели найдите единственный компонент
  `role=system`, `host_roles=["kind-node"]`. У него `observed_reference`,
  `runtime_image_id`, `image_config_id` и `image_id` должны совпасть с `CONFIG`.
  Исключите цель с `containerd_reference` и компонент с `local_alias` или
  `containerd_export`. Номер `runtime-NNN` зависит от запуска. [Сбор и сверка](../../scripts/image_scope.py).
- [ ] **Исходные байты.** Нужны индекс, дочерний манифест, конфигурация и оба
  слоя именно этого образа. Проверьте размер и хеш каждого объекта по его
  дескриптору, платформу и порядок слоёв. Хеши распакованных слоёв должны
  совпасть с `rootfs.diff_ids` и `LAYERS` по порядку. Восстановите итоговое
  дерево с учётом замен и удалений файлов, без запуска программ из образа.
  [Штатный аудит](../../scripts/image_audit.py) удаляет временный архив
  `<name>.tar`. Его `archive_digest` сам по себе не даёт исходных байтов.
- [ ] **Первичная опись.** Для найденного имени возьмите `<name>-sbom.json`
  (перечень компонентов, SBOM) и `<name>-scan.json` той же попытки. Сверьте
  хеши файлов с `sbom_digest` и `report_digest`. Проверьте Syft `1.54.1`,
  `source.metadata.imageID`, уникальность идентификаторов и связи с путями.
  Повторите [observe_packages и exact_observation_matches](../../scripts/image_audit_contract.py).
  Сравните с `package_observation` и с эталоном из таблицы. Для `OBSERVATION`
  сортируется массив `packages` по [canonical](../../mlsecops/contracts.py),
  затем хешируется весь канонический объект наблюдения. Хеш файла SBOM
  считается отдельно.
- [ ] **Независимая опись.** По итоговому дереву получите список установленных
  пакетов из базы dpkg с версиями и путями. Отдельно перечислите исполняемые
  файлы и библиотеки, включая файлы вне пакетов. Для каждого пути сохраните
  SHA-256, источник и привязку к пакету или проверенному артефакту сборки.
  Для Go нужны метаданные сборки, ревизия, версия компилятора, основной модуль,
  стандартная библиотека, зависимости и замены. Начните с
  [kubeadm и kubelet](../evidence/cp2-system-images-2026-10-28.md#native-inventory-на-3393480)
  и [штатного runc](#сверка-runc-и-kubeadm-по-двум-заданиям). Определите все остальные
  пути по самому дереву. Сопоставьте записи в обоих направлениях по пути, типу,
  имени и версии с сохранением повторов. Отдельно запишите пропуски, лишние строки,
  неоднозначные пути и необъяснённые версии. Для `UNKNOWN`, `(devel)` и локальных
  замен нужны доказательства связи конкретного файла с исходниками.
- [ ] **Контроль kubectl.** Сверьте SHA-256 байтов `/usr/bin/kubectl` с
  [хешем релизного файла](../../scripts/install_ci_tools.py). Отдельно выберите
  82 строки с этим путём в `paths`, отсортируйте по `canonical` и сравните
  SHA-256 канонического массива с [ROWS_SHA](../../scripts/image_node_kubectl_inventory.py).
  В [kubectl_attribution](../../scripts/image_observed_kubectl.py) ожидаются
  `scope=stock-node-kubectl-only`, `qualification_run=45053630761` и
  `supplemental_complete=true`. Проверьте оба `go_detection_controls` и
  девять разных координат, включая `k8s.io/cli-runtime`. Хеш `database_sha256`
  должен совпасть с `database_files["6/vulnerability.db"]` этой попытки.
  Сохраните исходные совпадения по идентификаторам пакетов. Не переносите
  эти девять координат на другие файлы без отдельного подтверждения.

## Диагностика отказа

| Признак | Действие оператора |
| --- | --- |
| Расходятся конфигурация, снимки или роль | Остановить сверку. Проверить принадлежность файлов одной попытке и цепочку от индекса до конфигурации. Для другого digest собрать самостоятельные доказательства. |
| `source_identity`, `report_scope` или `projection_identity` | Проверить формат входа, ревизию и задание. Не смешивать отчёты разных запусков. |
| `node_ambiguous_or_missing`, `node_identity` или `component_identity` | Сверить роли, имена и конфигурации с исходными снимками. Не выбирать по номеру `runtime-NNN`. |
| `node_inventory` или `kubectl_node_inventory` в `kubectl_attribution_error` | Проверить весь объект из 878 записей вместе с метаданными. Не менять эталон под полученный хеш. |
| `kubectl_inventory` | Сверить 82 строки по пути клиента. При ошибке штатной атрибуции проверить и набор модулей с версией `UNKNOWN`. |
| `kubectl_original_changed` или `kubectl_original_binding` | Проверить байты обоих первичных файлов, идентификаторы пакетов, базу и исходные результаты. Запросить исходный комплект у владельца, не объединять разные попытки. |
| Хеши совпали, но нет независимой описи или остались расхождения | Передать владельцу CP2 идентификатор попытки, digest образа и очищенную разницу по путям. Отметить недостающие артефакты. До разбора покрытие остаётся неподтверждённым. |

При `package_binding_validated=true` и `scan_executed=true` штатный узел
сохраняет `coverage_profile=unapproved-system`, `diagnostic_only=true`,
`sbom_validated=false` и причину `image_audit_runtime_application_coverage_unapproved`.
[Правила аудита](image-audit-troubleshooting.md#go-detection-controls)
сохраняют `fail` при High или Critical. При неполном покрытии без таких
находок результат `inconclusive`. Оба исхода запрещают выпуск.
Диагностика только читает данные, откат не нужен. Даже полная сверка
материалов сама по себе не меняет решение [M18](../acceptance.md#m18).
