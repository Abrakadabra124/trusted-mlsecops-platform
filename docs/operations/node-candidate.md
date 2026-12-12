# Изолированный Kubernetes node candidate

## Повторяемая сборка клиента 1.36.8+r1.1

В [первой сборке из исходников](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/49010874298/attempts/1) и [чистой повторной сборке с проверкой API](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/49011582981/attempts/1) получен один и тот же ELF SHA-256 `2bf0a2490a27e72319d016699a148ec7f7e9cfc37505165cc2f7319fbfc146f3`. База исходников Kubernetes `1abd67dc4ffb0df7ceec088d2235ed34f0e2f398`, изменённое дерево `9338eaab34b9cd12e1b41917ecca5f2176d5a673`. Изменения зависимостей учитываются явно. В Go build info остаётся `vcs.modified=true`. Компилятор Go 1.26.12 закреплён по SHA-256, для восьми [архивов модулей](../../scripts/kubectl_rebuild.lock.json) дополнительно сверяются SHA-256 и обе суммы Go.

| Клиент в одном запуске | Critical | High | Unknown | Medium | Low |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1.36.4 | 3 | 22 | 7 | 10 | 1 |
| 1.36.8 | 0 | 0 | 7 | 3 | 1 |
| 1.36.8+r1.1 | 0 | 0 | 0 | 3 | 1 |

Проверены 82 строки состава модулей, девять координат локальных замен и исходная версия корневого модуля отдельно. Байты базы Grype не менялись. Запросы к тому же API прошли, точный отказ NotFound получен, подтверждено `kubectl_rebuild_cluster_absent=pass`. Канонический SHA-256 отчёта `87c45a77451ebef8c95d5f2b553e85aa9284c9af748c8e090b5bd9a7fb1e9a2f`. Итог `diagnostic-clear` относится только к проверенному файлу. Штатный клиент runner и файл внутри образа узла ещё не заменены.

### Порядок повторения и отказа

На проверенном коммите запустите [kubectl-rebuild.yml](../../.github/workflows/kubectl-rebuild.yml) в Actions. Сравните с предыдущим запуском дерево, бинарник, хеш данных сборки и описи. В [промежуточном запуске](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/49011145628/attempts/1) кэш Go занял каталог, который сканер должен создать сам. Для ошибки `FileExistsError` на этапе `scanner-controls` проверьте, что сравнение использует новый каталог `measurements` внутри временного каталога задания. Не удаляйте чужие каталоги и не допускайте повторного использования неизвестной базы. [Отрицательные тесты](../../scripts/kubectl_rebuild_qualification.py) воспроизводят конфликт и отклоняют подмену одного из четырёх хешей. При несовпадении остановите процедуру до проверки входов. Возврат к штатному клиенту не требует отката файлов, так как тест запускает отдельную копию.

## Новая проверка 12 декабря 2026 года

[Контрольные результаты](../evidence/cp2-refresh-2026-12-12.md) относятся к отдельным диагностикам. Установленный сервер остаётся `v1.36.4`. Проверка [двух официальных kubectl](../../.github/workflows/kubectl-pair.yml) сверяет хеш каждого бинарника, ревизию, полный список модулей, девять локальных замен и идентичность базы на всех этапах. Для версии 1.36.8 проверяется совпадение исходных файлов Go с опубликованными модулями. Проверка [доступа к API](../../scripts/kubectl_candidate_smoke.py) читает объекты того же кластера, проверяет их идентичность и требует точный ответ NotFound для случайного имени. В отчёт не записываются адрес сервиса и UID.

Запустите `kubectl-pair.yml` и `node-candidate.yml` вручную на одной проверенной ревизии. Каждый workflow использует свою базу, сравнивайте пары только внутри одного запуска. При несовпадении источников или ответов API не переносите бинарник в runtime. При Unknown сохраняйте отказ до обновления зависимостей и повторной проверки. Удаление временного кластера подтверждается отсутствием имени и контейнера узла. Измерение узла не меняет pin в `infra/kind.yaml`.

## Подготовка следующей сборки kubectl по результатам аудита

В полном списке исходного ELF все 24 совпадения с оценками Critical или High приходятся на три зависимости. В 17 случаях сканер указал стандартную библиотеку Go 1.26.5, в шести случаях `golang.org/x/net v0.56.0`, в одном случае `golang.org/x/text v0.39.0`. Во всех 24 записях поле `fix.state` равно `fixed`. Для изолированной пересборки можно проверить сочетание Go 1.27.4, x/net v0.62.0 и x/text v0.43.0. Эти версии уже измерены в образе контроллера томов на той же базе Grype. Для kubectl ещё предстоят сборка, сравнение исходных находок и проверка работы клиента. [Измерение kubectl](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45053630761/attempts/1), [полный аудит](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45055336132/attempts/1).

Для контрольной сборки зафиксированы commit `bb826b1d48562f110659e64e8ec444327433db95` и Git tree `fc33f1c27e7da2f11ad2d9fe5a9dbe86395f0ca4`. Полученный архив GitHub имел SHA-256 `edde021b39188a92163596c3887372bc4164467927b426dd75c586ff927fa182`. Оператор может взять исходники через Git на этом коммите и выполнить `git rev-parse HEAD^{tree}` в Bash. При работе с архивом учтите подстановку Git-метаданных в трёх файлах, а именно `hack/lib/version.sh`, `staging/src/k8s.io/client-go/pkg/version/base.go` и `staging/src/k8s.io/component-base/version/base.go`. После восстановления этих трёх исходных Git blobs проверены пути, режимы и байты 29 205 файлов. Вычисленный корневой tree совпал с опубликованным. Перед изменением зависимостей сохраните привязки локальных staging-модулей из go.mod и опись vendor. [Исходный коммит Kubernetes](https://github.com/kubernetes/kubernetes/commit/bb826b1d48562f110659e64e8ec444327433db95).

## Сверка kubectl в полном аудите узла

Запустите `gh workflow run runtime-image-audit.yml --ref main`. Для повтора на коммите с первым измерением выполните `gh run rerun 45055336132 --repo Abrakadabra124/trusted-mlsecops-platform`. В компоненте с ролью `kind-node` откройте `kubectl_attribution`. Сверьте путь ELF, SHA-256 описи 82 записей, config узла и хеш базы. Поле `supplemental_complete` должно быть `true`, `scans` должно содержать девять разных PURL. Свежий девятый скан указан в `fresh_purl`. При наличии `kubectl_attribution_error` сохраните причину и проверьте первичную опись, соответствие образа и завершение восьми предыдущих сканов. Сверяйте неизменность всех прежних находок узла и `runtime_audit_cluster_absent=pass` после очистки. [Проверенный запуск](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45055336132/attempts/1).

## Проверка kubectl в системном образе узла

Для повтора измерения на `8486b03c95a55eb349f52dc426854c7f4030e283` выполните `gh run rerun 45053630761 --repo Abrakadabra124/trusted-mlsecops-platform`. Для текущей версии основной ветки используйте `gh workflow run kind-kubectl-inventory.yml --ref main`. На одноразовом раннере задание проверяет OCI index, manifest linux/amd64, config и слои штатного узла kind. Оно читает `/usr/bin/kubectl` из созданного контейнера до его запуска, удаляет контейнер и проверяет отсутствие по ID.

В JSON сверьте хеши ELF, список из 82 пакетных записей, девять координат модулей, результаты двух положительных контролей Grype и хеш базы. Исходные совпадения бинарника находятся в `original_matches`, дополнительные измерения по модулям в `supplemental`. Если изменился файл, состав, источник или база, считайте измерение неопределённым до разбора. При несовпадении восьми повторных сканов со старым аудитом сверьте версию и байты базы. При `status=fail` откройте `original_severities` и результаты по каждому модулю.

В первой попытке ELF совпал с официальным kubectl v1.36.4, SHA-256 `8b8f088da2dab964f853b38464033b1be15ede2839eca751482357c45abdd05a`. По девяти дополнительным координатам `v0.36.4` найдено 0 совпадений. В оригинальном бинарнике осталось 34 совпадения по 29 уникальным идентификаторам, включая 3 Critical и 21 High. 23 совпадения относятся к стандартной библиотеке Go, 7 к `golang.org/x/net`. Хеш канонического полного отчёта `553c8c26c32058eb812a684ffc24dd2c870d351e5ea9b13f615736909ba700c3`. Сохраняйте `node_profile=unapproved-system` и исходные находки до проверки всех компонентов узла. [Проверка файла](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45053630761/attempts/1), [официальная контрольная сумма](https://dl.k8s.io/release/v1.36.4/bin/linux/amd64/kubectl.sha256).

Неделя 1 «Контекст и foundation», T02 «Foundation P0 и совместимые зависимости». Ответственный: platform operator. Область: разрешённый disposable GitHub-hosted CI. Локальные Docker/WSL/Kubernetes/SQL не запускаются. Build/audit candidate не является adoption или закрытием CP2/R1.

## Симптом и причина

[Observed audit 40767489025](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40767489025) впервые просканировал все 14 targets. Kind node и Kubernetes control-plane images содержат Critical/High matches. Текущий node pin использует Kubernetes 1.36.4 и прежнюю базу kind. [Kubernetes 1.36.6](https://github.com/kubernetes/kubernetes/releases/tag/v1.36.6) опубликован 28 октября, но manifest `kindest/node:v1.36.6` при проверке registry отсутствовал (404).

[Kind 0.33.0](https://github.com/kubernetes-sigs/kind/blob/v0.33.0/pkg/cmd/kind/build/nodeimage/nodeimage.go) поддерживает `kind build node-image --type file` из локального server archive. Его [base pin](https://github.com/kubernetes-sigs/kind/blob/v0.33.0/pkg/build/nodeimage/defaults.go) не обновлён и в проверенном upstream commit `2b29bebb68be838c81ed868cc4f21836c5b1c911`. Поэтому patch Kubernetes измеряется отдельно от оставшихся OS/container-runtime/CNI/etcd/CoreDNS проблем. Замена номера версии сама по себе их не исправляет.

## Закреплённые материалы и границы

[Builder](../../scripts/image_node_candidate.py) использует:

- серверный архив `v1.36.8`, SHA-256 `c0cf933a34c31d39c30a5201730bb4841d74e8e577f7dcadf4178c797bbc845d`, сверенный с [контрольной суммой](https://dl.k8s.io/release/v1.36.8/kubernetes-server-linux-amd64.tar.gz.sha256)
- kind `v0.33.0`, установленный [checksum-pinned installer](../../scripts/install_ci_tools.py);
- base `docker.io/kindest/base:v20260820-69b56db7@sha256:8098fa3cae05bc15d9c4b93a566d19e1f8e65a25e26ebeb993b6cb41142cf791`; registry response hash сверён, Linux/amd64 child manifest `sha256:49207c7d517ca84ea87c880d314e2ebf25ae7f5dc85f54238f543a8b6681970f`;
- baseline `kindest/node:v1.36.4@sha256:099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed` и отдельный тег `trusted-mlsecops:node-v1.36.8-candidate`.

Архив загружается потоково с лимитом 2 GiB в новый каталог. До сборки проверяются checksum, hosted Linux x86_64, чистый checkout, версия kind и свободное место. Existing path не перезаписывается. После сборки фиксируются image config IDs, source revision и hashes исходных материалов; перед и после audit binding читается заново. Чужой/изменившийся candidate или source запрещает результат.

Kind сам импортирует вспомогательные images по upstream tags. Их результирующие байты требуют отдельного runtime inventory перед adoption. Старый base сохраняет уязвимые OS/Go runtime components. Docker commit не даёт заявления о побайтно воспроизводимой сборке; checksum не заменяет независимую проверку identity издателя. Здесь измеряется только проверяемый patch candidate, полный foundation ещё не принят.

## Плейбук запуска и диагностики

1. Прочитать branch/head и проверить активные runs: `gh run list --workflow node-candidate.yml`. Не запускать повтор при уже работающем job. Для первого добавления workflow используется push в отдельную ветку `codex/cp2-node-candidate`; следующие запуски доступны через workflow_dispatch после регистрации GitHub.
2. На разрешённом hosted runner [workflow](../../.github/workflows/node-candidate.yml) устанавливает lock, выполняет negative contracts и pinned tool install. Builder отвергает локальную Windows и self-hosted runner до первого runtime command.
3. Выполнить `uv run --locked python -m scripts.image_node_candidate`. Это создаёт только отдельный образ, не изменяет `infra/kind.yaml`, не создаёт рабочий cluster и не публикует image в registry.
4. Собрать текущие worker/tracking для обязательных audit controls. Выполнить `uv run --locked python -m scripts.image_audit --compare-node-candidate`. Baseline/candidate сканируются теми же Syft/Grype и одним snapshot базы, с обязательными Go-module/stdlib detection controls. Diagnostic result не может разрешить application coverage.
5. Прочитать `gh run view <run-id>` и bounded summary. Сравнивать findings по package/advisory, фиксируя версии и config IDs. Нельзя объявлять удалённые совпадения устранением всех угроз или считать исчезновение неизвестного package доказательством полноты.
6. При checksum/source/config/DB mismatch остановить цепочку. При High/Critical оставить fail; при Unknown или неполном покрытии оставить inconclusive. Проверить конкретный refusal, не добавлять waiver и не изменять порог ради зелёного job.

Kind обычно удаляет собственный build container через deferred cleanup. При timeout/cancellation это не гарантируется: runner disposal является границей очистки данного эксперимента. На машине пользователя cleanup не выполняется; global prune/reset запрещены. Перед повтором убедиться, что предыдущий hosted job terminal. При неизвестном результате не публиковать или принимать образ.

## Проверка и дальнейший adoption

Controlled tests проверяют ограничения runner, dirty checkout, нехватку места, неверный kind, archive digest/size, build failure, source/image substitution и отказ выдавать coverage при чистом diagnostic scan. Проверены **201 audit cases, 12 observation/Go/diagnostic methods и 7 node candidate methods**; builder до CLI entrypoint имеет 66/70 covered statements, 23/24 branches. Это controlled результаты, они не заменяют native сборку. Native result записывается только после terminal CI; первая проверка этого нового пути ещё требуется.

Успешный build report имеет scope `node-candidate-build-only`, release_ready=false. Общий diagnostic audit закономерно остаётся fail/inconclusive при текущей старой базе и unapproved application profiles. Перед adoption нужны актуальная база, полный inventory встроенных runtime images, функциональные M01/M04/M05/M21 и security checks на тех же bytes. Новый immutable image публикуется и перепроверяется отдельно; только затем меняются node/kubectl pins и version guards согласованным commit. Rollback на этом этапе не нужен: текущий runtime pin не меняется.

## Native результат 2026-10-29 МСК

[40777426055](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40777426055), head `f8a15c45b4544036df4de65fa904198ed2c5d065`, job `123130219970`: **failure**, attempt 1. Builder завершился success, затем общий audit корректно отказал. Сборка 01:07:17-01:08:35 МСК; audit 01:09:01-01:12:34 МСК. Все пять inputs просканированы, detection/Wolfi/оба Go controls pass. Worker/storage/tracking имеют 0 Critical/High/Unknown.

| Измерение на одной DB | Baseline 1.36.4 | Candidate 1.36.6 |
|---|---:|---:|
| Catalogued packages | 878 | 878 |
| Critical matches | 67 | 61 |
| High matches | 394 | 349 |
| Unknown matches | 70 | 67 |
| Medium matches | 195 | 183 |

Baseline config `sha256:0fa975026f71246c4e4744409d43e2e5884bb6e960851b438e50f455808c16f4`; candidate config `sha256:801636e7c8a763aff10e5612c33d3c650e907a929a14fcf54fa564c8c8314105`; base config `sha256:816692b104dfc1ccc2bf183a2c61bf5d40c8fbc232dd5c71210f4d71f622061d`. Source materials digest `72f61cbf79b17d01b90d32bdaf46f424a5f8b473a309b492095869a98c1e854c` повторно проверен после audit.

Syft наблюдает `k8s.io/kubernetes v1.36.6` в `/usr/bin/kubeadm`, `/usr/bin/kubectl`, `/usr/bin/kubelet`. Go 1.26.5 этих binaries сменился на 1.26.10, но старые runtime binaries всё ещё содержат Go 1.26.7. Matches являются package/advisory совпадениями, не уникальными CVE. Версии x/net, x/crypto и gRPC в [upstream go.mod 1.36.6](https://github.com/kubernetes/kubernetes/blob/v1.36.6/go.mod) остались прежними; patch Kubernetes не устраняет весь dependency scope.

**Решение: candidate не принят и не опубликован как новый runtime artifact.** Измеренное уменьшение findings не разрешает adoption. Нужны remediation base/runtime и зависимостей, разбор Unknown, application profiles и функциональная проверка перед сменой pins. CI build container завершён штатным kind builder; cluster/SQL здесь не запускались. Артефакт жил на disposable runner, durable registry image этим run не создан.
