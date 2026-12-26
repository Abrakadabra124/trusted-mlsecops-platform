# Эксплуатационные процедуры

- [Восстановление оригиналов M18 в отдельном каталоге](operations/m18-owner-restore.md).
- [Сборка черновика M18 из 12 архивов](operations/m18-owner-draft.md) и [проверка индекса владельца](operations/m18-owner-index.md).
- [Порядок приёмки R1 из чистой копии](operations/r1-acceptance-handoff.md). Подготовка утверждённого плана, сбор оригиналов одной попытки, проверка очистки и решение M18.

- [Происхождение пяти программ Cilium Agent](operations/r1-cilium-provenance.md) и [состав системного образа узла kind](operations/r1-kind-provenance.md). Порядок проверки двух открытых профилей CP2 и границы существующих доказательств.

- [Архив M22 и отказ при подмене методики](operations/m18-review-primary.md). Условия сохранения, проверка после очистки и восстановление из подтверждённой копии.

- [Исходная оценка модели и повторное чтение M21](operations/m18-intake-primary.md). Сверка допуска, независимого чтения, отдельных обращений к контрольной выборке и восстановление после потери архива.
- [Проверка воспроизводимости и решения о выпуске после остановки сервисов](operations/m18-decision-primary.md). Отдельные архивы M06 и M10, сохранение исходных наблюдений и проверка отказа при повреждении.

- [Восстановление исходных M01, M04, M05 и M20 после удаления стенда](operations/m18-isolation-primary.md). Как сверить четыре исходных отчёта, два формата хеширования и результаты предсказаний во время сбоев.

- [Проверка образов после обновления базы уязвимостей и восстановление от 12 декабря](operations/image-audit-troubleshooting.md). Порядок проверок etcd, PostgreSQL, MLflow и привязки данных.

## Проверка DNS после смены CoreDNS

CoreDNS отвечает на DNS-запросы внутри Kubernetes. Ошибка его конфигурации может оставить Pod в состоянии Ready и при этом нарушить поиск сервисов. После смены образа создать новый одноразовый кластер через `kubernetes-trust.yml`. Проверка ждёт завершения rollout, сверяет образ каждой готовой реплики по данным Kubernetes и containerd, затем отправляет запрос к сервису `kube-dns` из сетевого пространства узла. Адрес службы Kubernetes берётся из API в том же запуске. [Проверка](../scripts/kube_coredns_probe.py), [workflow](../.github/workflows/kubernetes-trust.yml).

В [проверке CoreDNS 1.15.0](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44959047411) обе реплики были готовы. Сервис `10.79.0.10` вернул `10.79.0.1` для `kubernetes.default.svc.cluster.local.`, что совпало с адресом из API. При отказе сверить закреплённый манифест Linux AMD64 и config запущенной реплики. Если образы совпали, проверить селектор `kube-dns`, готовность реплик и ответ на тот же запрос из сети узла. Завершить диагностику проверкой удаления одноразового кластера.

Актуальный CoreDNS 1.15.0 прошёл [проверку двух реплик с откатом](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/49013755781/attempts/1) и [публикацию с двойным чтением](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/49014920970/attempts/1). В новом кластере сопоставьте [закреплённую версию](../infra/kind.yaml) с `manifest=sha256:774652080a3f3a6be5a6c63eaab572a2cde1290357942e66b360aa9a63cb166d` и `config=sha256:0607e7ba1023b70b28ad21dab008c8f796bde5e3310f4c8a49c1757b30aaa42c` для обеих реплик. Внутренний запрос к `10.79.0.10` должен вернуть ровно `10.79.0.1` для `kubernetes.default.svc.cluster.local.` в этом профиле.

При сбое до переключения сначала проверьте обе реплики и адреса готовых получателей запросов службы kube-dns. Только отсутствие ответа допускает до десяти попыток. При ошибке запуска инструмента или неожиданном ответе остановите проверку, сохраните код причины. Для отката восстановите конфигурацию предыдущего коммита `f0cc8e5` в отдельной ветке и повторите проверку в новом одноразовом окружении. Не присваивайте прежней версии результаты аудита новой.

## Проверка etcd при создании кластера

etcd хранит состояние Kubernetes. При изменении версии запустить `kubernetes-trust.yml` на проверяемом коммите в новом одноразовом кластере GitHub Actions. В шаге `Verify the running etcd image and endpoint` проверяются готовность Pod, digest манифеста и конфигурации фактически запущенного контейнера. Затем клиент etcd запрашивает состояние сервера по TLS и сверяет номер версии и идентификатор выбранного лидера. В одноузловом кластере лидер должен совпасть с участником, который ответил. [Конфигурация](../infra/kind.yaml), [проверки и очистка](../.github/workflows/kubernetes-trust.yml).

При отказе сначала определить, на какой проверке остановился шаг. Если расходятся digest, сверить закреплённый манифест для Linux AMD64 со сведениями `crictl inspecti`. Если версия верна, но лидер отсутствует, проверить готовность именно этого Pod и ошибки endpoint. После диагностики убедиться, что шаг удаления одноразового кластера завершился. Предыдущую конфигурацию воспроизводить в отдельном свежем кластере. Для существующего каталога данных понижение версии требует собственной процедуры восстановления.

Для версии от 12 декабря ожидаются `sha256:9136ee21874b9bb7ca584406c9ab67bf12a9a059bb922964352f151471346a73` у манифеста и `sha256:1eda83bcea4730d0c84aef42888bf0a962bf8bf8270797417c94cc84a18a18e1` у конфигурации. Это разные объекты. Сравните с [квитанцией издателя](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/49013665811/attempts/1) и выводом [проверки чистого кластера](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/49015124787/attempts/1). Убедитесь в наличии `single_member_leader=verified`. Удаление должно закончиться отсутствием одноразового узла. [Разбор расхождений и повторный аудит](operations/image-audit-troubleshooting.md).

### Предыдущие проверки etcd

Для etcd 3.6.17 на коммите `af2f362` проверены оба digest, ответ endpoint, равенство идентификаторов участника и лидера, а также последующие проверки Kubernetes trust. Результат относится к развёртыванию с пустым хранилищем. [Протокол GitHub Actions](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44957210068).

Передача точного публичного source-only image между свежими hosted jobs,
внешний owner witness и cleanup с readback:
[source image runbook и playbook](operations/source-image-transfer.md).
[Native evidence](evidence/source-image-transfer-2026-11-20.md).

Интерфейс для ручного запуска кампании, входы трёх получателей и подтверждение
удаления описаны в [процедуре передачи образа кампании](operations/ci-campaign-image.md).

Сохранение исходной trust identity при создании producer, неизменяющий retry
и разбор неполного bootstrap:
[original trust provisioning](operations/bootstrap-trust.md).

Приватный тестовый канал между отдельными GitHub Actions jobs, управление
временным ключом, проверка затрат и exact-run artifact cleanup:
[private CI channel](operations/private-ci-channel.md).

Дополнительные проверки четырёх закреплённых Kubernetes images, объединение
исходных findings, exact-ID cleanup и восстановление после отказа:
[Kubernetes supplemental runbook и playbook](operations/kubernetes-supplemental-scans.md).
[Результаты и границы доказательств](evidence/kubernetes-supplemental-scans-2026-11-20.md).

Наблюдение реальных JSON/CycloneDX/trace результатов закреплённого Go scanner,
разбор DB-update/cleanup отказов и безопасный повтор:
[Go PURL runbook и playbook](operations/go-purl-observation.md).

Финальное сведение одного frozen candidate описано в
[процедуре M18](operations/final-evidence.md).

Исходные M23 stage/owner packets, заранее закреплённый перечень критериев и
повторная проверка после teardown: [security primary](operations/m18-security-primary.md).

Подготовка приватного переноса того же frozen candidate между заданиями:
[проверка происхождения пакета и остановки издателя](operations/campaign-handoff.md),
[восстановление приватного хранилища](operations/private-assets.md),
[подписанный приватный журнал](operations/ci-campaign-journal.md),
[перенос семи архивов производителя и сценарии отказа](operations/ci-original-media.md),
[проверка двух зашифрованных архивов и сборка черновика M18](operations/ci-primary-recovery.md),
[проверка завершения и очистка](operations/ci-campaign-terminal.md),
[отдельный получатель M13/M14/M15](operations/ci-serving-job.md),
[ограниченный доступ заданий](operations/campaign-access.md),
[единая подготовка четырёх пакетов](operations/ci-campaign-producer.md),
[приёмка M11/M12 в отдельном задании shared](operations/ci-shared-job.md),
[точный пакет и verifier](operations/frozen-candidate-transfer.md),
[аутентифицированное шифрование](operations/ci-transfer.md).
Это проверенные локальные компоненты; hosted handoff ещё не подключён.
Их соединение с проверкой исходных подписей и окна после расшифровки:
[candidate transfer](operations/ci-candidate-transfer.md).

Перенос в новый owned SQL и совместная hosted-проверка M11/M12:
[сквозной consumer playbook](operations/ci-consumer-native.md),
[проверка SQL ownership и исходных bytes](operations/consumer-candidate-storage.md).
Сохранение первичных M11/M12 до удаления consumer state и historical replay:
[shared primary](operations/m18-shared-primary.md).
Сохранение исходных M02/M03/M07 для следующих serving phases:
[upstream receipts](operations/ci-upstream-transfer.md).
Это подготовленные механизмы; результат нового native workflow и общий R1
требуют отдельной проверки, независимо от локальных qualification tests.

Последовательные owned clusters M13/M14/M15 с тем же consumer SQL и cleanup
после удаления временного context: [serving lifecycle](operations/ci-serving-recovery.md).
Сохранение исходных preimages и проверка архива обычными offline readers:
[приватный serving export](operations/ci-serving-primary.md).
Эти API прошли offline qualification и scoped review. Их
[исполняемый driver и hosted playbook](operations/ci-serving-native.md)
соединены; native результат и перенос приватного архива за пределы
disposable runner ещё не подтверждены.

Сохранение и повторная проверка оригинальных M13/M14/M15 packets:
[serving primary](operations/m18-serving-primary.md). Отказ по времени
qualification permit и порядок возврата serving identity:
[единый цикл ownership](operations/candidate-campaign-ownership.md) и
[проверенный неуспешный запуск](operations/shared-serving.md#отказ-из-за-окна-qualification-permit-14-ноября-2026).

- [T29: первичные signed evidence и replay](operations/security-primary-evidence.md):
  registry pins, полные outbox/collector/incidents, source bindings и восстановление
  после неполного retention. Общий M23 остаётся обязательным отдельным gate.

- [T29: sequence gap и здоровый ML при audit outage](operations/security-outage.md):
  fixed phases, actual monitoring windows, controlled audit boundary, original-event
  recovery, owned cleanup; component sequence/outage на c57d3f6 подтверждены,
  общий M23 остаётся открытым.

- [T29: защищённый TLS transport](operations/audit-tls.md): certificate/endpoint,
  bounded deadline, original-event recovery и история qualification failures.
- [T29: первичное состояние аудита Kubernetes](operations/kubernetes-security-state.md):
  role mounts, explicit provisioning, отказ вместо reset и ещё обязательный native deployment.

- [T29: producer heartbeat](operations/producer-heartbeat.md): durable counter,
  lifecycle scheduler, collector readback, schema1 refusal и recovery без reset.

- T29 [Аудит перед promotion](operations/security-events.md#аудит-на-границе-promotion): schema2 migration, диагностика fresh signed audit, SQL readback до retry, отсутствие reset и collector recovery. [Evidence](evidence/promotion-audit-2026-11-11.md): реальный outage/transaction rollback/cleanup, controlled authorization; полный M23 открыт.

- [T29: producer outbox и intake](operations/security-events.md#producer-outbox-и-отказ-intake):
  operator config, private provisioning, unknown-result retry, readback и
  эскалация без reset. [Native evidence](evidence/security-event-sources-2026-11-11.md).

- [T18/M15: monitoring](operations/model-monitoring.md): frozen reference, достаточность
  окон, drift/recall, replay/gaps и безопасная диагностика. Collector/delivery,
  quarantine и cold restart проверены компонентно; full M15 открыт.

- [M14: фиксированный нагрузочный профиль](operations/load-profile.md). Client/golden contracts,
  учёт ошибок и таймаутов, диагностика 429, неполного окна и audit shutdown.
  [M14 с monitoring принят на cab2cad](evidence/m14-monitored-load-cab2cad.md);
  исторические shutdown failures остаются reliability debt до M18.
- [M13 accepted synthetic profile](evidence/m13-privacy-acceptance-2026-11-06.md),
  `b03a5d9` / 42248499786. Более ранние component-status записи ниже исторические.

CP3/T16 2026-11-06: [ordinary CLI privacy](evidence/kubernetes-cli-privacy-2026-11-06.md) **component pass**, `36cd71d` / 42225259346 success. 22 CLI checks + 28 actual-candidate checks, 222 Linux executions / 0 skips, 175 clean Windows tests. Три CLI modules проходят 95% statements/branches отдельно; closed audit, parent recheck и owned cleanup подтверждены. Full M13 остаётся inconclusive: service-output inventory/closed windows, controlled/actual composition и общий gate. M22 independent 0/2, image findings и M18/R1 открыты.

[M13 Kubernetes private logs](operations/kubernetes-privacy.md): ownership/stream/cleanup, immutable probe bundle, missing migration и CRI terminal race. [Native component verified](evidence/kubernetes-privacy-2026-11-06.md); полный M13 остаётся открытым.

- [M11: свежая общая проверка trust lifecycle](operations/trust-acceptance.md). Привязка candidate/source, primary traces, независимые отзывы, expiry/replay/rollback/signers, fail-closed итог и scoped cleanup. Runner реализован; общий native запуск ещё не принят.

- [Ротация release signer и история политик](operations/release-signer-rotation.md). Signed transition для одной роли, явная migration 2, свежий online trust, отказ при конфликте/expiry, полный backup/restore истории и ambiguous commit. [SQL/history evidence](evidence/release-signer-history-2026-11-06.md) и [live SQL/HTTP/ONNX evidence](evidence/release-signer-live-2026-11-06.md): `94f56a3` / 42198344418 success, 37 rotation + 36 recovery + 68 live cases, cleanup verified. Controlled assurance не закрывает полный M11. [Решение и границы](decisions/0055-release-signer-policy-history.md).

- [Live root rotation на actual candidate и прерванные проверки](operations/authority-root-rotation.md#live-qualification-на-том-же-candidate). Native `45c6bf8` / 42183215170 verified: HTTP отказ за 4.358405479 s, явный новый Engine с прежними permit/model, сохранённые histories/revocations и cleanup. [Evidence и fresh checkout](evidence/candidate-root-rotation-2026-11-06.md); полный M11 остаётся открыт.

- [Плановая ротация ключа trust authority](operations/authority-root-rotation.md). Native `d18c361` / 40959762631 verified: две подписи, переход 2 -> 3, additive migration, сохранённые revocations/history, четыре точных отказа, retry без записи и явная смена serving config. 502 Linux method executions; полный M11 не закрыт.

- [Откат целого bundle с новым approval](operations/bundle-rollback.md). Native `f2f102c` / 40952320387 verified: sequence 1 -> 2 -> 3, разные модели A -> B -> A, три history refusals, unchanged journal при отказах/retry, revoked target denied и cleanup. 459 Linux method executions; полный M16 не закрыт.

- [Файловые границы артефактов U03](operations/artifact-files.md). Linux scope проверен: 22 filesystem methods, contracts 146/50 полностью покрыты, native serving/cleanup pass на `6c65a83`. Диагностика и восстановление после I/O failure; Windows compatibility не закрывает ACL/reparse races.

- [Файлы signing keys и SQL probe при оптимизации Python](operations/signing-files-and-sql-probes.md). U01/U02: Linux canary 6/6, оба модуля 100% statements/branches, native serving/tracking/M06 на 9362c04 pass. Последующее исправление U03 в Linux scope описано отдельно; Windows ACL остаётся открытым.

- [Независимые authority: отзыв модели и ключа на одном candidate](operations/independent-authority-revocation.md). Native bfe295b / 40936376995 verified: отдельные CA/PVC/history, точные final cold causes/no-worker, неизменный соседний state, journal и cleanup. Full M11 открыт.

- [Actual candidate: повтор старого подписанного trust-документа](candidate-trust-replay.md). Native dba0f75 / 40922974146 success: still-valid v5 отказан после v7, exact replay cause, cache invalidation, no-late-ML, новый working Engine и cleanup; полный M11 открыт.

- [Actual candidate: clock rollback/skew и недействительная подпись trust response](candidate-clock-cache.md). Native 2b11bf5 / 40916783930 success: 5 faults, exact causes, cache invalidation, no-late-ML, fresh recovery и cleanup; полный M11 открыт.

- [Actual candidate: outage, blackhole, policy change и восстановление](candidate-trust-lifecycle.md). Native 0485996 / 40911041271 success: exact cold denial/recovery, неизменный journal, key revoke последним и cleanup; полный M11 открыт.

- [Импорт CPU runtime: известное PCI warning, bounded capture, отказ и восстановление](operations/runtime-bootstrap.md). Native 801a9ed / 40905790753 success, 14 Linux tests и весь configured-serving сценарий.

- [Действующий предыдущий sequence: отказ откату и идемпотентный retry текущего](promotion-replay.md). Native 801a9ed / 40905790753: exact sequence refusal, unchanged journal, current retry и working serving; полный M11 открыт.

- [Совместный snapshot CAS и promotion journal](promotion-snapshot.md). Native `b191555` / 40898945667: unchanged CAS + authorities/events/heads при expired retry и key revocation; owned cleanup подтверждён. Полный M11 открыт.

- [Actual-candidate key revocation: положительный inference, live trace и точный cold Reader refusal](candidate-key-revocation.md). [Native evidence](evidence/candidate-key-revocation-2026-10-29.md): first 503 за 5.290494312 s, 70 cases pass; ключ не удаляется из revocation set. Полный M11 открыт.
- [Approval expiry: HTTP trace, cold refusal, expired retry и явный release sequence 2](approval-expiry.md). Native `9485893` verified: отказ до expiry, expired retry без ledger writes и recovery CLI. Полный M11 ещё не закрыт.
- [Trust blackhole: TCP timeout, исходный lease deadline, UID-bound cleanup и восстановление](trust-blackhole.md). Native `b5a933e` verified: первый HTTP 503 за 13.149598977 s, TCP recovery без auto-reactivation; обязательный компонент M11, не весь gate. Причина intermittent worker startup stderr остаётся открытой.

- [M12 candidate inference: подпись, input contract, startup/attach, timestamps и cleanup](candidate-inference-contract.md#runbook-отказа). [Native 180 cases pass](evidence/m12-inference-2026-10-29.md); прежний intermittent load failure не объявлен исправленным. Разбирать только фиксированные diagnostic codes, не публиковать raw stderr и не отключать verification ради ready.

- [Kubernetes serving: 503, attach/RBAC, UID-bound cleanup и восстановление](kubernetes-serving.md#runbook-503-или-незавершённая-очистка). Native component `e068328` verified, предыдущие отказы/source-lock/TTY/audit/HTTP fixes сохранены; full M12/M13/R1 не заявляются.

- [Изолированный promotion: отказ верификатора, crash/deadline, неизвестный SQL commit и owned cleanup](kubernetes-promotion.md#ранбук-отказ-неизвестный-commit-или-cleanup).

- [Kubernetes authority: ownership, TLS/SQL/network диагностика, неопределённый исход публикации и outage recovery](kubernetes-trust.md#ранбук-authority-не-запускается-или-не-читается).

- [Promotion CLI и передача в Reader](promotion-entrypoint.md#ранбук-и-плейбук). Подписанные CAS references, отдельные operator pins, отказ без assurance, exact retry и разбор неоднозначного commit. Credential scope не заменяет отдельную OS/Kubernetes-изоляцию promoter.

- [M22 absolute matrix и reviewer handoff](absolute-poisoning.md#ранбук-диагностика-и-воспроизведение). 36+6 trainings, проверка 300 primary files, отказ при подмене fraction/candidate, owned cleanup и отдельные условия independent challenges. Partial M22 не разрешает release.

- [CP2 training validation и candidate trial](noise-training-validation.md#диагностика-и-воспроизведение). Train-only параметры, раздельные v1/v2 outcomes, source lock/solver failures, actual-candidate M08/M09 и owned cleanup. Validation pass не разрешает release.

- [Изолированный Kubernetes node candidate](operations/node-candidate.md). Verified server archive, закреплённый base, same-DB comparison, запрет локального запуска и отдельные условия adoption. Build success не закрывает image coverage или R1.

- [Сквозной refusal walkthrough](operations/r1-walkthrough.md). Чистый checkout -> данные/training/evaluation -> реальный отказ promotion -> qualification HTTP/metrics/audit -> восстановление той же модели при остановленной source БД. Не full R1 acceptance; только disposable Linux/hosted CI.

- [Private primary audit packet, RB-68/PB-42](operations/audit-evidence-troubleshooting.md). Parent nonce, signed permit, exact retained bytes, independent HTTP admission/outcomes и terminal observation failures; [evidence](evidence/audit-evidence-2026-10-20.md). Полный M13 не принят.

- [Fresh private receipt admission, RB-67/PB-41](operations/privacy-evidence-troubleshooting.md). Independent signed primary, timestamps/cases/accounting, reserved parent marker и fail-closed recovery; [evidence](evidence/privacy-evidence-2026-10-20.md). Это не полный M13 и не public-safe report.

- [Full-lifecycle serving output observation, RB-66/PB-40](operations/serving-output-troubleshooting.md). Bounded child FDs, sealed captures, deferred publication, strict wire и forced-stop limits; [evidence](evidence/serving-output-2026-10-19.md), [карта M13 channels](privacy-output-map.md).

- [Private source-to-request correlation, RB-65/PB-39](operations/audit-correlation-troubleshooting.md). Exact payload/envelope hashes, legacy/mismatch/unresolved windows, отдельные release/qualification authorities и безопасный rollback; [evidence](evidence/audit-correlation-2026-10-19.md).

- [Public audit export, RB-64/PB-38](operations/audit-export-troubleshooting.md). Closed-spool ownership, bounded projection, incomplete windows и безопасный cleanup; [evidence](evidence/audit-export-2026-10-19.md). Не repair stale lease и не полный M13.

- [Controller privacy, lifecycle и cleanup, RB-63/PB-37](operations/controller-privacy-troubleshooting.md). Constant CLI/lifespan diagnostics, native readback, partial/ambiguous reader startup и cancellation; [native fe1437e evidence](evidence/controller-privacy-2026-10-19.md): 18 + 70 tests / 0 skips, actual controller snapshot и owned CLI SIGINT. Полный M13 не принят.

- [Serving metrics и bounded scrape, RB-62/PB-36](operations/serving-metrics-troubleshooting.md). Operator identity/quotas, final-send/disconnect, schema/canary checks, source-lock correction и safe rollback; [native 93de1b6 evidence](evidence/serving-metrics-2026-10-19.md): 35 metrics tests, 78 candidate cases, 69 approved samples. Полные M13/R1 остаются открытыми.

- [Worker startup diagnostics и core policy, RB-61/PB-35](operations/worker-privacy-troubleshooting.md). Guard до input/runtime imports, constant errors и native wait-status proof; [evidence](evidence/worker-privacy-2026-10-19.md) сохраняет Windows skip и pending Linux qualification.

- [Serving privacy и полнота capture, RB-60/PB-34](operations/serving-privacy-troubleshooting.md). Native telemetry/redirect controls, bounded canaries и fail-closed диагностический probe; [evidence](evidence/serving-privacy-2026-10-19.md) фиксирует native 621d355, 77 candidate cases и ограничения полной CI/M13-приёмки.

- [HTTP audit lifecycle, RB-59/PB-33](operations/serving-http-audit-troubleshooting.md). Fail-closed admission, owned intent, actual send/cancel, pending quota ownership и safe recovery; [evidence](evidence/serving-http-audit-2026-10-18.md) фиксирует native 281e902 pass и отдельное Windows fsync limitation.

- [Audit admission и durability, RB-58/PB-32](operations/audit-admission-troubleshooting.md). Bounded reservations, owned ack, pending writer и mixed event versions; HTTP integration рассматривается отдельно в RB-59.

- [Private context handoff, RB-57/PB-31](operations/serving-context-troubleshooting.md). Release/qualification separation, generation binding и 503 diagnostics без раскрытия private refs; HTTP event sink рассматривается отдельно в RB-59.

- [Retained audit storage, RB-56/PB-30](operations/audit-retention-troubleshooting.md). Rotation/expiry, same-boot restart, guard ownership и неизвестное состояние после interruption. [Evidence](evidence/audit-retention-2026-10-16.md) отделяет локальные contracts от native qualification.

- [Private audit journal core, RB-55/PB-29](operations/serving-audit-troubleshooting.md). Accepted/durable/unconfirmed, bounded queue/disk, retained writer ownership и safe failure handling. [Evidence](evidence/serving-audit-2026-10-15.md) не заменяет будущую HTTP/M13 qualification.

- [Client identity и quotas, RB-54/PB-28](operations/serving-client-troubleshooting.md). 401/429/503, bounded credentials, retained in-flight tickets и safe recovery без reset quotas. [Evidence](evidence/serving-clients-2026-10-15.md) различает unit/loopback и native qualification.

- [HTTP deadline и зависшее доверие, RB-53/PB-27](operations/serving-deadline-troubleshooting.md). Sticky generation fence, retained pending operations, paused established SQL query и unpause-before-drain. [Evidence](evidence/serving-deadline-2026-10-15.md) отделяет controlled от native проверки.

- [Actual candidate qualification, PB-26/RB-50/RB-51/RB-52](operations/candidate-serving-troubleshooting.md). Source/permit binding, expiry, key separation, owned-authority outage, timestamped HTTP trace и online recovery. [Candidate evidence](evidence/candidate-serving-2026-10-15.md) и [outage evidence](evidence/http-trust-outage-2026-10-15.md) отделяют contracts от native результатов. Qualification не разрешает release.

- [Serving API, PB-25/RB-48/RB-49](operations/serving-troubleshooting.md). Liveness versus readiness, auth/schema/overload, worker deadline/cleanup, cancellation accounting, thread-start failure, resource-profile mismatch и verified reload. [Evidence](evidence/serving-api-2026-10-14.md) не смешивает component fixture с полным ML release.

- [Проверенное чтение release, PB-24/RB-46/RB-47](operations/release-reader-troubleshooting.md). Journal не заменяет approval; material integrity, head race, expiry и revoke не обходятся cached model. [Evidence](evidence/release-reader-2026-10-14.md) отдельно отмечает controlled fixture, настоящий SQL и отсутствующий runtime endpoint.

- [Online trust, PB-23/RB-44/RB-45](operations/trust-troubleshooting.md). Отдельная authority, irreversible revoke, outage/clock/expiry, conflicts и запрет переноса устаревшего доверия из backup. [Evidence](evidence/online-trust-2026-10-14.md) различает controlled clocks, actual TLS SQL и оставшуюся endpoint integration.

- [Promotion recovery, PB-22/RB-42/RB-43](operations/promotion-recovery-troubleshooting.md). Общий snapshot CAS/journal, внешний backup-id pin, source-offline qualification, maintenance при неопределённом import и запрет overwrite поздних записей. [Evidence](evidence/promotion-recovery-2026-10-14.md) отделяет controlled tests от native результатов.

- [Promotion ledger, PB-21/RB-40/RB-41](operations/promotion-ledger-troubleshooting.md). Ambiguous commit, concurrent sequence, expiry после lock, безопасный retry и запрет неполного backup/обнуления journal. [Evidence](evidence/promotion-ledger-2026-10-14.md) различает controlled SQL fixtures и полноценное ML approval.

- [Release proposal/authorization, PB-20/RB-38/RB-39](operations/release-authorization-troubleshooting.md). Диагностика отказа, schema/time binding, interrupted publication, idempotent retry и rollback без удаления evidence. Controlled и native результаты раздельно в [evidence](evidence/release-authorization-2026-10-14.md).

## Проверенные локальные процедуры

- [Robust training, PB-19/RB-37](operations/robust-training-troubleshooting.md). Paired baseline/candidate, fixed probes/utility guards, диагностика convergence и source-lock mismatch без ослабления policy. Controlled и native outcomes раздельно в STATUS.
- [Evasion и abstain, PB-18/RB-36](operations/robustness-troubleshooting.md). Frozen inference-time budget, domain-support guard, отличия statistical failure от runtime error, безопасное повторение и запрет tuning по опубликованным probes.
- [Scoped Kubernetes intake, PB-17/RB-35](operations/scoped-intake-troubleshooting.md). Реальные controller identities, scheduling deadline/process failure, Pod UID observations, отдельный promoter readback и запрет reset budget. Controlled/native evidence отдельно в STATUS.
- [Сверка intake evidence, PB-16/RB-34](operations/intake-gate-troubleshooting.md). Fresh Docker/SQL campaign, защита от stale/foreign/partial reports, ownership cleanup и обязательный inconclusive при отсутствующей scoped-controller matrix. Controlled и native evidence разграничены в STATUS.
- [Подписанные отказы intake, PB-15/RB-32/RB-33](operations/intake-denial-troubleshooting.md). Read-only проверка отрицательного документа, потеря SQL persistence, безопасный retry без refund и явно изменяющий disposable-lab replay. Controlled contracts проверены; native CI evidence отражается в STATUS.
- [Приём ML-артефакта, PB-14/RB-29/RB-30/RB-31](operations/artifact-intake-troubleshooting.md). Независимый scan, сохранение fail/inconclusive, native timeout/crash и clean-after-faults, Windows symlink privilege, Docker и порядок ownership bootstrap перед evidence.
- [Qualification и ресурсы стенда, PB-13/RB-27/RB-28](operations/qualification-environment-troubleshooting.md). Сохранение failed CI attempt, один диагностический rerun без reset budget; установленное исчерпание Docker subnet pool. Recovery действий над networks здесь не проводилось.
- [Контракт ONNX, PB-12/RB-25/RB-26](operations/model-contract-troubleshooting.md). Диагностика export/graph/labels, неизвестных protobuf-полей и runtime outputs; безопасная свежая qualification без обхода policy или reset рабочего holdout.
- [Подписанные материалы candidate, PB-11/RB-22/RB-23/RB-24](operations/material-bundle-troubleshooting.md). Сначала read-only lineage, затем явно изменяющая publication в owned lab; отказ на tamper/subject, безопасный повтор interrupted writes, SQL serving readback без approval и исправление сравнения эквивалентных ключей.
- [Candidate lineage, PB-10/RB-20/RB-21](operations/candidate-lineage-troubleshooting.md). Read-only сверка настоящих подписанных SQL материалов, нерасширенные роли, сохранение разных runs при одинаковых model bytes и контролируемая ошибка записи evidence.
- [Asset dependency graph, PB-09/RB-19](operations/asset-graph-troubleshooting.md). Структурный fixture, hosted-захват графа одного evaluated candidate, отрицательные проверки promotion и отзыв dataset с проверкой rollback в штатном M19.
- [Image audit, RB-18](operations/image-audit-troubleshooting.md). Диагностика отсутствующих длинных CI log lines, полная публикация JSON без переоценки findings, vendor triage и запрет небезопасной замены runtime.

Ранбук объясняет, как распознать проблему и выбрать безопасное действие. Плейбук задаёт конкретную последовательность; исполняемая версия автоматизирует только обозначенные действия. Наличие инструкции само по себе не доказывает успешное восстановление.

- [Tracking: диагностика и встреченные bootstrap-проблемы](operations/tracking-troubleshooting.md). Исполняемый read-only плейбук проверяет configuration, ownership/runtime policy и HTTPS без изменения сервисов. Отдельно описаны chmod/CHOWN, отсутствие опубликованного порта, частичный bootstrap и TLS.
- [Воспроизводимость и наблюдение за CI](operations/reproducibility-troubleshooting.md). Проблемы canonical JSON, неполного pairwise comparison и недоступности API; порядок проверки input digests, повторных запусков и отрицательных сценариев.
- [Шаблон incident record](operations/incident-template.md). Содержит границы воздействия, evidence, действия, rollback, критерии восстановления и следующий шаг.
- [M06 gate и PB-04](reproducibility-gate.md). Свежая campaign, сверка отчёта с сохранёнными материалами, explicit state, stale-image/source checks и fail/inconclusive диагностика.
- [Holdout budget, PB-05 и RB-08/09/10](operations/holdout-budget.md). Read-only ledger, исчерпание попыток, неопределённый commit, restore без ложного refund и проверка отказа до labels/worker.
- [Независимая оценка, PB-06 и RB-11/12](operations/evaluation-troubleshooting.md). Недостаток labels, undefined metrics, противоречивый signed report, подмена subject и безопасная проверка исправления.
- [Единый M07, PB-07 и RB-13/14](evaluation-gate.md). Свежая campaign, stale image/report, неполные contract results, ownership-safe cleanup и повтор без reset рабочего holdout budget.
- [Poisoning campaign, PB-08 и RB-15/16/17](operations/poisoning-troubleshooting.md). Различение statistical violation и runtime failure, сверка первичных материалов, защита input от перезаписи, сохранение отрицательных результатов и повтор без ослабления policy.

Для каждого нового существенного сбоя обновлять этот каталог и соответствующий ранбук одновременно с исправлением. Ошибки разработки и controlled negative tests не называются production-инцидентами.

## Планируемые сценарии продукта

Эти процедуры - **спецификация для T14-T23**, не готовые команды к существующему кластеру. Конкретные CLI, permissions и alert routes появятся при реализации. Любое действие сохраняет audit и не раскрывает raw data/keys. Ответственные роли описаны в [карте продукта](product-map.md).

## 1. Dataset или model tampering

**Сигнал:** digest/signature/subject mismatch. **Ответственный:** security reviewer + platform operator.

1. Остановить promotion и изолировать объект, не удаляя forensic evidence.
2. Записать actual/expected digest, identities, source request и текущий approved release.
3. По inventory graph найти все зависимые runs/models/releases/endpoints, включая общий preprocessing/runtime policy. Отозвать затронутое множество, сверить реально работающие digests; не ограничиваться сменой alias или одной моделью.
4. Проверить audit источника, storage write permissions и возможности скомпрометированного credential.
5. Пересоздать candidate из отдельно проверенных inputs; провести полный gate set.

**Восстановление:** только новый approval или разрешённый совместимый release без компрометации. **Проверка:** M03, M10-M12, M19; runtime digest соответствует принятому решению, независимая ветвь не отозвана ошибочно.

## 2. Poisoning или подозрительная разметка

**Сигнал:** targeted probe anomaly, ухудшение slice, необычный источник labels. **Ответственный:** data owner + ML engineer + security reviewer.

1. Freeze promotion и обратную связь из подозрительного источника.
2. Отделить integrity violation от семантически допустимых, но подозрительных данных.
3. Сравнить clean control, affected sample IDs, label provenance и attacker budget.
4. Не считать высокий confidence или нормальную среднюю accuracy оправданием модели.
5. Проверить исправленную независимую выборку и необходимость полного retrain.

**Восстановление:** утверждённый clean dataset и полный independent evaluation. **Проверка:** M07-M09, M22; пропущенные challenge cases остаются в отчёте, абсолютный бюджет и доля poisoned rows указаны вместе.

## 3. Drift без подтверждённого ухудшения

**Сигнал:** data/prediction shift при достаточном window. **Ответственный:** ML owner.

1. Проверить schema, пропуски, изменения upstream и состояние самой telemetry.
2. Проверить sample size, bins/reference version и сезонность.
3. Дождаться зрелых labels или явно оставить качество неизвестным.
4. При необходимости ограничить использование/включить abstain и отправить данные на review.
5. Не запускать auto-promotion. Новое обучение возвращается через quarantine и все gates.

**Проверка:** M15, отдельные alerts для распределений и подтверждённой model quality.

## 4. Revocation, compromise key или недоступный trust service

**Ответственный:** security operator, с approver для повторного выпуска.

1. Отозвать затронутый key/release/policy и ограничить credential.
2. Проверить распространение revocation до работающих replicas.
3. Истечение trust lease переводит ML-путь в 503; это ожидаемая безопасная деградация, не повод выключать verifier.
4. Проверить, какие прежние releases тоже подписаны скомпрометированным key. Автоматически доверять им нельзя.
5. Перепроверить материалы, обновить trust roots разрешённой процедурой и выдать новые approvals.

**Проверка:** M11; measured reject time, audit reason и отсутствие serving отозванного digest. Root-of-trust recovery требует отдельного защищённого доступа, не секретов из Git.

## 5. Canary failure и rollback

Запуск из чистого checkout, измерения и разбор отклонений описаны в [ранбуке M16](operations/canary-rollout.md).

**Ответственный:** platform operator + release approver.

1. Остановить дальнейшее увеличение traffic при превышении error/latency threshold.
2. Выбрать предыдущий whole bundle с действующей policy, совместимой schema и без revocation.
3. Создать новое rollback approval, связанное с source/target digests и причиной.
4. Переключить desired state, дождаться verified readiness и проверить несколько реальных ответов с digest.
5. Если подходящего release нет, выключить ML-advice и открыть [локальную очередь ручного рассмотрения](operations/manual-review.md) по digest заявки.

**Проверка:** M16; RTO, отсутствие mixed artifacts, logs и клиентские ответы.

## 6. Disaster recovery

**Ответственный:** platform operator, data owner подтверждает доступность/retention данных.

1. Выбрать согласованный metadata+artifact snapshot и записать момент начала recovery.
2. Восстанавливать в отдельное окружение, не поверх единственной рабочей копии.
3. Восстановить metadata, immutable objects и approvals; ключи через отдельный защищённый процесс.
4. Сверить все referenced digests и текущую trust policy. Старый backup не отменяет последующую revocation.
5. Выполнить golden inference, проверить модель/схему/логи и измерить полный RTO/RPO.

Для воспроизведения всего M17 и разбора отказа используйте [операторский плейбук восстановления из ежедневной копии](operations/storage-recovery-acceptance.md). Устройство SQL-адаптера и сверка 1 000 предсказаний описаны в [ранбуке восстановления кандидата](operations/m17-restore-companion.md).

После остановки стенда используйте [повторную проверку M16](operations/m18-canary-primary.md)
и [плейбук сохранения и проверки M17](operations/m18-recovery-primary.md).

**Проверка:** M17. Успешное чтение backup archive без usable verified inference недостаточно.

## 7. Retention и вывод модели из эксплуатации

**Ответственный:** data owner + release owner.

Найти все model/dataset references, запретить новые approvals, отозвать serving-разрешение, перевести клиентов на согласованную замену. Только затем удалять артефакты по политике хранения; запрещено удалять объект, ещё нужный действующему разрешённому release. Правовые сроки и основания устанавливаются для реального набора отдельно, не придумываются в lab.

Если удаление данных влияет на обученную модель, определить необходимость retrain или retirement. Удаление raw rows само по себе не доказывает machine unlearning. Сохранять минимальный допустимый audit без запрещённых персональных данных.

## 8. Неполный intake, нарушение worker boundary или audit gap

**Ответственный:** security reviewer + platform operator. **Сигнал:** inconclusive scanner, denied worker operation, неизвестный producer, sequence gap или недоступный audit sink.

1. Блокировать новую promotion; сохранить ограниченный технический report без raw payloads. Отсутствие findings при отсутствии покрытия не считать clean.
2. Проверить claimed/actual format и digest, scanner exit status и scanned count. После conversion проверяется новый артефакт; unsafe loader не запускается рядом с credentials.
3. При worker policy violation остановить Job, проверить доступ к labels/keys/controller, отозвать затронутые credentials и releases по фактическому воздействию. Недоверенный stdout не является authoritative evidence.
4. При audit gap проверить trusted producer, sequence и heartbeat, восстановить доставку с idempotent event IDs. Потерянные события не заменять выдуманными записями.
5. Повторить intake, isolation probes и replay; получить отдельное разрешение на возобновление. Уже работающий serving следует своей trust lease/availability policy, а не неявному auto-restart из-за alert.

**Проверка:** M20, M21, M23. Измерить восстановление telemetry и перечислить реально утраченные evidence; при неизвестном воздействии оставить риск открытым.

## Обязательный incident record

Для M23 contract/config/signature failures использовать [ранбук событий безопасности](operations/security-events.md).
Его текущая проверка компонентная; durable collector и promotion outage gate ещё не приняты.

Для интерфейса `/monitoring/ui` использовать [ранбук операторской панели](operations/monitoring-dashboard.md):
доступ, квоты, недоступность API, неполные окна, очистка ключа и воспроизведение проверок.

После остановки monitoring producer/sink использовать
[плейбук безопасного перезапуска](operations/monitoring-restart.md). Он требует
сохранного epoch registry, нового явно назначенного epoch и подтверждения gap;
потерянная память процесса не считается восстановленной историей.

При отказах приёма непроверенных меток использовать
[ранбук и плейбук карантина обратной связи](operations/feedback-quarantine.md):
role boundary, bounded submission, idempotent retry, curator readback и запрет
превращения claim в approved dataset.

Для доставки отзыва из committed trust history использовать
[наблюдение и восстановление событий доверия](operations/trust-security-events.md):
read-only диагностика, stable replay, operator-pinned rotation и эскалация при
утрате истории, повреждённом outbox или истёкшем registry.

Для actual inventory rejection и восстановления его доставки использовать
[inventory observer](operations/inventory-security-events.md): pinned candidate/
graph inputs, одна очередь на producer/epoch, original-event retry и запрет
подмены expected baseline ради успешной проверки.

Для постоянного наблюдения за trust history использовать
[periodic trust observer](operations/periodic-trust-observer.md): один bounded child,
heartbeat только после подтверждённой проверки, потеря SQL/collector, restart
без reset и проверка очистки собственного процесса.

Для credential/role denials HTTP использовать
[identity source](operations/identity-security-events.md): private source config,
bounded owned child,503 при недоступном аудите, pending retry и проверка reap
перед перезапуском serving.

Время, тип инцидента, затронутые dataset/model/bundle digest, исполнители и права, выполненные действия, разрешённый следующий state, влияние на пользователей, ссылки на redacted evidence, остаточный риск и owner follow-up. Пароли, signing keys и исходные payloads сюда не включаются.

[T07. Общий scoped candidate и перенос SQL-истории](operations/controller-delivery.md)

[M21 on the controller candidate](operations/controller-intake.md)
