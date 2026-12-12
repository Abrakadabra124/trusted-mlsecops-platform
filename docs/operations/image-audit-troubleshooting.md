# RB-18: отказ image audit и неполный просмотр CI

## Если образ отвечает, но аудит не подтверждает его состав

1. Сопоставьте полную ревизию, номер попытки и SHA-256 базы Grype. Номер `runtime-NNN` может измениться между запусками. Ищите образ по `observed_reference`, `image_config_id` и `coverage_profile`.
2. В [чистом запуске 11afde1](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/49015124787/attempts/1) сверьте ответ единственного лидера etcd, обе реплики CoreDNS и результат запроса к kube-dns. Состояние Ready само по себе не подтверждает получение правильного ответа. Результат проверки службы не даёт разрешения на выпуск модели.
3. Проверьте [контрольные суммы](../evidence/cp2-refresh-2026-12-12.md) и определите причину отказа. Если digest манифеста правильный, а конфигурация отличается, остановите применение образа и перепроверьте архитектуру Linux/amd64. Если совпали оба идентификатора, но не опись, сравните 154 строки для etcd или 202 для CoreDNS, включая пути и дубликаты. Не подставляйте хеш из отказавшего отчёта непосредственно в проверяющий код.
4. Если только старый образ провайдера томов содержит Unknown, оставьте решение сравнительной проверки `inconclusive`. Когда появятся подтверждённые оценки, проверьте оба образа на одной свежей базе и повторите проверку создания, повторного подключения и удаления тома с возвратом штатного контроллера. Без квитанции очистки и проверки архива новый digest не применять.
5. Если источник ошибки не установлен, сохраните номер попытки, оба SHA-256, код причины и версию сканера. Возвращайте согласованную ревизию манифеста, профиля и проверки отдельным изменением. Выполняйте весь цикл в новом временном окружении. Откат не меняет ранее зарегистрированные находки.

## Повтор после обновления базы уязвимостей, 12 декабря 2026 года

Оператор работает с публичным репозиторием и одноразовыми GitHub-hosted runners. [Контрольные результаты и хеши](../evidence/cp2-refresh-2026-12-12.md). Сохраняйте номера попыток и полный SHA ревизии для каждого запуска. Не переносите результаты между ревизиями.

1. Начните со сверки `git status --porcelain`, `git rev-parse HEAD`, статуса последнего workflow и имён упавших шагов. Не считайте красный результат ошибкой сборки, пока не проверите заполненность JSON. При отсутствии отчёта, превышении возраста базы или нарушении очистки сохраните отказ, проверьте состояние одноразового runner и причину до следующего запуска.
2. Если `pip-audit` останавливает запуск, выделите зависимость и минимальную исправленную версию. После точечного изменения lock проверьте diff по пакетам. Ошибка `source_lock_mismatch_explicit_update_required` требует подтвердить список изменённых входов генератора и дважды сопоставить размер и SHA-256 исходных данных с прежним выходом. При различии остановитесь для пересмотра данных. В случае 12 декабря совпали оба результата, изменена только запись `inputs.uv.lock`. Не отключайте `validate_lock`.
3. Для проверки инфраструктуры запустите в Actions соответствующие workflow на проверенной ветке. Следующие команды инициируют отдельные проверки и не публикуют образы. Между запусками перепроверьте, что ветка не сдвинулась.

```bash
gh workflow run kubernetes-trust.yml --ref main
gh workflow run runtime-image-audit.yml --ref main
gh workflow run r1-walkthrough.yml --ref main
gh run list --branch main --limit 8
```

4. Для etcd сопоставьте ссылку из `infra/kind.yaml`, реально запущенный ready-контейнер, config и repoDigest. Версия и ненулевой идентификатор лидера проверяются внутри одноразового кластера. В конце проверьте отсутствие узла. При расхождении прекратите допуск, восстановите ранее проверенную конфигурацию отдельным коммитом и повторите чистый запуск. Не меняйте существующий кластер вручную.
5. Если блокируют пакеты Wolfi, обновите согласованные версии во всех затронутых рецептах. Зафиксируйте индекс пакетов и ожидаемые описи в тесте до сборки. Запустите `image-audit.yml` и `tracking.yml` на проверенной ревизии. Для PostgreSQL требуются восстановление на отдельном томе, контрольные предсказания, очистка и нулевые Critical, High и Unknown у кандидатов. Само сравнение не меняет digest хранилища. Сверяйте отдельно вывод worker, tracking, исходного PostgreSQL и двух кандидатов.
6. Если тест MLflow возвращает `tracking_probe_failed:ConnectionError`, отделите ошибку доступа HTTP от обрыва транспорта. Сопоставьте режим фоновых задач проверочного и постоянного серверов, номер последней пройденной проверки и состояние процесса. Повторите квалификацию с сохранённой изоляцией. Не выгружайте URL с учётными данными, переменные окружения или серверные логи. Не считайте сервис исправным до проверки записи, чтения, отказов, перезапуска и M06.
7. Новый PostgreSQL допускается к отдельной публикации только штатным `storage-artifact.yml` из проверенного main. Этот шаг изменяет реестр. Для применения проверьте анонимное чтение manifest по digest и совпадение config с испытанным образом. После отдельного коммита с новым адресом повторите полный аудит, проверку доверия и восстановление. При ошибке оставьте выпуск модели закрытым. Не перезаписывайте старые теги и единственную копию хранилища.

## Три воспроизводимых запуска на основном коммите 8077024

В первой попытке всех трёх запусков проверялся коммит `8077024c4df6d4b28022636074dc5fa8df9ff070`. Для повтора на этом же источнике оператор может использовать GitHub CLI. Каждый запуск работает на отдельном одноразовом раннере.

```shell
gh run rerun 45051712147 --repo Abrakadabra124/trusted-mlsecops-platform
gh run rerun 45051712150 --repo Abrakadabra124/trusted-mlsecops-platform
gh run rerun 45051712514 --repo Abrakadabra124/trusted-mlsecops-platform
```

Проверьте `headSha`, номер попытки и итог каждого задания. В [проверке кластера](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45051712147/attempts/1) сверьте digest etcd, выбранного лидера, ответ DNS и повторную сверку Pod контроллера томов. В [полном аудите](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45051712150/attempts/1) сравните первичный JSON с опубликованной копией и проверьте `runtime_audit_cluster_absent=pass` после удаления узла. В [сквозном сценарии](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45051712514/attempts/1) проверьте одну ссылку кандидата до и после восстановления, причину решения о выпуске и число совпавших контрольных строк. Для сравнения результатов аудита между датами сверяйте SHA-256 файла `6/vulnerability.db`.

## Штатный запуск опубликованного контроллера томов

При обычном запуске `python -m mlsecops.cluster bootstrap` переключает штатный контроллер kind на образ из реестра проекта. Ожидаемые manifest digest и config ID зафиксированы в [local_path_pin.py](../../mlsecops/local_path_pin.py). Для воспроизведения в чистом checkout выполните `gh workflow run kubernetes-trust.yml --ref main`. В шаге `Verify the public volume provisioner and repeat reconciliation` сверьте поля `registry_reference` и `config_id` с файлом на проверяемом коммите. При повторном применении должны сохраниться UID Deployment и Pod, а поле `changed` должно стать `false`. Эта же сборка проверяет работающий etcd и адрес, возвращаемый DNS.

При отказе `local_path_bootstrap_baseline_unrecognized` проверьте образ и владельца существующего Deployment. При `local_path_published_cri_mismatch` сопоставьте manifest digest и config ID из containerd с опубликованной квитанцией. Если переключение прервалось, bootstrap сверяет UID и спецификацию перед возвратом штатного образа. При `local_path_restore_ownership_changed` сохраните журнал и снимок объекта в приватной области проекта для разбора владельцем. Последний шаг журнала должен подтвердить удаление принадлежащего запуску кластера.

Для полного аудита запустите `gh workflow run runtime-image-audit.yml --ref main`. Сохраните SHA источника, версию базы сканера, профиль `local-path-provisioner-published`, число пакетов, результаты остальных компонентов и итоговое решение. Профиль требует совпадения реестра, digest, config и всех 59 записей. Изменение любой записи требует новой квалификации образа. Архив, прошедший проверку тома, и его независимое чтение из публичного GHCR доступны в [журнале публикации](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45049960229).

## Проверка тома и восстановление контроллера

Для проверки выполните `gh workflow run local-path-rebuild.yml --ref main`. После успешного сканирования workflow разворачивает отдельный kind-кластер. Проверьте поля отчёта шага `Provision a test volume, remount, delete and restore the stock controller`. Один и тот же `candidate_config_id` должен присутствовать в сканировании и в работающем Pod контроллера. Поля `pvc_bound` и `remount_verified` подтверждают выдачу тома и чтение записанных данных вторым Pod. У испытательного класса политика `Delete`; для постоянного проектного хранилища действует `Retain`.

При отказе сохраните поле `reason` и сведения о том, какие проверки завершились. Сверьте привязку `claimRef.uid`, состояние PVC и PV и адрес каталога тома, записанный provisioner. Проверьте поля `pvc_deleted`, `pv_deleted`, `backing_directory_absent`, `restored_stock_config_id` и `cleanup_verified`. После удаления кластера должно появиться `disposable_pvc_cluster_absent=pass`. Для выпуска системного образа workflow использует архив прошедшего сканирования только при успешных проверках тома, отката и очистки. [Журнал испытания](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45048228181), [квалификация](../../.github/workflows/local-path-rebuild.yml).

## Пересборка provisioner и проверка библиотек

Запустите `gh workflow run local-path-rebuild.yml --ref main` в репозитории проекта. Сборка берёт Rancher v0.0.37 с коммита `49b2be8e26d6d34c9afaa21fa33108d2e82f8955`, использует Go 1.27.4 и обновляет `x/net` до v0.62.0, `x/text` до v0.43.0 и `klauspost/compress` до v1.20.2. После проверки зависимостей два запуска компилятора с пустыми кэшами собирают бинарник без доступа к сети. Финальный образ наследует штатную базу kind и путь исполняемого файла. [Рецепт](../../images/candidates/local-path/Dockerfile), [ручной запуск](../../.github/workflows/local-path-rebuild.yml).

Если сборка останавливается на `licenses.sha256`, сравните строки `expected` и `collected` в журнале. Для каждой строки lock хранит путь и SHA-256 содержимого. При первом запуске выявилась ошибка поиска файлов `PATENTS` на регистрозависимой файловой системе. В исправленном рецепте шаблон срабатывает для исходного регистра имени. Все 88 записей совпали с прежним ожидаемым SHA-256 перечня `87aef4cec3568c3bbb8cd3a84ce7a00d8a3c68beec887625e5e0ea90512f5abe`. [Первый отказ сборки](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45045914377), [ожидаемый перечень](../../images/candidates/local-path/licenses.lock).

В запуске на `467f88c` config ID кандидата составил `sha256:b83a566fce96c536b99c23e4b47ef98f238837c71c0a4e5dca5906640b4351f4`. SHA-256 бинарника `e424baa965649565de70a5e4549fa88a1fa4242c39dfda32aaadd557c2e41612` совпал у двух сборок в Linux и у двух кросс-сборок в Windows. Обе описи сверены с содержимым образов. На одной базе Grype у штатного образа получено 38 совпадений по 61 пакету, у кандидата 0 по 59 пакетам. Сняты все 25 блокирующих совпадений, новых 0. Контрольный бюллетень обнаружен только в штатном образе. Результат `diagnostic-clear` относится к пакетному сканированию. Для установки кандидата ещё требуется проверка работы provisioner с томами в кластере. [Полное сравнение и контроль хешей](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45046593772).

## Выбор образа local-path-provisioner для хранилища

Если при аудите появился High для `github.com/rancher/local-path-provisioner`, сопоставьте два неизменяемых образа с одной базой. Выполните `gh workflow run local-path-candidate.yml --ref main`. Джоб запускает Syft и Grype на GitHub-hosted Ubuntu, читает архивы обоих образов и сверяет config ID, полный состав пакетов, хеш базы и контрольный бюллетень. Временный каталог удаляется при выходе. Образы provisioner во время сравнения не исполняются.

| Результат первого запуска | Штатный kindest v0.0.34 | Rancher v0.0.37 |
| --- | ---: | ---: |
| Подтверждённых пакетов | 61 | 54 |
| Уникальных бюллетеней | 33 | 28 |
| Совпадений Critical / High | 3 / 22 | 3 / 23 |
| Совпадений Medium / Low / Unknown | 12 / 1 / 0 | 7 / 0 / 0 |

У образа Rancher исчез High `GHSA-7fxv-8wr2-mfc4`, но в сумме снято пять блокирующих совпадений и добавлено шесть. Бинарник Rancher собран с `go1.26.5`, штатный бинарник с `go1.26.7`. Кандидат получил `fail`. В кластере используется штатный образ. [Парное измерение](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45044007192), [релиз Rancher](https://github.com/rancher/local-path-provisioner/releases/tag/v0.0.37).

Для разбора результата откройте JSON шага сканирования, сверьте `inventory_verified` у обоих образов и `app_advisory.verified`. Списки `removed`, `retained` и `added` сохраняют количество совпадений по бюллетеню, пакету и уровню. При неполной описи или расхождении контрольного бюллетеня сравнение получает `inconclusive`. Если следующий кандидат пройдёт пакетную проверку, ему потребуется проверка выдачи и удаления тестового тома в одноразовом кластере.

## Кластер стартовал, но проверка DNS прервалась

На свежем кластере `917a48c` etcd ответил по TLS и подтвердил лидера. Две реплики CoreDNS прошли проверку идентичности и готовности, затем команда запроса к kube-dns завершилась с общим `required_tool_failed`. Точный код команды тогда не сохранялся. Раннер удалил кластер. [Исходный запуск](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45042715049/job/137270506874).

В workflow `kubernetes-trust.yml` найдите шаг проверки CoreDNS. Поле `dns_attempts` показывает, с какой попытки Service ответил точным адресом Kubernetes API. Если `dig` вернул код 9, проверка отправляет новый запрос к тому же Service из сетевого пространства узла. Предел составляет десять попыток, каждая с таймаутом DNS 3 секунды и внешним таймаутом процесса 5 секунд. [Коды завершения BIND dig](https://bind9.readthedocs.io/en/stable/manpages.html#return-codes).

При `coredns_dns_no_reply_after_10_attempts` проверьте готовность EndpointSlice сервиса kube-dns и сетевой маршрут от узла до ClusterIP в одноразовом кластере. При `coredns_service_answer_mismatch` сравните ответ с `spec.clusterIP` сервиса `default/kubernetes`. Пустой ответ, чужой адрес и список из нескольких адресов завершают проверку сразу. При `coredns_dns_tool_exit_<код>` или `coredns_dns_tool_unavailable` проверьте на раннере наличие `dig`, `sudo`, `nsenter` и доступ к сетевому пространству принадлежащего запуску узла. Для повторной проверки запустите `gh workflow run kubernetes-trust.yml --ref main` и сохраните ссылку, SHA коммита и результат удаления кластера.

## Как воспроизвести проверки основной ветки от 22 ноября

В попытке 1 трёх запусков GitHub использовал чистый checkout `71071bf8355cd759523ce56ae32a14c0b5d23ff8`. С командной строки с авторизованным GitHub CLI можно повторить каждый сценарий на этом же коммите. Оператору нужен доступ к Actions репозитория. Кластер и базы запускаются на одноразовых Linux AMD64 runners GitHub.

```shell
gh run rerun 45024842295 --repo Abrakadabra124/trusted-mlsecops-platform
gh run rerun 45024844986 --repo Abrakadabra124/trusted-mlsecops-platform
gh run rerun 45024847265 --repo Abrakadabra124/trusted-mlsecops-platform
```

1. В [проверке кластера](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45024842295/attempts/1) откройте шаг `Verify the running etcd image and endpoint`. Сверьте digest запущенного манифеста и config ID с [закреплённой конфигурацией](../../infra/kind.yaml) и наблюдениями ранбука. Проверьте версию 3.6.17, результат `single_member_leader=verified` и удаление узла в конце запуска.
2. В [полном аудите](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45024844986/attempts/1) сопоставьте исходный JSON с копией шага публикации. Найдите etcd по `observed_reference`, сверьте 154 строки и семь сканов. Сверьте число покрытых образов, находки Critical и High, статус выпуска и маркер `runtime_audit_cluster_absent=pass` после удаления узла. При повторе запишите SHA-256 базы Grype. Обновление базы может изменить число находок.
3. В [сквозном сценарии](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45024847265/attempts/1) сверяйте кандидата и SHA-256 модели между прогнозами и восстановлением внутри одной попытки. Первая попытка вернула `release_assurance_required`, 85 проверок в режиме квалификации и 1000 совпавших эталонных прогнозов после восстановления. В отчёте исходная база остановлена, том восстановления новый, повторное восстановление сохранило идентичность контейнера. Для промышленного выпуска требуются все доказательства M18 и независимое заключение M22.

## Публикация проверенного образа etcd

Оператор запускает публикацию системного компонента из `main`, когда сборка на закреплённом коммите завершилась со статусом `success`. В журнале сборки должны пройти переключение etcd, откат, удаление одноразового кластера и загрузка архива. Артефакт `etcd-qualified-<run_id>-1` хранится сутки. [Код проверки происхождения](../../scripts/etcd_publication.py), [workflow публикации](../../.github/workflows/etcd-publication.yml).

1. Сверьте `headSha`, ветку и номер попытки командой `gh run view <run_id> --json headSha,headBranch,attempt,conclusion`. Допустимая ревизия записана в `EXPECTED_SOURCE` проверяющего модуля.
2. Выполните `gh workflow run etcd-publication.yml --ref main -f run_id=<run_id>`. Оператор передаёт номер запуска. Временный токен предоставляет сам GitHub Actions. Публикующий шаг сверяет хеши workflow, рецепта, ZIP, исходного tar и конфигурации образа.
3. В журнале публикации сверьте `reference`, `producer.config_id`, `authenticated_readback` и `anonymous_adoption`. Для чистого кластера требуется `anonymous_adoption=verified`. Значение `blocked` означает, что реестр уже принял образ, но для чтения без учётных данных требуется проверить видимость этого конкретного пакета.
4. При ошибке сверки сохраните номер запуска и код отказа. При обрыве после отправки в реестр сначала проверьте существующий тег и его digest. Повторная публикация поверх существующего тега запрещена. До успешного чтения по digest и проверки в свежем одноразовом кластере оставьте в штатном bootstrap прежнюю версию.

## Публикация проверенного образа CoreDNS

Вход ручного workflow из `main` - только закреплённый `run_id`. Задание с доступом на чтение анонимно сверяет статус producer, точный job и наличие артефакта. В запуске 45026873329 проверка вернула `image_descriptor_digest_mismatch` до переключения реплик. Удаление кластера прошло, шаги подготовки receipt и загрузки были пропущены, артефактов нет. Действующий профиль допускает попытку 1 запуска [45027909018](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45027909018/job/137224861240). Все 14 шагов завершились успешно. Издатель сверяет единственный артефакт по имени, ID `14756383824`, размеру 159623877 байт и SHA-256 ZIP `7199a842682c7579a444429efd67fe9bd5fa347eec888a46c77e0727cd7dd988`. [Попытка 1](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45026873329/attempts/1), [профиль](../../scripts/coredns_publication.py), [workflow публикации](../../.github/workflows/coredns-publication.yml).

1. Для допуска проверьте успешный `push` из `qualify/r1-coredns-kind-candidate` в этом публичном репозитории. Возьмите полный `head_sha`, числовой ID и имя единственного job из API попытки 1, а также полный список шагов в порядке API. Проверьте результаты парного скана, подмены и отката в kind, удаления кластера и загрузки архива. Вычислите SHA-256 исходных Git blobs для `.github/workflows/coredns-dependency-candidate.yml` и `images/candidates/coredns/Dockerfile` на том же SHA. После независимой сверки внесите эти значения в профиль через review.
2. Для разрешённой публикации оператор выбирает `main` и передаёт номер проверенного запуска в `coredns-publication.yml`. Издатель принимает только `coredns-qualified-<run_id>-1` с файлами `candidate.tar` и `receipt.json`. Он проверяет ZIP, receipt, байты архива и config ID, затем повторно читает метаданные артефакта перед входом в GHCR.
3. В результате сверьте `producer.config_id`, `reference` и `anonymous_adoption=verified`. Если GHCR принял образ, но анонимное чтение недоступно, job завершается ошибкой. Проверьте видимость именно пакета `ghcr.io/abrakadabra124/trusted-mlsecops-platform/coredns` и повторно сверьте существующий манифест по digest без учётных данных. Если тег уже существует при проверке, издатель остановится до отправки. Для смены штатного пина требуется отдельная проверка.

## Обновление Cilium с 1.20.4 до 1.20.5

Для новых стендов закреплены chart 1.20.5 и SHA-256 архива `0c7592eb75179ecf46dd3ec22145916f0164c4401214ea15afb5b230b1d11a21`. Перед установкой штатный bootstrap сверяет загруженные байты. При отказе `cilium_chart_digest_mismatch` сверить версию и SHA-256 с записью официального индекса, затем проверить digest агента и оператора в values этого архива. Значение `useDigest` должно быть включено. [Индекс Helm](https://helm.cilium.io/index.yaml), [чек-лист digest в выпуске Cilium](https://github.com/cilium/cilium/releases/tag/v1.20.5).

В аудите на чистом runner оба ожидаемых образа появились в инвентаре. Для агента и оператора на версии 1.20.5 сканер вернул по 0 Critical, High и Unknown. На 1.20.4 он ранее зарегистрировал 12 High у агента и 3 у оператора. В обоих запусках совпали образы сканеров и SHA-256 базы уязвимостей Grype `aaceea30e7446b2a365d171916ef3fbcaf719e194e0062c97c9ce2b4f0ccdfd8`. Из трёх файлов кеша различалась только метка времени последней проверки обновления. По остальным образам сохраняется отказ выпуска. При ошибке сетевой изоляции остановить квалификацию, сверить полученные digest и воспроизвести прежнюю ревизию в новом одноразовом кластере. [Предыдущий аудит](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44910630946), [аудит версии 1.20.5](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44953475169).

Ответственные: platform operator и security reviewer. Процедура относится к scanner evidence лаборатории, не к production-инциденту. Рабочие SQL volumes, runtime tags и foundation не меняются.

## CP2: Brotli в закреплённых Wolfi images

Продолжение после описанного ниже первоначального исправления: [publication/adoption 2026-10-28](../evidence/cp2-runtime-adoption-2026-10-28.md). PostgreSQL опубликован workflow `40755338187`, manifest/config прочитаны анонимно, shared pin обновлён для fresh states. Tracking также переведён на Wolfi/MLflow 3.17.2. Component audit `40758097499` success: 0 Critical/High/Unknown во всех пяти images; worker/tracking сохраняют 6 Medium/1 Negligible. Отдельные ограничения runtime/system coverage и модели остаются. Старые failures ниже сохраняют историю, а не описывают новый image как всё ещё непубликованный.

2026-10-28, native `22371d8`, [40750705961](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40750705961): worker и storage получили по 3 Critical matches CVE-2026-111497 для `libbrotlicommon1`, `libbrotlidec1`, `libbrotlienc1` версии `1.2.0-r6`; GHSA alias дал ещё 3 Unknown matches. Это находки установленного пакета, не проверка достижимости уязвимого кода и не шесть независимых CVEs. Политика сохраняет refusal.

Источники проверены 2026-10-28: [Wolfi recipe](https://github.com/wolfi-dev/os/blob/main/brotli.yaml) содержит upstream `1.2.1`, epoch `2`; [advisory](https://github.com/advisories/GHSA-9v8h-qqgm-4m35) описывает Brotli decoder issue. Публичный [APK index x86_64](https://packages.wolfi.dev/os/x86_64/APKINDEX.tar.gz) содержит все три `1.2.1-r2`; SHA-256 полученного архива `56c90c1fd9740197d6c47e035361ed60073e5907133b62713e219897b4dba64f`. Чтение index не заменяет проверку подписи APK при native build и повторный scanner result.

Исправление ограничено девятью pins: основной worker и отдельные worker/storage candidate recipes переходят на `1.2.1-r2`. Остальные packages, base digests, Python lock, модель и thresholds сохраняются. Опубликованный storage digest и действующие volumes пока не меняются: новый storage image сначала должен пройти signed restore, 1 000 golden predictions, package audit и отдельную публикацию с immutable readback.

Плейбук: запустить существующий `image-audit.yml` на точном feature ref в disposable hosted CI; проверить builds, worker compatibility, signed storage restore, все пять components и severity counts. Успех только трёх исправленных images не закрывает baseline storage, tracking и runtime system coverage. Не добавлять scanner ignores. При неуспехе сборки сохранить старый pin как исторический artifact без разрешения release; установить package/ABI/source причину и повторить новый run. Rollback working database не нужен, поскольку rehearsal использует отдельный target. Native результат нового pin фиксируется в STATUS; до него исправление не считается подтверждённым.

Предыдущий Brotli playbook проверен в [40753468138](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40753468138), `edc6862`: 74 worker / 435 storage checks, 1 000 golden predictions/error 0.0, основной worker и оба candidates без Critical/High/Unknown. Storage comparison удалил все шесть прежних advisory/package pairs, новых нет. Общий workflow failure сохранён из-за baseline storage и tracking. Следующий этап - отдельная guarded publication нового storage artifact и adoption по pinned digest; эти действия данным run не выполнены. Повторный общий image audit после adoption обязателен.

## CP2: состав системного приложения

В полном аудите сначала сверить `runtime_scope` и исходный результат в `original_result`. Для опубликованного etcd ожидаются 154 строки описи и семь Go-координат. Для Cilium Agent ожидаются 947 строк и три координаты. Во всех дополнительных сканах проверяются привязки к исходному образу, отчёту и той же базе Grype. Если привязка нарушена, покрытие остаётся открытым, исходные находки сохраняются. [Workflow полного аудита](../../.github/workflows/runtime-image-audit.yml), [проверка объединённого результата](../../scripts/image_kubernetes_scans.py).

В отчёте исходной ветки засчитано 12 из 14 работающих образов. У Cilium Agent подтверждены только Go-модули. Вне их охвата остаются `cilium-envoy`, `cilium-envoy-starter`, `clang`, `llc` и `bpftool`. Хеши файлов и манифесты поставщиков доступны в `application_inventory.uncovered_native_applications`. Узел kind также остаётся вне полного покрытия. Общий результат отчёта был `fail`. [Исходный запуск 45022150263](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45022150263).

### Как проверить происхождение bpftool в агенте Cilium

В отчёте агента для `/usr/local/bin/bpftool` записан SHA-256 `023276e781975b6e4ca5ab3ac39855f831f6132eb57e6e0b141018e92c2aabed`. Файл совпадает с файлом из манифеста донора `linux/amd64` с digest `sha256:427a210be922aecbb5162810ef04296b399bb981cca954bbece60b5057e60641`. Журнал сборки связывает этот digest с исходниками bpftool v7.8.1 и подмодулем libbpf v1.8.0. [Журнал сборки Cilium](https://github.com/cilium/image-tools/actions/runs/41473855377/job/125374820815), [закреплённое дерево bpftool](https://github.com/libbpf/bpftool/tree/0711105b503c2fd37ac7a219163fb488b3b59d88).

Для проверки статически включённого OpenSSL найдите в этом же журнале установку `libssl-dev:amd64 3.0.13-0ubuntu3.16` и три объекта из `libcrypto.a` в выводе линкера на этапе сборки bpftool. Пакет из Ubuntu Snapshot имеет SHA-256 `2b4734df0475e305ac03abb0a2cc5659651ed37ef02d967a1c4033a154cf714b`, содержащийся в нём `/usr/lib/x86_64-linux-gnu/libcrypto.a` имеет SHA-256 `9dffa9e77b1cb29b890e473cf9ee379818cb57a576c7ef476356cd4d5a433bcd`. При сопоставлении с бюллетенями следует использовать исходный пакет Ubuntu Noble `openssl` с полной дистрибутивной ревизией. Статически включённая библиотека может отсутствовать в списке установленных пакетов конечного контейнера. Охват агента остаётся неполным до проверки состава и результатов сканирования. [Пакет Ubuntu](https://snapshot.ubuntu.com/ubuntu/20261102T154000Z/pool/main/o/openssl/libssl-dev_3.0.13-0ubuntu3.16_amd64.deb), [рецепт поставщика](https://github.com/cilium/image-tools/blob/0b329bb72b2a1c05b2bb9b81dcf8da34d6a3c3ba/images/bpftool/Dockerfile).

В том же исполняемом файле подтверждены фрагменты кода ещё четырёх библиотек. Ниже указаны версии исходных пакетов Ubuntu и размер непрерывного совпадения в секции кода конечного ELF. [Проверяемые смещения, хеши функций, архивов, пакетов и OCI-слоя](../evidence/cilium-bpftool-2026-11-22.md).

| Исходный пакет и версия | Функция | Совпавшие байты |
| --- | --- | ---: |
| glibc `2.39-0ubuntu8.3` | `__strcmp_avx2` | 1365 |
| elfutils `0.190-1.1build4` | `Elf32_cvt_Half` | 580 |
| zlib `1:1.3.dfsg-3.1ubuntu2.1` | `adler32_z` | 1716 |
| libzstd `1.5.5+dfsg2-2build1.1` | `ZSTD_compressBlock_fast` | 15001 |

Для воспроизведения выберите в базе dpkg сборочного образа уникальную установленную запись по **имени и архитектуре**. В этом образе есть записи нескольких архитектур. Для всех четырёх библиотек `amd64` совпала в dpkg, индексе Ubuntu и управляющем файле пакета. Заголовки объектов архивов и конечного ELF дали `e_machine=62` (x86-64). Проверьте подписи `InRelease` для `noble` и `noble-updates`, SHA-256 индексов и пакетов, затем хеш указанного диапазона байтов в каждом объекте и в `bpftool`. В журнале Cilium есть отдельное свидетельство линковки OpenSSL. Открыты сопоставление компонентов с бюллетенями на общей базе сканера и проверка полноты линковки. [Отпечаток архивного ключа Ubuntu](https://documentation.ubuntu.com/security/software-integrity/image-verification/), [квитанция](../evidence/cilium-bpftool-2026-11-22.md).

#### Проверка бюллетеней для статически включённых пакетов Ubuntu

В полном аудите откройте запись Cilium с профилем `cilium-agent-go-supplemental`. Внутри `cilium_agent_go_supplemental.bpftool_ubuntu_materials` находятся SHA-256 исполняемого файла, базы Grype, двух описей Syft и двух отчётов Grype. Новые находки привязываются к исходному пакету Ubuntu, бинарному пакету и его версии. Совпадение бюллетеня означает, что версия материала сборки попадает в диапазон поставщика. Чтобы установить, затрагивает ли исправление конкретную функцию конечного ELF, потребуется сопоставление изменённого кода с включёнными объектами.

На одноразовом runner сборщик сверяет digest донорского слоя и конечного ELF, затем для каждого из четырёх пакетов проверяет SHA-256 пакета, статического архива, объектного файла и совпадающих диапазонов кода. После этого Syft читает четыре записи dpkg в отдельном каталоге с метаданными Ubuntu Noble. Grype читает эту опись с той же базой, что и аудит работающих образов. Исходные пакеты Ubuntu могут отличаться от пакетов конечного контейнера, поэтому для этих четырёх записей используется дистрибутив сборки.

Контроль использует один бюллетень для glibc. У `libc6-dev 2.39-0ubuntu8.3` ожидается `CVE-2025-0395` с исправлением `2.39-0ubuntu8.4`. Во второй описи присутствует только контрольная запись с исправленной версией. Тот же бюллетень в ней должен отсутствовать. Контрольные находки не входят в показатели Cilium. [Бюллетень Ubuntu USN-7259-1](https://ubuntu.com/security/notices/USN-7259-1).

Если появилось поле `bpftool_ubuntu_error`, проверьте digest материалов и базы, архитектуру amd64, дистрибутив Noble и версии пакетов в обеих описях. На runner исходные описи и полные отчёты находятся в `.runtime/image-audit/<run_id>/bpftool-noble/`. При ошибке общий счётчик уникальных идентификаторов остаётся неопределённым. Прежние находки Cilium доступны в компонентном отчёте. Для нового измерения используйте ручной [аудит работающего кластера](../../.github/workflows/runtime-image-audit.yml).

### Go detection controls

Для system target без утверждённого application profile сначала проверить `package_binding_validated`, `diagnostic_only`, `scan_executed` и `reason`. После исправления раннего отказа из-за libc6/unknown distro scanner получает все непустые bound inventories; результат остаётся диагностическим. `sbom_validated=false` и coverage profile `unapproved-system` запрещают включение в approved coverage. Нет High/Critical - inconclusive, есть High/Critical - fail. Чужой config/distro, изменённый SBOM/DB, незнакомый package ID в finding, ignored matches или alerts не допускаются даже для diagnostic path. При отказе binding расследовать причину; не вырезать проблемный package или findings из отчёта.

Observed audit дополнительно сканирует два известных уязвимых package URL: `pkg:golang/golang.org/x/net@v0.16.0` и `pkg:golang/stdlib@go1.20.9`. Оба относятся к [GO-2023-2102 / CVE-2023-39325](https://pkg.go.dev/vuln/GO-2023-2102). Здесь исполняется только scanner, уязвимый код не запускается и атака не воспроизводится. Цель - проверить обнаружение Go modules и standard library в текущей базе, а не эксплуатируемость конкретного сервиса.

В summary обязательны `go_detection_controls.module` и `.stdlib`: точные package/version, статус, exit code 2, digest первичного ответа и ожидаемый advisory High/Critical. Grype pin, offline network и read-only snapshot DB совпадают с audit images. Другой advisory, тип пакета, версия, отсутствие detection, suppressed matches, alerts, другой DB build или изменение DB bytes вызывают отказ. Python/Wolfi controls остаются обязательными; положительный Go control не разрешает неизвестный application profile.

При `image_audit_go_detection_control_failed` сначала сверить head SHA/run ID, оба control observations и свежесть общей DB. При `image_audit_go_database_changed` проверить, что один snapshot использован во всех вызовах. Не менять известную уязвимую версию, severity или список допустимых aliases ради зелёного run. Если native matcher возвращает другой формат, сохранить ограниченный ответ и сопоставить его с официальным advisory; исправление contract требует RED/GREEN и повторного isolated CI. Raw scanner output остаётся в ignored state; действующие SQL/cluster не изменяются этой диагностикой. Контроль не доказывает полноту SBOM и не устраняет найденные CVE.

Проверенный native пример: [40765727216](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40765727216), `f12476c`. Module вернул High `GHSA-4374-p667-p6c8`, stdlib High `GO-2023-2102`, оба exit 2; оба controls pass. Общий audit остаётся fail из-за отдельных system findings и coverage 4/14. Это ожидаемое разделение исправности scanner и безопасности проверяемых images.

Native [40761233745](../evidence/cp2-system-images-2026-10-28.md) сохранил состав 13/14 targets; один дал `image_audit_package_observation_invalid`. Установлен отдельный parser defect: [optional поля Syft LinuxRelease](https://github.com/anchore/syft/blob/v1.54.1/syft/format/syftjson/model/linux_release.go) ошибочно считались обязательными даже для diagnostic observation. Controlled RED/GREEN проверяет отсутствие id/versionID; теперь они сохраняются как null, неверный тип по-прежнему отвергается. Native run 40763471155 на d3c54a2 подтвердил 14/14 observations: состав Cilium operator с тем же config 1fb303f6... сохранён, неизвестный distro не разрешает покрытие; при повторном отказе сохранить конкретный stage, не объявлять app coverage успешным и не подставлять Debian по предположению.

Для system targets с `image_audit_required_packages_missing` или неподдержанным distro сначала читать `package_observation`, `observed_reference`, `local_alias` и `host_roles` в summary. Observation сохраняется до отказа coverage и связан с фактическим config digest; alias служит только указателем на containerd bytes, не доверенным release identity. Сверить имя/версию/тип/cataloguer и путь исполняемого приложения, отдельно его Go `stdlib` и dependencies. Отсутствие `libc6` у минимального образа само по себе не доказывает отсутствие пакетов. Нельзя объявлять образ scratch по пустому distro или разрешать его по наличию любого одного Go module. Новый application profile требует конкретного native inventory и отрицательной проверки отсутствующего/неверного приложения. Unknown versions и неполное покрытие сохраняют отказ.

## CP2: отсутствующий образ tracking

**Симптом:** прежний успешный worker/storage audit не содержит MLflow, хотя tracking service использует отдельный образ. Причина установлена по списку targets: в нём было только два runtime components. Это пробел покрытия CP2/R1-B02, а не подтверждённая эксплуатация уязвимости.

**Исправление:** policy v2 требует tracking в обычном audit и при candidate comparison. Before-scan identity проверяет recipe digest и non-root USER; после scan проверяются неизменность materials, package coverage и тот же DB snapshot. Оба workflow, вызывающие audit, предварительно строят tracking image. Storage publication verifier принимает только новый полный scope; старый четырёхкомпонентный report не подходит.

**Диагностика без запуска services:** открыть sanitized summary `.runtime/evidence/image-audit.json`, сверить policy ID, наличие `tracking`, `recipe_digest`, `scan_executed`, `status` и `reason`. Сопоставить recipe с `images/tracking/Dockerfile`, lock и server/probe sources. Не публиковать raw Docker inspect: он может содержать environment. Пользоваться выбранными полями summary.

**Плейбук на разрешённом disposable runner:**

```text
uv sync --locked --python 3.12.15
uv run --locked python -m scripts.image_suite_qualification
uv run --locked python -m unittest scripts.storage_publication_qualification
uv run --locked python -m mlsecops build
uv run --locked python -m scripts.tracking_spike build
uv run --locked python -m scripts.image_audit
uv run --locked python -m scripts.image_audit_publication
```

Команды build/scan изменяют cache/images и создают evidence, но не запускают приложение MLflow и не переключают рабочие БД. Ожидаемый корректный результат включает три runtime components. Код 1 означает findings, 2 означает неполную проверку; оба запрещают трактовать общий audit как pass. Publisher выводит данные, а не переопределяет результат предыдущей команды. Для `--compare-candidates` сначала нужны отдельные candidate builds и compatibility checks из существующего image-audit workflow.

- `image_audit_tracking_materials_mismatch`: сохранить отчёт, сверить checkout и recipe, пересобрать tracking из тех же locked материалов. Не переписывать Docker labels вручную.
- Missing image: выполнить предусмотренную сборку, не заменять локальный tag случайным образом из registry.
- Missing package, crash, Unknown или stale DB: устранить причину неполного покрытия; пустой findings не является доказательством безопасности.
- High/Critical в tracking: сохранить advisory/package/version, исправить соответствующий dependency/base image и проверить затронутый service. Успешное сравнение worker/storage не снимает этот отказ.
- Sources изменились во время scan: текущий результат inconclusive, нужен один новый scan после фиксации материалов. Не смешивать SBOM предыдущего build с новым image.

**Проверка исправления:** 166 controlled audit cases и 9 publication methods прошли локально; в том числе tracking failure/missing image при успешном comparison. Реальный новый hosted scan ещё требуется. Full controller/system inventory и R1 не приняты. При отказе не менять рабочие volumes или уничтожать source artifacts; сохранить исходный checkout/report, исправить причину и повторить на чистом runner. Возврат к v1 не является допустимым способом получить новый pass.

## CP2: подготовка storage artifact к scoped adoption

[ADR 0050](../decisions/0050-runtime-image-adoption.md) ограничивает изменение новыми R1 states, без переключения рабочих SQL volumes. Это следующий обязательный шаг R1-B02, не новый необязательный scope.

Read-only перед запуском: проверить commit на `main`, [workflow](../../.github/workflows/storage-artifact.yml), pinned recipes, отсутствие секретов в Docker context и результаты candidate qualification. Изменяющее действие только на disposable hosted runner:

```text
gh workflow run storage-artifact.yml --repo Abrakadabra124/trusted-mlsecops-platform --ref main
```

Workflow повторяет actual compatibility/restore и fresh audit. Publication gate отвергает чужие/неполные/старше двух часов reports, dirty source, несовпадающие image/recipe identities, неправильную policy и blocking findings. Оба candidate gates обязательны. Baseline failures сохраняются в полном comparison: разрешение подготовить storage artifact не является разрешением выпускать R1. Только после этих проверок job получает registry login, публикует проверенный image ID под уникальным commit/run/attempt tag, читает manifest и выполняет pull-by-digest/readback. Tokens не выводятся, PAT не нужен; login удаляется в always step.

Отказы и действия:

- `storage_publication_dispatch_invalid` / `storage_publication_dirty_source`: не запускать локально и не менять guard. Нужен ручной запуск из правильного `main` checkout.
- `storage_publication_evidence_invalid`: сопоставить scopes, timestamps, source revision/fingerprint, identities, controls и severity. Не редактировать reports ради публикации; исправить причину и повторить затронутый pipeline.
- Push denied: проверить связь package с этим repository, job permission `packages:write` и OCI source label. Не выдавать token полные account/admin scopes.
- Manifest/config/readback mismatch или сетевой сбой после push: статус inconclusive; artifact может существовать. Не удалять его автоматически и не принимать tag как identity. Проверить конкретный manifest/config и ownership.
- `public_access_verified=false` в успешной публикации ожидаем: authenticated readback не доказывает anonymous доступ. GHCR новый package по умолчанию private. Перед baseline adoption подтвердить public visibility и anonymous manifest/config readback; не добавлять PAT в bootstrap.

Встреченный preflight defect `6127048`: GitHub отклонил dispatch с HTTP 422 до создания run, потому что `runner.temp` недоступен в job-level `env`. Actionlint 1.7.12 воспроизвёл тот же expression error. Исправление: создать приватный registry-config directory внутри шага через `$RUNNER_TEMP` и передать путь последующим шагам через `$GITHUB_ENV`, после проверки candidates и до login. Ни runner job, ни push не произошли в неудачной попытке dispatch. Локальный actionlint проверяет Actions expressions/YAML; shellcheck/pyflakes в этой диагностике не выполняются, Python проверяется Ruff и unit suite.

Rollback до adoption: baseline не меняется, runtime rollback не требуется. Остановить дальнейшее принятие, сохранить отказ и digest для расследования. Старые рабочие states/volumes, private keys и единственная копия backup не удаляются. Package publication, anonymous access и новое baseline runtime acceptance отмечаются отдельно в STATUS; unit contracts не заменяют эти три native результата.

### Подключение опубликованного artifact

Native publication `bbc20b4` и отдельный anonymous manifest/config readback подтверждены в [ADR 0050](../decisions/0050-runtime-image-adoption.md#проверенная-публикация). Новый root worker recipe совпадает с проверенным candidate, storage и tracking используют один registry manifest pin. Не путать manifest digest `dbd9ead...` с local config ID `f407b8a...`.

Только disposable hosted CI, из clean `main`, после targeted contracts:

```text
gh workflow run runtime.yml --repo Abrakadabra124/trusted-mlsecops-platform --ref main
gh workflow run storage.yml --repo Abrakadabra124/trusted-mlsecops-platform --ref main
gh workflow run kubernetes.yml --repo Abrakadabra124/trusted-mlsecops-platform --ref main
gh workflow run tracking.yml --repo Abrakadabra124/trusted-mlsecops-platform --ref main
gh workflow run image-audit.yml --repo Abrakadabra124/trusted-mlsecops-platform --ref main
```

Ожидается anonymous pull без login, native bootstrap/qualification, сохранение TLS/roles и idempotency, restore-to-new-target, оба audit controls и отсутствие Critical/High/Unknown. Отдельно проверить actual image/config IDs в конечных containers. Failure не исправлять повторным неизменённым запуском: сопоставить step/reason с [R1 blockers](../r1-delivery.md). Старый известный `serving_output_rejected` не является автоматически image regression; требует своего разбора R1-B04/B08. Частичный зелёный набор не закрывает CP2.

Если старый state отвергнут после обновления pin, это ожидаемая защита. Сохранить checkout, marker, исходный volume и signed backups; не переписывать marker и не выполнять bootstrap поверх старой истории. Rollback/migration границы заданы ADR 0050. Для tracking helper USER и policy mismatch использовать [tracking runbook](tracking-troubleshooting.md#cp2-переход-на-non-root-postgresql-image).

Встреченный `91aa1b7`: developer/tracking/image workflows success, Kubernetes signed migration failure с общей причиной `kubernetes_request_failed`. Storage bootstrap и Kubernetes training/evaluation прошли; это не доказательство успешной миграции. Прежняя диагностика скрывала даже вид операции. Исправленный wrapper публикует только фиксированные operation/category: `container_pending`, `timeout`, `not_found`, `forbidden`, `connection_refused` или `unknown`; private stderr, arguments, names и SQL не публикуются. Категория является диагностической подсказкой, не доказанной причиной и не разрешением игнорировать failure.

При `logs:container_pending` сначала исследовать status/termination reason собственного pod и его Job, а не считать пустые logs успешной проверкой. При `delete:timeout` проверить ownership и конечное существование Job/pods, не делать global cleanup. При `get:not_found` сопоставить lifecycle/TTL; `forbidden` требует проверки выбранной identity, не admin bypass. Transport timeout/refused требует отдельной проверки API availability. При `unknown` сохранить закрытое evidence и добавить точечную диагностику, не вывести raw stderr. Нельзя молча увеличить deadline, отключить NetworkPolicy/TLS или объявить случайный следующий pass исправлением причины.

### Отсутствующая зависимость egress probe

`f9054fc`, [run 39482741891](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39482741891): повторный отказ `exec:unknown`. Единственный `kubectl exec` через этот wrapper в migration/storage qualification запускает Bash TCP redirection. В принятом PostgreSQL image 56 APK нет Bash; [обычная конфигурация Wolfi BusyBox](https://github.com/wolfi-dev/os/blob/main/busybox/busyboxconfig) также не предоставляет Bash или nc. Это зависимость executable проверки, не доказанный отказ NetworkPolicy или SQL migration.

Исправление ограничено R1-B02: pinned `bash=5.3-r14`, `coreutils=9.12-r4`, `libacl1=2.4.0-r4`, `libattr1=2.6.0-r4` в candidate. Полный closure увеличивается с 56 до 60, остальные pins и PostgreSQL 18.6 сохраняются. Это сознательный trade-off дополнительного runtime инструментария ради проверки из настоящего PostgreSQL container: не подменяем его другим pod, не добавляем privileged debug container и не выдаём host namespace права. Дополнительные packages обязаны пройти тот же audit до adoption. Новый candidate не меняет текущий registry reference автоматически.

Self-review исключил использование SIGKILL 137 как доказательства timeout: этот код может означать внешнее завершение/OOM. [GNU timeout](https://www.gnu.org/software/coreutils/manual/html_node/timeout-invocation.html) различает deadline 124, missing command 127 и SIGKILL 137. Поэтому build проверяет настоящий GNU timeout 9.12 и bounded sleep с exit 124. Native probe сначала открывает TCP `127.0.0.1:5432` в том же non-root PostgreSQL container, затем требует exit 124 и минимум 3 секунды для запрещённого DNS TCP. Прежний положительный контроль доступности того же DNS endpoint из разрешённой роли сохраняется. Открытая сеть, missing tool, раннее завершение, 137/143 и лишний stdout не проходят.

Последовательность: targeted contracts -> storage-artifact workflow с fresh audit/restore -> anonymous manifest/config readback -> новый immutable pin -> Kubernetes/storage/tracking regression. Эти три consumers используют общий PostgreSQL pin; GNU coreutils меняет также bootstrap utilities. Полная CI-матрица для этого исправления не требуется. До нового digest не запускать Kubernetes с прежним image и не считать unit success native fix. Если build/audit не проходит, сохранить fail/inconclusive и не отключать package-count/severity checks. Старый image и история отказов остаются доступны для rollback/диагностики; рабочие volumes не переключаются.

## CP2: новый Wolfi candidate не собрался или не прошёл audit

Причина изменения: повторные High/Critical findings прежних Debian candidates, не отказ работающей БД. [Новые recipes и источники](../image-candidates.md#cp2-wolfi-candidates-2026-10-20) требуют проверки для каждого нового image ID. Эта процедура не разрешает adoption.

1. Read-only: зафиксировать commit, stage, candidate recipe digest, image ID и `scan_executed`. Проверить pinned base/пакеты в Dockerfile, актуальный APK index, build/worker/restore/audit reports. Отсутствующий report не считать pass.
2. Ошибка package resolver: проверить доступность ровно заданных версий и signed repository metadata. Не заменять pin на `latest`, не использовать `--allow-untrusted`, не игнорировать ошибку загрузки. Изменение pin требует нового source review, build и qualification.
3. `image_audit_binding_or_coverage_invalid` / `image_audit_wolfi_package_coverage_invalid`: сравнить Syft и Grype distro/version/image IDs, наличие APK catalogue и обязательных Python/OS packages. Не удалять package database и не подменять distro вручную. Новый дистрибутив допускается только явным проверенным profile, а не wildcard.
4. `image_audit_wolfi_detection_control_failed` / `image_audit_wolfi_database_changed`: проверить свежесть и идентичность DB, exit code и detection известного уязвимого APK. До исправления причины candidate scan не считается надёжным, даже если список findings пуст. Не отключать control.
5. Worker или restore failure: сохранить конкретный отказ, не переключать baseline. Проверить Python/ONNX versions, PostgreSQL 18.6, UID 999, client binaries, TLS, signed backup и golden readback. Формат или model thresholds не менять для обхода compatibility failure.
6. После исправления проверить целиком changed image integration на disposable hosted CI: build -> actual training/inference -> signed restore в новый storage -> positive controls -> четыре scan на одной DB -> сохранение evidence. Общий audit может законно остаться fail из-за baseline; это не разрешение на adoption candidate.

Rollback: вернуть только candidate recipe/checker правку, не трогая рабочие volumes и tags. До принятия runtime необходимо зафиксировать весь установленный APK dependency closure из `apk_packages`, повторить compatibility/security проверки и выполнить предусмотренную миграцию. Локальная инфраструктура запрещена; без установленной причины не запускать неизменённую CI-матрицу повторно.

## Симптом и проверенная причина

### CP2: bootstrap наследует non-root USER image

[Run 39470747740](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39470747740), commit `e511f4f`: оба Wolfi images собраны, worker compatibility 74 cases pass; storage остановился с `storage_docker_failed:run`, audit не выполнялся. Исходный код не задавал пользователя для helper, подготавливающего новый volume. Wolfi recipe задаёт `USER 999:999`, а fresh volume требует root для подготовки ownership. Контракт воспроизвёл отсутствие explicit root; связь именно с native отказом требует нового integration run, поскольку старый report не сохранял этап.

Исправление ограничено helper: `--user 0:0`, `--network none`, read-only rootfs, `--cap-drop ALL`, только `CHOWN`, `no-new-privileges`, существующие resource limits и `--rm`. `initdb` и сервер остаются `999:999` без добавленных capabilities. Helper работает только с новым scoped volume, не с рабочей БД. Ошибки теперь различают `storage_docker_failed:volume_prepare` и `storage_docker_failed:initdb`, без вывода аргументов, сертификатов, stdout/stderr.

Read-only диагностика: проверить exact image ID, recipe USER, этап отказа и bootstrap command contracts. При `volume_prepare` проверить explicit UID и доступность shell/tar/chown; при `initdb` проверить user, client/server binaries и locale. Не лечить отказ `privileged`, снятием read-only или отключением TLS. До изменения причины не повторять тот же run. После исправления нужны полный signed restore/readback и ownership validation на disposable runner; controlled contracts не заменяют native recovery.

Image audit теперь выполняется после успешной сборки candidates даже при отказе compatibility, чтобы получить независимое evidence о packages. В workflow нет `continue-on-error`: compatibility failure сохраняет общий failure, scan pass не разрешает adoption. При build failure scan не запускается. Откат этой правки меняет только bootstrap harness/CI; действующие images и volumes не переключаются.

Native подтверждение: [run 39472427689](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39472427689), `2bb1afc`, 435 recovery checks pass, 1 000 golden rows/max error 0.0. Включены fresh target, signed backup, ownership/ACL/TLS, source/target collation и удаление собственных ресурсов. Storage ошибка устранена без ослабления runtime; это не полный M17.

### CP2: контрольная CVE имеет не ту severity

В том же run Grype DB и PyPI control прошли, все четыре SBOM прошли binding/inventory, но APK control отказал до image scans. Исходный контроль `libxml2@2.11.5-r0` требовал High для `CVE-2023-45322`, хотя [официальный advisory](https://github.com/advisories/GHSA-vqpg-m25j-7558) содержит Medium (6.5). Отсутствие image counts не трактовать как ноль findings.

Диагностика воспроизведена отдельно metadata-only PURL scan, без установки уязвимого APK и без локального контейнера/SQL service: Grype 0.120.1, тот же DB SHA256 `5bee2b8f39940a9eb07ae25eae384ae8b33fd334c9970f9f896f5941603ddbfc`; старый control дал точный match Medium и exit 0. Замена на Wolfi `openssl@3.0.7-r0` дала `CVE-2023-0286` High и exit 2; Wolfi advisory фиксирует исправление в `3.1.0-r0`. Версия бинарника проверена, официальный Windows archive SHA256 `32e3c811f31822d17592908bafdc6288aaaca3d52583c479167a8dc8399ed65d` сверён с GitHub release metadata и checksums. Это диагностический replay, не hosted acceptance образов.

Исправлен только контрольный пример, а не policy: High/Critical остаются блокирующими. Checker отвергает Medium, неправильные package/version/type/advisory/distro и exit 0. `wolfi_control_observation` сохраняет exit code, distro, выбранные ID/severity и digest исходного control report до проверки, в том числе при отказе. При новом отказе оператор сначала сравнивает эти поля с pinned profile и источником advisory; произвольный match, отсутствие данных или один exit 2 не достаточны. Отключать control, подменять distro образов либо добавлять scanner exceptions нельзя. После исправления необходим новый image audit на disposable hosted runner.

[Run 39474325096](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39474325096), `61b8e6b`, подтвердил исправление: оба controls pass, четыре scans выполнены, два Wolfi candidates pass при неизменной High policy. Baseline findings оставили весь workflow в failure. Для следующей сборки pinned полный APK closure из этого run. Если resolver или package-count guard отказывает, сначала сверить exact pins и новый inventory; не менять expected count и не снимать версии только ради зелёной сборки. Новая зависимость требует объяснения, обновления closure и повторных compatibility/security проверок. Полный список versions внутри каждого Dockerfile связан с уже существующим recipe digest, дополнительного неподписанного lock input нет.

Проверка конечного состояния с полной фиксацией packages: [run 39475658299](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39475658299), `0de97b6`, builds/count guards success, exact APK inventories 34/56 сохранены, actual worker 74 / storage 435 checks pass, оба candidate package gates pass. Общий workflow по-прежнему failure по baseline, не новый отказ control/restore. Дальше требуется отдельное принятие новых runtime references и полный image scope, а не повтор того же scan до случайного зелёного статуса. [Exact bindings и ограничения](../image-candidates.md#проверка-полностью-закреплённых-recipes).

В run `38151770889`, job `114506519932`, обычный `gh run view --log` через GitHub CLI 2.98.0 не показал итоговые JSON-строки audit и publication. Прямой job-log API сохранил обе строки длиной 188 989 байт с timestamp; сам canonical report занимает 188 960 байт и содержит 1 119 finding records. Отсутствие результата в одном viewer не означает отсутствие audit или нулевые findings. Это сравнение двух способов чтения логов, не доказательство конкретного внутреннего дефекта GitHub CLI.

Исправление: [publisher](../../scripts/image_audit_publication.py) выводит тот же JSON с переносами и отступами. Каждый символ данных сохраняется, JSON после parsing равен исходному; status, severity, findings и counts не переопределяются. Ограничения: 16 MiB canonical input и 16 KiB на строку, oversized/nonfinite input отклоняется целиком, не обрезается. Управляющие символы экранируются. Для сохранённого отчёта проверены 13 830 строк, максимум 110 байт/строка, все 1 119 findings сохранены.

Это formatter для уже очищенного image-audit summary, **не redactor для произвольного SBOM/raw log**. Не передавать ему приватные документы или model/data/keys. Исходный canonical JSON на диске не изменяется, формат остаётся обычным JSON, не NDJSON.

## Read-only диагностика

```text
gh run view 38151770889 --json status,conclusion,jobs
uv run --locked python -m scripts.image_audit_publication
```

Вторая команда читает локальный `.runtime/evidence/image-audit.json`, не CI report автоматически и не запускает scanner. Сверить его source revision, run ID, timestamps, image/config IDs, DB digest и `scan_executed` перед выводами о текущем состоянии.

Exit 0 publisher означает только успешную публикацию: внутри JSON может оставаться `status=fail`. Сам audit сохраняет exit 1 для findings, exit 2 для incomplete. Missing/invalid/oversized evidence даёт inconclusive и exit 2 publisher, без раскрытия содержимого ошибочного файла. Успешный шаг publication не разрешает выпуск после failed audit.

Если старый viewer теряет длинные строки, получить исходный job log **только в ignored файл**, не выводить terminal escape sequences на экран и не исполнять содержимое лога:

```text
gh api repos/Abrakadabra124/trusted-mlsecops-platform/actions/jobs/114506519932/logs --allow-escape-sequences > .runtime/image-audit-job.log
```

Команда проверена с gh 2.98.0. Флаг разрешает сохранение содержащих управляющие символы bytes в файл, а не отключает TLS/auth. Raw log не добавлять в Git. Для нового run сначала получить его job ID, не переносить исторические counts на текущий image.

## CP2: security patch Cilium 1.20.4

Основание: [официальный выпуск 1.20.4 от 2026-10-23](https://github.com/cilium/cilium/releases/tag/v1.20.4) устраняет CVE-2026-111943 обновлением Go до 1.26.10 и обновляет зависимости. Прежний pin 1.20.2 не включает этот security patch. Это устранение установленной зависимости, не утверждение, что все scanner findings или CP2 закрыты.

Оператор CP2 проверил SHA-256 скачанного chart против [официального Helm index](https://helm.cilium.io/index.yaml): `505abff8385811df1a949776fc42e9f10697989a332acc86d6e8933efcb855ed`; Chart.yaml version/appVersion равны 1.20.4. Содержимое архива проверялось без извлечения и исполнения. В values.yaml включён `useDigest`: agent `sha256:20fe92e4c86641233a450098c158d2d29085f3419931ab6bf681d2485dedf16e`, operator-generic `sha256:7a7a3489dc66ad67e420d285c8a8d2e169b0957ad15e120f593d27081bf38d82`. Оба digest совпадают с release notes. HTTPS и сверка hash подтверждают совпадение источников; независимая проверка подписи chart не заявляется.

Изменение затрагивает только version/hash в [bootstrap](../../mlsecops/cluster.py). NetworkPolicy, resource limits, namespace identities и остальные версии сохраняются. Рабочий Windows runtime не обновлять. Проверка разрешена только в новом disposable hosted checkout:

```text
gh workflow run kubernetes.yml --repo Abrakadabra124/trusted-mlsecops-platform --ref codex/cp2-system-inventory
gh workflow run runtime-image-audit.yml --repo Abrakadabra124/trusted-mlsecops-platform --ref codex/cp2-system-inventory
```

Перед запуском убедиться, что remote SHA соответствует проверяемому commit; сохранить оба run ID. Первый workflow должен подтвердить два bootstrap, Jobs, SQL/TLS и isolation denials с positive controls. Второй должен наблюдать фактические agent/operator digest, проверить неизменность inventory и просканировать те же bytes. Не выдавать успешную установку chart за устранение всех CVE. Native regression 40762255437 на ced7ea0 прошла; observed audit 40763471155 сохранил все 14 observations и корректно отказал: coverage 4/14, системные findings остаются.

При несовпадении chart hash ожидается отказ bootstrap. Не заменять digest на значение из неожиданного ответа и не отключать TLS. При regression сохранить очищенную причину и остановить adoption. Для воспроизведения прежнего поведения использовать отдельный checkout предыдущего commit и новый disposable runner; не делать автоматический downgrade живого кластера. Удалять только созданный и проверенный owned cluster через cleanup workflow. Возврат к старой версии сохраняет её security blocker и запрещает утверждать готовность release.

## CP2: сверка фактических образов

Симптом при расширении scope: прежние три scans ничего не доказывали о реально загруженных system/controller images. Исправление: read-only inventory, manifest/config reconciliation, дополнительное сканирование и повторный inventory после него. Controlled проверки воспроизводят ошибочные ownership, config/distro/source bindings, смену состава, отсутствующий image и неоднозначный digest. Реальный production-инцидент этим не заявляется.

Ответственный - оператор CP2. Prerequisites: чистая ветка с текущим кодом, доступ GitHub Actions и disposable hosted runner; запускать Docker/cluster этой процедурой на рабочей Windows запрещено. Для одного native прогона использовать workflow `Observed runtime image audit` на выбранном commit. Push в ветку `codex/cp2-runtime-image-audit` также запускает только этот workflow. Для ручного запуска после регистрации workflow в default branch:

```text
gh workflow run runtime-image-audit.yml --repo Abrakadabra124/trusted-mlsecops-platform --ref codex/cp2-runtime-image-audit
gh run list --repo Abrakadabra124/trusted-mlsecops-platform --workflow runtime-image-audit.yml --branch codex/cp2-runtime-image-audit --limit 5
```

Команды требуют действующей CLI-авторизации; наличие подключения GitHub в Codex её не заменяет. Зафиксировать конкретный run ID/head SHA и наблюдать тот же run, не повторять запуск из-за timeout интерфейса. Не открывать PR только ради запуска: он запустит общую regression matrix.

Проверенный отказ публикации после переноса Windows: `create_tree` через connector дал 403 `Resource not accessible by integration`, хотя repository metadata показывала account push/admin permissions. Это разные полномочия: права пользователя не доказывают права конкретной интеграции. `gh auth status` также подтвердил отсутствие CLI-входа, браузер показал Sign in. Владелец восстанавливает обычный вход `gh auth login --hostname github.com --git-protocol https --web` либо разрешения подключения для этого репозитория. Не извлекать старые tokens из Windows credential store и не включать их в команды, Git или логи. После входа проверить account identity, затем обычный non-force push в выделенную ветку, remote head и конкретный workflow run. Пока write-операция не прошла, успешное чтение профиля не считать восстановленной публикацией.

Workflow выполняет bootstrap, build worker/tracking, cluster, private storage, scoped controllers, tracking service, затем `python -m scripts.image_audit --runtime-state .runtime`. Это интеграция существующих компонентов без migration рабочего volume. Expected summary: scope `observed-runtime-image-audit-only`, source revision текущего checkout, runtime_scope с expected/covered counts. `release_ready` всегда false.

Ветви диагностики:

Native `1a9a26d` поднял весь disposable lab, но collector вернул `required_tool_failed` до первого SBOM. Диагностический `eacf4f9` установил этап `pod-cri-identity`. Controlled RED воспроизвёл случай, когда Pod сообщает manifest digest, а CRI lookup принимает разрешённый image config ID. Исправление использует уже hash-checked config для `crictl inspecti`, сохраняя проверки returned ID, registry digest и экспортированных bytes. Native `c899f43` прошёл lookup, но ответ не удовлетворил `image_scope_cri_identity_invalid`; audit ещё не начался. Теперь причины разделены: `image_scope_cri_config_mismatch`, `image_scope_cri_references_invalid`, `image_scope_cri_references_missing`. Ни одна не разрешает пропуск образа. CRI (Container Runtime Interface) - интерфейс Kubernetes к container runtime; manifest digest и config digest обозначают разные объекты. Первичная реализация [containerd ImageStatus](https://github.com/containerd/containerd/blob/v2.1.3/internal/cri/server/images/image_status.go) формирует ID и RepoDigests отдельно; наличие config само по себе не доказывает наличие registry reference. Это справочный источник, не утверждение версии containerd в стенде.

- `image_scope_*` / `image_audit_runtime_*`: сверить ownership, controller profile, image IDs и stage failure. Registry manifest обязан указывать на наблюдённый config. Не заменять reference на `latest` и не исключать проблемный Pod из inventory.
- [40749336227](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40749336227), `c8e2f23`, установил `image_scope_cri_references_missing`: config совпал, но RepoDigests пуст. Исправление сохраняет hash-checked config и bounded CRI repoTag только как локальный указатель для экспорта. `ctr images export --local --platform linux/amd64 - <alias>` читает фактический containerd image в private archive; [upstream export](https://github.com/containerd/containerd/blob/v2.1.3/cmd/ctr/commands/images/export.go) описывает совместимый manifest.json. `--local` исключает transfer progress из бинарного stdout. Перед Syft проверяются архивный config digest, OS/architecture/layers/labels; смена alias на другие bytes блокируется. Timeout 300 s, archive limit 4 GiB, stderr limit 2 MiB. Экспорт не выполняет pull, load, tag либо замену runtime. Отсутствие и tags, malformed identity либо изменившийся snapshot по-прежнему запрещают pass. Native результат исправления фиксируется в STATUS отдельно от controlled tests.
- `image_audit_runtime_changed`: сохранить refusal; выяснить, менялся ли lab во время scan. После исправления причины допустим новый отдельный run. Старый snapshot не переписывать.
- Если CRI сообщает RepoDigest, это ещё не доказывает возможность скачивания через registry: предзагруженный image может иметь только локальную историю. При наличии validated repoTag теперь также используется containerd export с проверкой manifest -> config -> archive. Если локального alias нет, прежний digest-only registry путь сохраняет refusal при недоступности. Native `22371d8` впервые завершил before/after inventory (14 images, 4 fully covered) и выявил отдельные scanner findings; новая ветка экспорта для RepoDigest ещё требует native подтверждения.
- Подтверждение исправления: [40752836255](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40752836255), `4012505`, получил все 14 config/archive bindings без `required_tool_failed`, before/after inventory совпал. Шесть Debian targets не удовлетворяют текущему required-packages profile; Ubuntu и нераспознанный distro не поддержаны; два system applications остаются unapproved. Не переводить эти 10 targets в pass из-за успешного экспорта. Полное покрытие 4/14, audit fail из-за findings, все owned cleanup steps success.
- `image_audit_runtime_application_coverage_unapproved` или `image_audit_runtime_distro_unsupported`: OS/package coverage недостаточно. По фактическому SBOM определить состав application binaries, поддерживаемые catalogers и обязательные packages; оформить профиль с отрицательными тестами. Не разрешать pass по одному наличию libc.
- High/Critical сохраняют fail даже при неполном application coverage. Unknown, scanner crash и недоступность digest сохраняют inconclusive. Успешная печать summary не означает успешный scan.

Recovery/rollback: job останавливает только проверенные tracking/host-storage containers и удаляет только кластер с подтверждённым ownership. Если bootstrap не успел сохранить marker, cleanup не угадывает владельца; остатки исчезнут с disposable VM. При несовпадении ownership оператор прекращает ручные удаления и фиксирует блокер. Вне этой VM нет deployment, следовательно rollback действующей платформы не нужен. Raw runtime snapshots, keys, Docker inspect и SQL credentials не загружать в публичные artifacts. Завершение CP2 требует native evidence и устранения coverage/findings blockers; текущие controlled tests это не заменяют.

## Решение по результату

1. `scan_executed=false`, invalid/stale DB, timeout или missing coverage: evidence неполно. Проверить доступность registry/DB, ownership процесса и его текущий handle. Не запускать новый audit только из-за timeout наблюдения и не менять severity threshold.
2. Полный scan с High/Critical: это security failure. Сверить package/version/advisory с vendor и фактическим image, зафиксировать доступный fixed version либо отсутствие подтверждённого fix. `wont-fix/no-dsa` не превращается в автоматическое исключение из политики проекта.
3. Новый кандидат строится и проверяется по [отдельному candidate flow](../image-candidates.md), затем [fresh-target restore](../storage-candidate.md) и same-DB audit. Не заменять image работающей БД и не монтировать её volume в candidate.
4. Не удалять package database ради уменьшения findings. Удаление действительно ненужных binaries требует проверки зависимостей, работоспособности и новой SBOM, а не одного меньшего числа CVEs.
5. Publisher не меняет deployment, поэтому runtime rollback не требуется. При ошибке форматирования сохранить canonical evidence, исправить formatter и повторить только publication; новый scan нужен при изменившихся/устаревших scanner inputs.

## Проверенная triage на 2026-10-11

Из raw report `d44d1fe`: baseline worker 0 Critical/56 High, baseline storage 11/118; worker candidate 0/55, storage candidate 3/88 и 1 Unknown. Все четыре scans fail. Это scanner matches, не четыре доказанные exploit paths и не общее количество уникальных уязвимостей.

- В локальных candidate images уже установлен glibc `2.41-12+deb13u4`. [Debian CVE-2026-5450](https://security-tracker.debian.org/tracker/CVE-2026-5450) указывает исправление для этой trixie-версии; повторная установка той же версии не устранит оставшиеся findings.
- Storage содержит libxml2 `2.12.7+dfsg+really2.9.14-2.1+deb13u3`. [Debian CVE-2026-6653](https://security-tracker.debian.org/tracker/CVE-2026-6653) отмечает её уязвимой; fixed package указан для forky/sid, не выбранной stable trixie. Суффикс `really2.9.14` важен, нельзя считать пакет исправленным по префиксу 2.12.7.
- [Debian CVE-2026-88647](https://security-tracker.debian.org/tracker/CVE-2026-88647) и [страница GnuTLS package](https://packages.debian.org/trixie/libgnutls30t64) подтверждают, что выбранный `3.8.9-3+deb13u4` не имеет объявленного fix для этого advisory. Upstream assessment ещё отмечен как ожидаемый; это не основание скрыть scanner Critical.
- Для [CVE-2026-95619](https://security-tracker.debian.org/tracker/CVE-2026-95619) fixed GCC 14 указан в sid, тогда как trixie `14.2.0-19` уязвим. Смешивать stable/unstable packages без отдельного совместимого runtime плана нельзя.
- Третий Critical storage match `CVE-2026-95210` относится к тому же GnuTLS. Повторный vendor fetch в этой итерации завершился timeout; подтверждено наличие finding в scanner report, но не новый vendor fix. Отсутствующий ответ не доказывает отсутствие исправления.

Изменение форматирования не устраняет эти уязвимости. Нужны поддерживаемые исправленные runtime inputs и повторная квалификация; M01/R1 остаются непринятыми. Новые пороги, scanner ignores, расходы и перенос работающей истории этой процедурой не разрешаются.

## Проверка восстановления наблюдаемости

Unit suite: large-report round trip, сохранение всех outcomes/полей, escaping, size limits, отсутствие изменения input, generic failure на malformed/missing evidence и module entrypoint. Native критерий: из обычного `gh run view --log` нового completed run извлечён полный publication JSON, его fields/counts/DB/images доступны, audit всё ещё failure при прежних findings. Unit success сам по себе этот CI-критерий не доказывает. Ссылки на завершённые runs фиксируются в STATUS.

Критерий подтверждён в [clean-checkout CI 38153385533](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38153385533) на `57cfee7`: direct audit JSON и опубликованный JSON получены обычным CLI и совпали после canonical normalization, digest `cd3ce2c2d9180ae059ce0dbb827c9e5102cbae16e3046e5ad8f13a420be2edc3`. Все 1 119 finding records сохранены, maximum line 115 bytes. Семь tests и 21/21 statements/6/6 branches publisher прошли; audit завершился fail из-за оставшихся High/Critical. Publication success не замаскировал failure.
