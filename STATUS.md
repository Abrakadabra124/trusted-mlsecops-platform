# Статус и границы доказательств

## 12 декабря 2026 года, новый etcd в чистом кластере

На `269e2cd` [запуск и проверка доверия](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/49014118051/attempts/1) подтвердили опубликованный digest, конфигурацию, лидера и 79 проверок. [Восстановление и границы доказательства](docs/evidence/cp2-refresh-2026-12-12.md). Предыдущий аудит после исправления PostgreSQL зафиксировал 433 уникальные находки. Выпуск R1 остаётся закрытым.

## 12 декабря 2026 года, смена образа PostgreSQL

[После публикации](docs/evidence/cp2-refresh-2026-12-12.md) хранилище закреплено по новому digest. На `0e50f0a` прошли 79 проверок доверия и восстановление за 3,176 с. Выпуск модели по-прежнему запрещён. Отдельная пересборка etcd прошла испытания с откатом, её публикация и проверка в составе всего кластера учитываются отдельно.

## 12 декабря 2026 года, приватный черновик M18 для восьми проверок

[Сборщик](scripts/m18_combined_retention.py) повторно проверяет два архива, сопоставляет владельцев, план, фиксацию кандидата и предложение на выпуск. Он отклоняет смешивание кандидатов и не подменяет отсутствующий объект файлом из второго архива. [Процедура и ограничения](docs/operations/m18-shared-primary.md). На Windows прошли 84 теста четырёх модулей, включая 12 новых проверок объединения. Прогон использует подписанные синтетические материалы. Черновик содержит M02, M03, M07 и M11 по M15. Для общей приёмки нужны исходные свидетельства всех 22 проверок одной версии, включая независимые испытания M22. Выпуск остаётся заблокированным.

## 12 декабря 2026 года, повтор из чистого checkout

[Основной отчёт и точные границы результатов](docs/evidence/cp2-refresh-2026-12-12.md). На исходном `de3a8ac` подтверждены опубликованный digest etcd 3.6.17, ответ лидера, CoreDNS, том, 79 проверок доверия и удаление одноразового кластера. Полный аудит завершился отказом, 456 уникальных идентификаторов и покрытие 9 из 14 наблюдаемых образов. [Порядок действий при отказе](docs/operations/image-audit-troubleshooting.md).

После обновления lock и системных пакетов повторно пройден путь от исходных данных до отказа `release_assurance_required`, 85 проверок inference и восстановления с нулевой ошибкой на 1 000 строках. У обновлённых worker и tracking, а также кандидата PostgreSQL нет Critical, High или Unknown при отдельном сравнении. Старый образ хранилища блокирует общий результат сравнения. Образы кластера требуют повторной квалификации. R1 остаётся открытым, `release_ready=false`.

## 22 ноября 2026 года, kubectl включён в штатный аудит работающего узла

При проверке чистого коммита `50d0dd7e1dde78efdcd694c69f1a07900bff6717` штатный аудит связал действительный узел, его config и опись из 878 записей с 82 строками `/usr/bin/kubectl`. Для девяти модулей проверены координаты `v0.36.4` на базе текущего запуска. Восемь результатов взяты из проверенного набора этого же запуска, `k8s.io/cli-runtime` просканирован отдельно. Во всех девяти дополнительных результатах 0 совпадений. Для исходной атрибуции бинарника сохранена ссылка на квалификацию официального ELF. [Проверка бинарника](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45053630761/attempts/1), [обычный полный аудит](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45055336132/attempts/1).

В отчёте узла сохранены все 1 077 исходных совпадений, включая 72 Critical, 491 High и 31 Unknown. Состав остальных исполняемых компонентов узла требует проверки. Общее покрытие составляет 12 из 14 образов, уникальных идентификаторов по платформе 398. Результат `fail`, `release_ready=false`. Исходный JSON и опубликованная копия совпали, SHA-256 `5f173dd1f7053962a4dbf1f581e63eb9b19d851c8b09a8d7d8b2e675e9e42476`. Очистка подтвердила отсутствие одноразового кластера и контейнера его узла.

## 22 ноября 2026 года, подтверждено происхождение kubectl внутри узла kind

Файл `/usr/bin/kubectl` из штатного образа узла побайтно совпал с опубликованным Kubernetes v1.36.4. Независимые описи из Go build info и Syft совпали по 82 записям. Для девяти модулей Kubernetes с ранее неустановленной версией подтверждены координаты `v0.36.4`. Все девять дополнительных сканов дали 0 совпадений, восемь повторили предыдущие результаты. Исходный Grype-отчёт сохранил 34 совпадения, из них 3 Critical и 21 High. Это измерение одного бинарника. Итог проверки `fail`, системный образ требует дальнейшей работы. [Отчёт с полными списками совпадений](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45053630761/attempts/1), [ранбук](docs/operations/node-candidate.md#проверка-kubectl-в-системном-образе-узла).

## 22 ноября 2026 года, три чистых запуска на одном коммите main

Проверен `8077024c4df6d4b28022636074dc5fa8df9ff070`. В штатном кластере etcd 3.6.17 подтвердил опубликованный manifest и config ID, проверка по TLS обнаружила одного участника и избранного лидера. Две реплики CoreDNS на закреплённом образе вернули адрес сервиса Kubernetes. Контроллер томов повторно подтвердил UID Deployment и Pod с `changed=false`. Прошли 79 проверок доверия. Задание удалило свой узел. [Проверка кластера](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45051712147/job/137298055261).

Полный аудит повторил набор из 398 уникальных идентификаторов на той же базе Grype. Остались 24 Critical, 140 High и 9 Unknown. Принят состав 12 из 14 работающих образов, у опубликованного контроллера томов 59 пакетов и 0 совпадений. Cilium Agent и узел kind требуют дальнейшего подтверждения состава. Итог `fail`, `release_ready=false`, SHA-256 полного отчёта `8756c9d95b3d5b3911788059c02275c5080b4eec7d24b2afae13c9b809273eff`. Независимая выборка после очистки подтвердила отсутствие кластера и его контейнера. [Полный аудит](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45051712150/job/137298054941).

Сквозной сценарий прошёл пять этапов на одном кандидате. После обучения и оценки выпуск отклонён с причиной `release_assurance_required`. В квалификационном режиме прошло 85 проверок inference. На новом томе восстановлены 1 000 контрольных строк, максимальное расхождение 0, от восстановления до чтения прошло 3,333 с. Идентификаторы кандидата и модели совпали, обе БД остановлены. R1 остаётся открытым. [Сквозной сценарий](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45051712514/job/137298056333), [инструкция повтора этих запусков](docs/operations/image-audit-troubleshooting.md#три-воспроизводимых-запуска-на-основном-коммите-8077024).

## 22 ноября 2026 года, опубликованный контроллер томов принят в штатный bootstrap

На чистом checkout `399b1df05141b99cc8573b197571aaa5a9b3dfba` образ из GHCR с manifest digest `sha256:6379f416ad3c2369fa5c25e654dc4408ac441e06ca0522e5728567ef0275a863` и config `sha256:6a8aed8ef83dc8563559bd755adfc2f9e5f64d5ba3606aa71ad8841a1826434a` запущен штатным bootstrap. Повторное применение сохранило UID контроллера и Pod. etcd 3.6.17 подтвердил digest и лидера, обе реплики CoreDNS готовы, DNS вернул адрес API `10.79.0.1`. Прошли 79 проверок доверия. Одноразовый узел удалён. [Публикация образа](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45049960229), [запуск и повторная проверка](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45050360433/job/137293898209).

Полный аудит работающих образов подтвердил все 59 пакетов нового контроллера и 0 совпадений. Предыдущий контроллер имел 61 пакет и 38 совпадений, включая 3 Critical и 22 High. На одинаковых байтах базы Grype (`08b302c006875468fc087630ba33be9d814a2585047ddc874c8cd7a8bfab0d1b`) из общей совокупности исчез `GHSA-7fxv-8wr2-mfc4`. Осталось 398 уникальных идентификаторов, из них 24 Critical, 140 High и 9 Unknown. Покрыты 12 из 14 работающих образов. Для Cilium Agent остаётся неполным происхождение исполняемых компонентов, для образа узла kind требуется подтверждение состава. Итог `fail`, `release_ready=false`. Первичный и опубликованный отчёты совпали, SHA-256 `705778a343723a6c932a01fb95567733f963f82ef8336d2d5faba70edc4f124d`. Отсутствие узла проверено после удаления. [Полный аудит](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45050360085/job/137293897995), [ранбук](docs/operations/image-audit-troubleshooting.md).


## 22 ноября 2026 года, пересобранный provisioner проверен на настоящем томе

В одноразовом кластере из чистого `f6572a0` один и тот же образ прошёл сканирование и проверку работы с томом. Измеренный config ID `sha256:6a8aed8ef83dc8563559bd755adfc2f9e5f64d5ba3606aa71ad8841a1826434a`, найдено 0 совпадений по 59 пакетам. Kubernetes связал заявку с томом; после пересоздания Pod приложение прочитало исходную метку. После освобождения удалены заявка, том и его каталог. Затем контроллер вернулся к штатному config ID `sha256:c82008e2cd0186ef96bfd05d6b49d3286768fae5bd7a961f70bd485a3785c006`, одноразовый кластер удалён. [Сканирование, проверка тома и откат](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45048228181/job/137287398756).

В архив поставки включены только измеренный образ и квитанция. SHA-256 `candidate.tar` равен `3dd6a18fad5d4bfc5152dce22c259fdf2c7038225019e622b673c35ab02b1133`, SHA-256 квитанции `355a417a232f82206a217230a6903e151d54b5ca6b03576874eaaeb8501a67bd`. При повторной сборке совпали байты ELF, однако config ID отличается от первой статической квалификации. Для поставки используется архив именно живой проверки. [Ранбук проверки тома](docs/operations/image-audit-troubleshooting.md#проверка-тома-и-восстановление-контроллера).
## 22 ноября 2026 года, пересобранный provisioner прошёл пакетную проверку

На проверенной базе Grype при сканировании штатного provisioner обнаружены 3 Critical, 22 High и ещё 13 совпадений меньшей тяжести. У пересобранного кандидата проверено 59 пакетов, получено 0 совпадений. SHA-256 бинарника в образе совпал с результатом независимых кросс-сборок. Обычный образ Rancher v0.0.37 отдельно перепроверен из `main` и повторил результат 3 Critical и 23 High. Квалификация пересобранного образа в кластере и его принятие в конфигурацию остаются отдельными шагами. [Измерение пересборки](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45046593772), [повтор для upstream](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45044870281), [ранбук](docs/operations/image-audit-troubleshooting.md#пересборка-provisioner-и-проверка-библиотек).


## 22 ноября 2026 года, проверка кластера и пути модели на `8617d97`

В чистом checkout основной ветки etcd 3.6.17 ответил по TLS и подтвердил лидера одноузлового кластера. Манифест из конфигурации kubeadm совпал с RepoDigest работающего контейнера, config ID совпал с ожидаемым. Обе реплики CoreDNS работали на закреплённом образе. Первый запрос через kube-dns `10.79.0.10` вернул адрес сервиса Kubernetes API `10.79.0.1`. Прошли 79 проверок службы доверия, в том числе проверки отзыва и восстановления. Одноразовый кластер удалён. [Конфигурация образа etcd](infra/kind.yaml), [журнал проверки](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45043264871/job/137272197583).

Сквозной сценарий на той же ревизии прошёл пять этапов. После подготовки данных, обучения и оценки запрос выпуска получил отказ `release_assurance_required`. В квалификационном режиме прошли 85 проверок инференса и наблюдения. После остановки исходной БД и восстановления в новый том совпали SHA-256 модели и все 1000 прогнозов, максимальная ошибка 0. От начала восстановления до сверки прошло 4,402 с. Повторный вызов сохранил тот же контейнер. В конце обе БД остановлены, тома оставлены в одноразовом окружении. Итог `r1_status=incomplete`, `release_ready=false`. [Пять этапов и восстановление](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45043551107/job/137273052273).

Полный аудит той же ревизии получил `fail`. Из 14 работающих образов у 12 подтверждено покрытие. В отчёте 399 уникальных идентификаторов бюллетеней, включая 24 Critical и 141 High. У etcd три совпадения Medium, у CoreDNS одно. При проверке Cilium к 215 ранее учтённым совпадениям добавились 40 по четырём статическим библиотекам. Контроль glibc дал 1 совпадение на версии 2.39-0ubuntu8.3 и 0 на исправленной контрольной версии. Для Cilium и узла kind полное покрытие остаётся открытым. Первичный и опубликованный отчёты совпали, SHA-256 канонического JSON `cc5a21a3fba50153587f00c2ffaecb0187543d810a6f682a165a4abdee4f5883`. Остановка сервисов и удаление кластера подтверждены. [Полный аудит](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45043291036/attempts/1), [проверка состава bpftool](docs/evidence/cilium-bpftool-2026-11-22.md).

Отдельно измерены штатный provisioner томов и опубликованный Rancher v0.0.37 на одной базе. У штатного 25 блокирующих совпадений, у кандидата 26. По результатам сравнения кандидат отклонён. [Состав, версии и порядок повторения](docs/operations/image-audit-troubleshooting.md#выбор-образа-local-path-provisioner-для-хранилища), [журнал сравнения](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45044007192).
## 22 ноября 2026 года, исправленный CoreDNS в стандартном кластере

В `main` принят опубликованный CoreDNS по digest `sha256:907db90829056dc7adc96851cedd0ffef7d82c916d92a935aa140c58333a7424`. На чистом `641d1c2` обе готовые реплики подтвердили опубликованный образ, а служба DNS вернула адрес API `10.79.0.1`. На том же коммите закреплённый etcd 3.6.17 подтвердил digest и лидера. Предварительно на одноразовом стенде проверен возврат обеих реплик к исходному CoreDNS. [Принято в main](https://github.com/Abrakadabra124/trusted-mlsecops-platform/pull/19), [чистый кластер](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45030122291/attempts/1), [переключение и откат](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45027909018/attempts/1).

Полный аудит после замены принял точную опись из 202 записей CoreDNS. На той же базе Grype High сократились с 2 до 0, Unknown с 1 до 0, Medium с 3 до 1. По всей платформе сохранились 389 уникальных идентификаторов, включая 24 с оценкой Critical и 141 с оценкой High. Устранённые совпадения CoreDNS встречаются в других компонентах. Покрыты 12 из 14 работающих образов, общий итог `fail`, `release_ready=false`. Первичный и опубликованный отчёты совпали, SHA-256 `cda29ae7dee2cee8e0bb7fa6230a3488e829bf4ec96172f61ff04d6cf6506d68`. Стенд удалён. [Полный аудит](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45030124975/attempts/1), [ранбук](docs/runbooks.md).

В основной ветке на `71071bf` из чистых checkout повторены запуск закреплённого etcd, аудит всех работающих образов и сквозной отказ с восстановлением. Получены 12 из 14 образов с полным покрытием и 1000 из 1000 совпавших прогнозов после восстановления за 3,244 с. [Результаты на одной ревизии main](https://github.com/Abrakadabra124/trusted-mlsecops-platform/blob/bdc8785a111f814bc77d85047c24a83564b6f350/STATUS.md), [команды воспроизведения](https://github.com/Abrakadabra124/trusted-mlsecops-platform/blob/bdc8785a111f814bc77d85047c24a83564b6f350/docs/operations/image-audit-troubleshooting.md#как-воспроизвести-проверки-основной-ветки-от-22-ноября).

## 22 ноября 2026 года, полный аудит с проверенными версиями Cilium

На чистом `4fd80f0` полный аудит сохранил отказ выпуска. Покрыты 12 из 14 работающих образов. Обнаружено 389 уникальных идентификаторов, среди них 24 с оценкой Critical и 141 с оценкой High. В etcd повторно подтверждены 154 записи, семь сканов Go-модулей и ноль Critical, High и Unknown. Стенд удалён. [Запуск и очистка](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45022150263/attempts/1).

Для четырёх исполняемых файлов Cilium три дополнительных скана по установленным версиям не дали новых совпадений. Все 215 исходных находок сохранены. Состав зависимостей пяти нативных файлов остаётся неполным. Вторая незакрытая цель покрытия - образ узла kind. В отчёте `release_ready=false`. [Разбор и воспроизведение](docs/operations/image-audit-troubleshooting.md#результат-полного-аудита-cilium).

На `4abba1e` M14 требует явного подтверждения завершения от приложения. Прошли 154 из 154 критериев на чистом runner, 9178 из 9178 прогнозов в основном окне верны. После удаления стенда совпали все девять хешей повторно проверенных файлов. Причина двух прежних отказов в R1-B08 остаётся открытой. [Первичный отчёт M14](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45019852709), [диагностика](docs/operations/load-profile.md#r1-b08-подтверждение-штатной-остановки-m14).

## 22 ноября 2026 года, опубликованный etcd в новом кластере

В чистом checkout `6abe6c7` штатный bootstrap поднял etcd 3.6.17 с опубликованным исправлением. Готовый Pod и containerd подтвердили digest из GHCR. Полный аудит засчитал 12 из 14 работающих образов. Для etcd подтверждены 154 записи и семь дополнительных сканов, остались три совпадения Medium по одному advisory, Critical, High и Unknown равны нулю. По всей платформе обнаружено 389 уникальных advisory, 24 с оценкой Critical и 141 с оценкой High. Общий результат `fail`. Для Cilium agent и узла kind ещё требуется покрытие приложений. [Чистый кластер](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45018971375), [полный аудит](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45018971253).

В сквозном запуске того же коммита выпуск одного ML-кандидата отклонён по `release_assurance_required`. В режиме квалификации прошли 85 проверок. После восстановления совпали 1000 из 1000 прогнозов с максимальной ошибкой 0, сверка завершилась через 4,973 с. Для R1 по-прежнему нужны приёмка M18 на одном кандидате и заключение независимого проверяющего M22. [Сквозной запуск](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/45019022723).

На `b891940` в одноразовом Kubernetes-кластере проверены работа исправленного etcd и возврат к штатному образу. Обе контрольные записи сохранили UID и содержимое после отката. На том же исходном коммите отдельный сквозной запуск воспроизвёл отказ выпуска и восстановление одного ML-кандидата. Прошли 85 проверок, совпали 1000 прогнозов, максимальная ошибка 0.0, повторная сверка через 4,413 секунды. Независимая квитанция M22 и полный M18 остаются открыты. [Переключение и откат etcd](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44960577583), [сквозной запуск](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44960738253), [разбор и ранбук](docs/evidence/etcd-inventory-2026-11-22.md).

## 22 ноября 2026 года, CoreDNS и полный аудит

В `main` принят CoreDNS 1.15.0 по digest Linux AMD64. У двух готовых реплик проверен запущенный образ. Сервис `kube-dns` вернул правильный адрес Kubernetes API. На одной неизменной базе Grype число Critical в образе упало с 3 до 0, High с 24 до 2, Medium с 7 до 3. Сохранилась одна Unknown. Оба образа получили итог `fail`. [Изменение в main](https://github.com/Abrakadabra124/trusted-mlsecops-platform/pull/11), [парное измерение](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44960164029).

В полном аудите ревизии `e915167` проверены 202 записи описи нового CoreDNS. Для всех компонентов сохраняются 389 уникальных находок, в том числе 24 Critical и 140 High. Покрытие приложений в работающих образах составляет 11 из 14, выпуск R1 закрыт. [Полный аудит](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44959047516), [проверка DNS и службы доверия](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44959047411).

## 22 ноября 2026 года, проверка работающего etcd

Для etcd 3.6.17 подтверждены байты работающего сервера, все 154 строки описи и версии пяти внутренних модулей. Общий аудит сохранил 11/14 по покрытию и 389 уникальных находок, включая 24 Critical и 140 High. В отдельном обновлённом образе etcd проверка подтвердила устранение двух совпадений по `GO-2026-5932`. На чистом `c30be0e` воспроизведён сквозной отказ выпуска, прошли 85 проверок инференса и наблюдения, после восстановления совпали все 1000 прогнозов. Для общего выпуска остаются обязательные критерии, включая M18 на одном кандидате и независимый M22. [Измерения, коммиты и воспроизведение](docs/evidence/etcd-inventory-2026-11-22.md).

## 22 ноября 2026 года, покрытие Cilium Operator

**Решение о выпуске модели: отказ.** На чистой ревизии `2a4eaef` сквозной сценарий завершил пять этапов с причиной отказа `release_assurance_required`. Для той же модели прошли 85 проверок инференса и наблюдения. После восстановления в новый том совпали все 1000 эталонных прогнозов, максимальная ошибка 0.0, время до проверки 4,984 с. В отдельном полном аудите на этой ревизии остаются 24 уникальных идентификатора Critical и 140 High. [Сквозной прогон](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44955670605), [полный аудит](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44954907094).

Покрытие полного аудита R1-B02 выросло с 10 до **11 из 14** работающих образов. Сверены 175 строк описи оператора и две различные версии зависимости `gops`. Для отдельного исполняемого файла пересборка upstream-коммита из чистого окружения дала тот же SHA-256. Дополнительный скан этого файла сверил координату `v0.3.29` и сохранил исходные находки. По оператору осталась одна Low. Проверки для агента Cilium, etcd и узла kind остаются открытыми. В полном результате сохранились блокирующие находки. [Аудит 842343b](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44954568618), [побайтовая пересборка](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44953814982), [ранбук](docs/operations/image-audit-troubleshooting.md).

На ревизии `2a4eaef` новый control plane работает с etcd 3.6.17 по проверенному digest. На той же базе Grype число High у работающего etcd снизилось с 4 до 0. Остались 3 Medium и 2 Unknown. В журнале трёх бинарных файлов подтверждён `golang.org/x/net v0.62.0`. Полный аудит сверил 14 работающих и 3 базовых образа, 28 дополнительных координат Kubernetes и одну координату оператора. Обе копии опубликованного отчёта совпали, в нём 389 уникальных идентификаторов находок и `release_ready=false`. Четыре проверки обнаружения прошли, отсутствие кластера после удаления подтверждено, Actions-артефактов 0. [Полный аудит](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44954907094), [79 проверок службы доверия](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44954910234).

Сквозной сценарий проверяет первичное подтверждение отказа и привязку инференса перед записью успешного этапа. В чистом запуске прошли 77 тестов и пять этапов, выполнены 85 проверок наблюдения и инференса. После восстановления совпали 1000 из 1000 прогнозов, максимальная ошибка 0.0, время до повторной проверки 4,860 с. Решение `refused`, причина `release_assurance_required`. Для M22 нужна квитанция с результатами двух независимых испытаний. Полный набор проверок для M18 на одном кандидате ещё не собран. [Проверка исправления](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44953676775), [включение в main](https://github.com/Abrakadabra124/trusted-mlsecops-platform/pull/6).

## 21 ноября 2026 года, после перехода на PostgreSQL 18.7

**Сквозной сценарий работает в ветке отказа. Общая приёмка R1 открыта.** Два чистых Ubuntu runner обучили кандидатов до и после переключения хранилища. SHA-256 ONNX-модели совпал. В каждом запуске один кандидат прошёл подготовку, обучение, оценку, отказ выпуска с причиной `release_assurance_required`, 85 проверок диагностического inference и наблюдения, затем восстановление в новый том. Оба запуска сверили 1000 прогнозов с максимальной ошибкой 0.0. Итог последнего на `73480d1` зафиксирован как `r1_status=incomplete`. [Первый запуск](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44908730475/attempts/1), [запуск после переключения](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44910634155/attempts/1), [ранбук воспроизведения](docs/operations/r1-walkthrough.md).

На чистой ревизии `main` [05defe9](https://github.com/Abrakadabra124/trusted-mlsecops-platform/commit/05defe9f5041dd3dc03e7d0601b1e16a668ba5b0) [запуск 44911548838](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44911548838/attempts/1) прошёл все пять этапов. Выпуск модели отклонён с причиной `release_assurance_required`. По той же модели выполнены 85 проверок диагностического инференса и наблюдения. После восстановления базы в новый том все 1000 эталонных прогнозов совпали, максимальная ошибка 0.0. От начала восстановления до повторной проверки прошло 3,197 с. В отчёте `r1_status=incomplete` и `release_ready=false`.

| Что проверено | Результат |
| --- | --- |
| Аудит Python и данные | После обновления `opentelemetry-api` до 1.45.2 строгая проверка прошла. Повторная генерация сохранила все 20 000 строк и SHA-256 исходных байтов. [Начальный отказ](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44908166197/attempts/1), [исправление](https://github.com/Abrakadabra124/trusted-mlsecops-platform/commit/435bf4361f9186307b1217f225429a2b2b3733e7) |
| Образ PostgreSQL | В одном сравнении старый образ получил 38 High, новый 0 Critical, 0 High, 0 Unknown. После перехода в образе остались 1 Medium и 1 Low. Публикация и чтение по digest подтверждены. [Сравнение](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44908733387/attempts/1), [публикация](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44909881813/attempts/1), [ранбук обновления и восстановления](docs/operations/image-audit-troubleshooting.md) |
| Новые экземпляры | В `main` включён PostgreSQL 18.7 по опубликованному digest. На точном дереве изменений все пять образов прошли пакетный аудит, подписанное восстановление прошло 435 проверок. В рабочей ветке обе базы Kubernetes прошли проверки, отдельная служба доверия получила 79 положительных исходов. [Принятое изменение](https://github.com/Abrakadabra124/trusted-mlsecops-platform/pull/4), [проверка пяти образов](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44910976020/attempts/1), [проверка Kubernetes](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44910637348/attempts/1) |
| Все работающие образы | 18 основных сканов завершились. Достаточное прикладное покрытие у 10 из 14 образов. Сканер сообщил 390 уникальных идентификаторов по всему охвату против 442 в предыдущем запуске. Базы сканера собраны в разные дни. В компонентах кластера остаются Critical и High. Общий результат `fail`, `release_ready=false`. [Полный аудит](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44910630946/attempts/1) |

Владелец подтвердил, что итоговой квитанции M22 пока нет. Для M18 по-прежнему требуются 22 дочерние проверки одного кандидата с исходными доказательствами. Для Cilium, Cilium Operator, etcd и узла kind остаётся открытым покрытие прикладных пакетов. Причина ответа 403 в отдельном сценарии передачи между заданиями по-прежнему не установлена. [Контракт M18](docs/acceptance.md#m18), [статус проверки прав](docs/operations/store-access-proof.md).

## Предыдущие измерения

В полном аудите на `dc411bb` достаточное покрытие достигло **10 из 14**
фактически используемых образов. Проверены локальные слои четырёх компонентов
Kubernetes, 18 основных сканов и 28 дополнительных координат в одной попытке.
Находки Critical и High сохраняют отказ выпуска. Для Cilium, Cilium Operator,
etcd и узла kind прикладное покрытие остаётся открытым.
[Отчёт и результаты по образам](docs/evidence/kubernetes-supplemental-scans-2026-11-20.md),
[полный запуск](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44824261645).

21 ноября на коммите `d8c8878` проверены обе приватные роли. Издатель создал
файл и прочитал его по ID. Читатель сверил байты, получил 403 при записи и
подтвердил неизменность файлов после запроса. JSON-ответ не прошёл проверку
структуры. Доказательство отказа именно по полномочиям остаётся открытым.
Исходные правила обеих сред восстановлены, временный релиз и тег удалены.
[Запуск](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44822345841),
[ранбук и интерпретация](docs/operations/store-access-proof.md).

Реализован перенос последней подписанной квитанции журнала после завершения
producer. В локальной проверке с синтетическими хранилищами один процесс
выпустил восемь записей и шесть архивных файлов. Оператор сверил квитанцию
после потери рабочего хранилища и ключа подписи, затем открыл свою копию
после потери обоих удалённых архивов. Реальный выпуск кандидата всё ещё
зависит от подтверждения прав приватного читателя.
[Порядок восстановления](docs/operations/ci-campaign-journal.md).

На коммите `9fb7559d6752c2ebb20a796d53bcd96464844381` чистый checkout на
Ubuntu 24.04 прошёл 560 тестов компонентов за 41,533 с и 9 тестов ручного
workflow за 2,702 с. Все 29 модулей прошли отдельные пороги 95% покрытия
строк и ветвей. Команда оператора покрыта по 92 из 92 строк и 10 из 10 ветвей.
Задания с приватными токенами и задания кандидата были пропущены.
[Проверка кода и воспроизведения на синтетических данных](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44820595303).

21 ноября 2026 года (МСК) подтверждено чтение точных байтов приватного файла отдельной ролью. На запись GitHub ответил HTTP 403. Проверка тела ответа завершилась отказом до итоговой сверки списка, поэтому допуск одного кандидата остаётся закрытым. Очистка прошла, исходные правила обеих сред восстановлены. [Измерение 44818377962](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44818377962), [разбор и подтверждение очистки](docs/operations/store-access-proof.md).

Для восстановления первичных результатов опубликована команда оператора. На `f7215d6` в чистом checkout прошли 534 теста компонентов и 9 тестов workflow. Диагностика читателя на отдельной заблокированной ветке прошла 293 теста без доступа к токенам. Допуск исходного кандидата ожидает подтверждения прав читателя. [Проверка восстановления](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44797082254), [подготовка следующего измерения](docs/operations/store-access-proof.md).

20 ноября 2026 года на коммите `dc3743a4f06e7973028bbbf7ccbc18a1f6a4472f` в чистом checkout Ubuntu 24.04 прошли 533 теста компонентов за 40,008 с и ещё 9 тестов ручного workflow за 2,194 с. Все 27 контролируемых модулей прошли отдельные пороги 95% для строк и ветвей. При фактическом отказе проверки доступа читателя запуск кампании блокируется до сборки и обучения. [Запуск 44796085253](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44796085253), [ранбук кампании](docs/operations/original-producer.md).

В проверке прав на реальном файле издатель загрузил синтетический объект и прочитал
его точные байты. Отдельное задание читателя вернуло `access_probe_reader=refused`.
Этот статус не различает сбой чтения, неожиданный ответ при попытке записи и расхождение
при последующей проверке списка. Запрет записи читателю остаётся неподтверждённым.
Задание очистки завершилось успешно. Оператор вернул обеим средам точное правило
`qualify/candidate-cross-job` и проверил удаление временного релиза и тега.
В GitHub Actions осталось 0 артефактов запуска.
[Запуск 44794356890](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44794356890).

20 ноября 2026 года подтверждено чтение приватного хранилища двумя раздельными
учётными данными из защищённых сред GitHub. Оба задания проверили репозиторий
и прочитали его основную ветку. Запуск завершился с `success`, число публичных
артефактов равно нулю. Этот первый запуск проверял только чтение.
[GitHub Actions 44786664295](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44786664295).

В чистом checkout на Ubuntu проверен перенос первичных свидетельств M11/M12
и M13/M14/M15. Пройдены 462 теста с контролируемым хранилищем. При утрате
локального каталога оператор восстанавливает файлы в новой рабочей области
и запускает штатный replay. Следующей приёмке нужны оба результата реального
запуска одного кандидата и подтверждённая очистка временного хранилища.
[Прогон 44789599236](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44789599236),
[ранбук](docs/operations/ci-primary-recovery.md).

20 ноября [exact source image handoff](docs/evidence/source-image-transfer-2026-11-20.md)
на `8b9b24d` / run **44775977421** завершился success во всех трёх jobs за
**2 min 53 s**. Linux preflight: **130 tests, 0 skips**, individual 95% coverage
thresholds пройдены. Один image передан с сохранением config ID/source и проверен
обычным CLI на свежем runner; gzip **129.63 MiB** ниже fixed 384 MiB cap.
Artifact удалён, независимый API readback подтвердил ID 404 и доступный пустой
список. [Runbook](docs/operations/source-image-transfer.md) и
[original trust bootstrap](docs/operations/bootstrap-trust.md) опубликованы.
Это prerequisite для одного candidate; actual private candidate/primary handoff,
scoped access, image findings, human M22 0/2 и общий M18/R1 остаются открытыми.

20 ноября [private cross-job canary](docs/evidence/private-ci-channel-2026-11-20.md)
на `932c2a4` прошёл private run **44681708741**: producer, receiver и cleanup
success, 55 preflight tests, 7 actual crypto refusals. Exact public source
зеркалирован в private execution repository, фактический run owner сохранён.
Удалён 1 artifact, отдельный readback подтвердил 0 artifacts; временный AES
secret удалён, активных runs нет. 60 adjacent tests прошли отдельно; два модуля
преодолели individual 95% statement/branch thresholds и scoped review.
[Runbook](docs/operations/private-ci-channel.md) описывает повтор и recovery.
Это проверенный канал для canary. Перенос **настоящего frozen candidate** и
его primary evidence, exact consumer image, общий M18/R1, image findings и
независимые M22 challenges 0/2 остаются открытыми.

20 ноября [Kubernetes supplemental validation](docs/evidence/kubernetes-supplemental-scans-2026-11-20.md)
на `79f3d7d` / run **44678322868** завершилась success за **4 min 41 s**.
**88 tests**, четыре новых модуля отдельно прошли пороги 95% statements/branches.
Выполнены **4 original + 28 supplemental scans**, отдельный scope **4/4**,
post-cleanup replay и две проверки очистки **40/40**. Политика выпуска дала
**fail**: C/H есть во всех четырёх образах, Unknown сохранены. Raw reports/DB
не экспортировались; повтор подтверждён внутри того же job после cleanup.
Исправлены host-receipt cleanup authority, снятие постороннего reason и
допустимое пустое Grype fix.state; сохранена история двух native refusals.
[Runbook/playbook](docs/operations/kubernetes-supplemental-scans.md) опубликован.
Это рабочая проверка и корректный отказ, не закрытие R1. Последний полный runtime
результат остаётся **6/14**; M18 на общем candidate, private cross-job transport
и независимые M22 challenges **0/2** по-прежнему открыты.

20 ноября [native Go PURL observation](docs/evidence/go-purl-observation-2026-11-20.md)
на `bfc5a5c` / run **44673045898** завершился success за 2 min 12 s.
Три JSON/CycloneDX/trace observations и повторный cleanup **4/4** подтверждены.
Control обнаружил 23 matches с exit 2; streaming и даже `not-a-version`
вернули 0 matches / exit 0. Это подтверждает необходимость проверки exact
published coordinate до scanner, а не доверия пустому report. Исправлен
relative bind source для Docker 28.0.4, сохранена история трёх failures.
21 parent controlled test прошёл; runtime coverage остаётся 6/14.
Все 28 supplemental scans, B02/M18 и общий R1 ещё не приняты.

20 ноября [перепроверена полная source matrix Kubernetes](docs/evidence/kubernetes-module-mapping-2026-11-20.md):
27 наблюдаемых modules / 96 instances, 6 242 Go files и 37 embed assets.
Parent повторил первичные сравнения и независимо пересчитал Git tree hashes.
Семь фиксированных path deltas сохранены; generic exceptions нет.
У 27 modules 144 external dependencies / 1 280 bindings; с двумя auxiliary
targets 145 / 1 368. Обоснованы inputs для будущих 28 supplemental PURL scans,
но сами scans и объединение findings ещё не приняты. Coverage остаётся 6/14;
compiler equivalence, общий B02/M18/R1 этим результатом не заявляются.

20 ноября [original-candidate serving trio на 422accf7](docs/evidence/serving-consumer-native-2026-11-20.md)
прошёл hosted run **44662206137**: M13 **514**, M14 **153**, M15 **188**
критериев на одном исходном proposal. Preflight 131 + 73 tests без пропусков;
per-module coverage thresholds пройдены. Producer cluster cleanup 1/1,
consumer cleanup 4/4 и отдельный cleanup CLI pass. `stage=complete` включает
private retention, удаление обоих consumer contexts и независимый replay
после него. Job 30 min 57 s, driver 18 min 1 s. Исходные окна сохранены.
Это same-job trio, не общий M18/R1: результат M11/M12 на f9bf7c5 относится
к другой попытке. Private cross-job transport, image blockers и независимые
M22 challenges 0/2 остаются открытыми.

20 ноября [проверена цепочка доверенного издателя Kubernetes](docs/evidence/image-kubernetes-provenance-2026-11-20.md#проверка-доверенного-издателя).
Официальный Cosign/TUF bootstrap подтвердил 8 image signatures и 2 SBOM;
4 promotion identities отделены от 4 staging. Родительский повтор со свежим
TUF cache: 18 positive checks (10 bundles + 8 original SET), 5 ожидаемых
отказов за 4.453 s. Исходные certificates/signatures и signing times сверены.
Начальное доверие - официальный HTTPS release и pinned executable/source root.
Соответствие 27 workspace modules на этом этапе ещё не было доказано;
последующий parent replay описан выше. Coverage остаётся 6/14, findings
и общий B02/M18/R1 не закрыты.

20 ноября [регрессия security event contracts на 422accf7](docs/evidence/security-contracts-regression-2026-11-20.md)
завершилась success во всех трёх jobs run **44662205908**. Подтверждены
26 наборов / 1 248 выполнений тестовых методов с повторами, без пропусков,
и шесть отдельных native component projections: 25/37/17/46/3/25 cases.
Проверки включают owned cleanup, источник trust events, HTTP identity,
intake/controller и восстановление после sequence gap. Это component
regression на точном source; полный M23 gate и общий M18/R1 этим run
не принимаются. Private logs и bindings не публикуются.

20 ноября соединён [original-candidate driver M13/M14/M15](docs/operations/ci-serving-native.md)
с [отдельным hosted workflow](.github/workflows/serving-consumer.yml).
Один исходный proposal и три приватных envelope передают candidate, validation
и upstream reports в новый owned SQL. После обычных gates и двух transitions
обязательны cleanup, private export, удаление consumer contexts и отдельный
offline replay. Родительские 73 tests прошли за 220.251 s на Python 3.12.15.
Statements/branches каждого модуля 100%: driver 225/225 и 24/24, lifecycle
202/202 и 14/14, exporter 166/166 и 32/32, campaign 93/93 и 12/12.
Driver и workflow прошли scoped review; исходные окна и критерии сохранены.
Native trio затем проверен на том же source, как указано выше;
M18/R1 и private cross-job transport остаются открытыми.

20 ноября [original-candidate consumer на f9bf7c5](docs/evidence/consumer-native-2026-11-20.md#повтор-после-исправления)
прошёл hosted run **44655346292**: M11 **149** и M12 **201** критерий,
61 + 188 preflight tests, M07 pass. Producer cluster cleanup подтверждён 1/1;
consumer SQL остановлен, owned cluster/volumes удалены, отдельный повтор cleanup
pass. Retention и offline replay после infrastructure cleanup достигнуты,
основная проекция `stage=complete`, `release_ready=false`. Job 44 min 55 s,
consumer 29 min 18 s. Это перенос внутри одного job; приватный cross-job
канал и общий M18/R1 ещё не приняты. Отдельный trio run приведён выше.
Причина исторического
cleanup failure на `377cb4a` этим повтором не установлена.

20 ноября подготовлены [lifecycle M13/M14/M15](docs/operations/ci-serving-recovery.md)
и [приватное сохранение serving primary](docs/operations/ci-serving-primary.md).
Первый сохраняет тот же SQL между тремя owned clusters, допускает следующую
фазу после проверенного удаления предыдущей и очищает записанные ресурсы
после удаления consumer context. Второй сохраняет original bytes и проверяет
их обычными readers без новой подписи или разрешения. Оба прошли отдельное
scoped review. Родительские проверки на Python 3.12.15: lifecycle/campaign
43 tests за 53.355 s и один original-primary test за 13.870 s; exporter
24 tests за 236.653 s. Statements/branches: lifecycle 202/202 и 14/14,
campaign 93/93 и 12/12, exporter 166/166 и 32/32. Это offline fixtures,
а не native M13/M14/M15. Driver соединён следующим increment выше;
hosted запуск, приватный transport между jobs и общий M18/R1 ещё не завершены.

20 ноября добавлен [импорт original validation в consumer SQL](docs/operations/consumer-validation-storage.md).
Companion аутентифицируется прежним transport; curator записывает exact bytes,
publisher перечитывает их из того же pinned target с отдельной проверкой роли
и PKI. Чужие SHA отклоняются до чтения payload. Финальные ownership/freshness
checks идут после receipt I/O и cleanup временного файла; receipts остаются
`observation, accepted=false`. Scoped review APPROVE; 26 родительских tests
на Python 3.12.15 прошли за 131.127 s, 72/72 statements и 4/4 branches.
Это offline qualification с заменёнными Docker/SQL boundaries; подключение
native M13/M14/M15, их cleanup и retention ещё не выполнены.

20 ноября [consumer run 44648432999 на 377cb4a](docs/evidence/consumer-native-2026-11-20.md)
прошёл 61 + 147 preflight tests и M07. Holdout: 31 receipts для slots 2-32,
один правильный отказ сверх бюджета, 0 invalid receipts. Producer cluster
cleanup подтверждён 1/1, но consumer завершился failure на `stage=cleanup`:
SQL stop подтверждён, cluster cleanup - нет. Retention/replay не достигнуты,
полный consumer M11/M12 не принят. При разборе воспроизведён offline-дефект
сравнения порядка mounts; его связь с конкретным native отказом не доказана.
Исправление сравнивает все mount-поля и duplicates независимо от порядка,
включая legacy witness. 101 родительский test прошёл за 20.417 s; native
236/236 statements, 24/24 branches и recovery 186/186, 40/40, scoped review
APPROVE. Добавлены закрытые cleanup stage codes. Отдельный hosted replay
на `f9bf7c5` прошёл, как указано выше; M18/R1 остаются открытыми.

20 ноября подготовлен [native consumer playbook](docs/operations/ci-consumer-native.md)
для исходного candidate в новом owned SQL и полных M11/M12. Импорт прошёл
23 родительских tests: 125/125 statements и 6/6 branches. Передача исходных
M02/M03/M07 прошла 24 tests: 146/146 statements и 28/28 branches.
Driver/recovery прошли 66 tests; соответственно 232/232 + 24/24 и
156/156 + 38/38 statements/branches. Scoped review одобрил эти компоненты.
Исправлен cleanup fd после ошибки приватного log flush/dup; workflow review
потребовал закрыть step outputs и отделить producer cleanup от Kubernetes API.
Retention исходных M11/M12 прошёл scoped review и 24 родительских теста
на Python 3.12.15: 196/196 statements, 34/34 branches. Producer cleanup
прошёл 20 родительских tests: 63/63 statements, 8/8 branches. Workflow и все
пять модулей интегрированы. [Hosted run 44644611943](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44644611943)
на `da34657` прошёл 61 transfer test, 133 tests объединённого набора и coverage
checks, но остановился на M07 с exit code 1. Причина пока неизвестна: исходный
report остался приватным на завершённом runner. Producer cluster cleanup
подтверждён exact-ID проверкой 1/1; исходный SQL остановлен с `Running=false`.
Consumer M11/M12 не запускался. Для следующего run восстановлен обычный CLI
M07 и добавлена закрытая diagnostic projection: 52 родительских tests pass,
45/45 statements и 16/16 branches, scoped privacy review APPROVE. Диагностика
сохраняет исходный exit code и не публикует приватные отчёты. Native consumer,
общий transport между jobs и M18/R1 ещё не подтверждены. Исходные gates, окна
и независимые M22 challenges сохранены.

[Native etcd candidate audit](docs/evidence/image-etcd-xnet-candidate-2026-11-20.md#native-scan-на-58ca2e2)
на `58ca2e2` /44641028793 завершён: 18 scans, исходные 14 runtime targets
сохранены, coverage 6/14. Целевой x/net High finding отсутствует в candidate,
но там остаются Medium/Unknown и неподтверждённое application coverage.
Общий audit fail; baseline не заменён. Все cleanup steps success, отдельный
post-absence readback cluster/volumes отсутствует и не заявляется.

20 ноября подготовлены [необязательный validation companion](docs/operations/ci-validation-transfer.md)
и [файлы нового consumer workspace](docs/operations/consumer-candidate-state.md).
Первый проверяет исходные validation bytes по подписанному manifest; второй
сохраняет original candidate/root key и готовит новый owned state. Оба API
приватны и прошли scoped review. SQL import добавлен в описанный выше consumer;
приватный hosted transport, настройка ключей и общий parallel workflow ещё
не реализованы. Публичные
Actions artifacts не являются разрешённым каналом для этих пакетов.

20 ноября [проверка происхождения Kubernetes modules](docs/evidence/image-kubernetes-provenance-2026-11-20.md)
связала 96 экземпляров `(devel)` с 27 исходными модулями и exact manifests.
Преобразования при публикации Go modules не позволяют доказать версии одним
совпадением release tag. Certificate chain/transparency log проверены
последующим шагом выше; module-version correspondence и дополнительный scan
ещё не доказаны. Audit остаётся fail, coverage 6/14.
Evidence прошло отдельное review, scanner inputs и исключения не менялись.

20 ноября добавлен [scoped M07 diagnostic workflow](docs/operations/m07-connection-failure.md#воспроизведение-на-отдельном-hosted-runner).
Безопасная диагностика сохраняет причину отказа соединения в ограниченной схеме,
не меняя cap 32, TLS, timeout или правильный отказ сверх бюджета. Worker cleanup
проверяет завершение локального процесса, потоков и закрытие pipes даже после
отказа Docker cleanup. 38 diagnostic/budget и 24 real-pipe/privacy tests прошли;
coverage каждого изменённого security module превышает 95% строк и branches.
[Native повторение на 25cf982](docs/operations/m07-connection-failure.md#native-повтор-на-25cf982)
прошло: 97/97 cases, 31 exact receipt для slots 2-32 и правильный
`holdout_budget_exhausted` в 32-й попытке. SQL/cluster cleanup success,
исходный report прочитан после cleanup. Причина старого connection failure
не установлена; M07 pass относится только к этому candidate/source. Общий
R1 остаётся открытым.

20 ноября интегрирован [мост приватной передачи кандидата](docs/operations/ci-candidate-transfer.md):
68 проверок с настоящими подписями fixtures и AES-GCM прошли, отдельное review
не выявило блокирующих дефектов. Provisioning нового hosted consumer, доставка
ключей и общий parallel workflow ещё не реализованы. Четыре Kubernetes inventory
на `f3b31b4` также проверены отдельно и интегрированы; версии `(devel)` остаются
неразрешёнными, coverage по-прежнему 6/14 и image audit fail. Исключений для
Critical/High/Unknown не добавлено.

20 ноября повторно проверен [M23 run 43629988590](docs/operations/m18-security-primary.md#hosted-проверка-фиксированного-перечня)
на `8ddfd3d`: success, 136/136 заранее закреплённых критериев, 28 000 observations,
семь event routes, cleanup и обычный replay после него успешны. Новый M18 retention
index этим отдельным workflow не проверялся. Общий R1 остаётся открытым.

[Совместный M11/M12 на 983db0c](docs/operations/shared-serving.md#повтор-с-единым-ownership-scope-на-983db0c)
прошёл в run 43627872163: M11 149 критериев, M12 201 / 62 native, SQL остался
остановленным, cluster teardown и повторная сверка отчётов успешны. Исходные
proposal/permit windows не изменены. Общая последовательная кампания по-прежнему
требует исправления расписания, а не продления разрешений. M18/R1 не завершены.

На `983db0c` [отдельный M23 run 43627872607](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/43627872607)
завершился success после очистки. Исходный отчёт содержит 161 pass case,
29 000 observations и семь event routes; максимальная доставка 14 ms,
heartbeat notice 91,006 s. SHA-256 canonical JSON с LF:
`b9b5e4a2732b40e90fecb0f6cd63319765cba387ccd9650b98b387b759a8d7c4`.
Это прежний перечень с отдельными case ID на каждое окно, а не hosted доказательство
новых 136 фиксированных критериев и M18 retention. Общий запуск на том же source
остановился на M07: один из 32 конкурентных запросов получил
`storage_connection_rejected`, все owned cleanup steps прошли. Причина исследуется;
отказ подключения не засчитывается как корректный отказ по бюджету holdout.

Единый ownership scope для root rotation и всех actual M11 probes объединён с текущей веткой; 37 родительских tests прошли. [Serving primary collector](docs/operations/m18-serving-primary.md) подключён после offline trio replay, оригинальные report/admission pins сохранены. [M23 driver](docs/operations/m18-security-primary.md) подключён к общему workflow: 136 критериев фиксируются до измерений, исходные stage/owner pins сохраняются, retained replay требует проверенной очистки. 40 родительских driver/candidate/workflow tests прошли. Новый native M23/M18 join ещё не подтверждён; эти изменения не закрывают M18.

14 ноября: [M08/M09 retention](docs/operations/final-evidence.md#исходные-материалы-m08-и-m09) подключён к общей цепочке: исходные 251/28 файлов сохраняются по прежним hashes и перечитываются после очистки. Локально 12 targeted checks и 21 смежная проверка прошли, новый helper 89/89 statements и 24/24 branches. Native replay нового collector ещё ожидается. [Совместный M11/M12 на a48f441](docs/operations/shared-serving.md#отказ-из-за-окна-qualification-permit-14-ноября-2026) завершился failure: перед key revocation осталось менее 180 секунд исходного 600-секундного qualification permit. Cleanup и офлайн M04/M06 прошли; устранение временного блокера продолжается без продления разрешений. M22 independent 0/2, system-image findings и полный R1/M18 остаются открытыми.

На `b8ab154` [полный runtime audit](docs/evidence/cp2-system-images-2026-10-28.md#повтор-14-ноября-подтверждённый-состав-local-path-provisioner) выполнил scanner для всех 14 runtime targets. Состав подтверждён у 6/14, остальные восемь profiles ещё не приняты. У CoreDNS и local-path-provisioner покрытие подтверждено, но сохраняются Critical/High/Unknown, поэтому общий audit завершился fail. Хеши двух копий отчёта и три шага очистки проверены. Это улучшение полноты аудита, не закрытие B02.

На `1a0f5d5` полностью прошёл [image audit 43622958669](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/43622958669/job/132532474071): 74 проверки worker, 435 проверок отдельного storage target, 1 000 golden predictions и scan пяти exact images. Critical/High/Unknown равны нулю во всех пяти; SBOM и package bindings подтверждены. Канонический отчёт повторно хеширован. Остаточные Medium/Low, девять остальных runtime images и полный B02/M18 остаются открытыми. [Диагностика, исправление и точное evidence](docs/operations/image-audit-troubleshooting.md#ноябрьский-отказ-после-неполного-переноса-исправлений).

Общий workflow соединяет M23, M13, M14 и M15 с существующими обучением, M11/M12 и восстановлением на одном frozen proposal. Ожидается 21 дочерний отчёт; совместный native результат этой версии ещё не подтверждён. Независимых M22 challenges по-прежнему 0/2. [Порядок, сроки и отказы](docs/operations/load-profile.md), [M23 после teardown](docs/operations/security-primary-evidence.md#m23-в-общей-цепочке-доставки). Полный R1 не принят.

На `aeeb6f3` один кандидат прошёл 15 проверок, включая M04, M05 и M20 для изолированного обучения, M12 для инференса и M17 для восстановления. На чистом checkout совпали хеши всех 15 отчётов. Изменение одного байта M05 воспроизводимо отклонило пакет. Для этого кандидата остаются M11, M13, M14, M15, M21, M22 и M23. [Результаты, хеши и повторная проверка](docs/evidence/controller-to-recovery-aeeb6f3.md).

На `09518db` в одном чистом checkout прошли 12 этапов от подготовки данных до приватного inference, отзыва и восстановления. В M13 проверены 514 условий, M16 провёл 800 запросов, а M17 восстановил сервис за 9,777 с с точным совпадением 1 000 прогнозов. После удаления кластера и остановки SQL повторно проверены исходная подписанная модель и оценка. При сверке полученных отчётов M18 вернул `inconclusive`. [Измерения, 12 хешей и инструкция воспроизведения](docs/evidence/privacy-to-recovery-09518db.md).

На `efb8b97` один чистый checkout связал M02 (44 проверки), M03 (431), M07 (97) и M13 (514). SHA-256 всех четырёх исходных отчётов повторно вычислены по журналу задания. Подписанная оценка и модель M07 совпали с прочитанными в M13. Наблюдались 35 HTTP-ответов и 1 014 записей мониторинга. Пять контрольных утечек обнаружены, пять сохранённых окон журнала перепроверены. После остановки SQL и удаления кластера повторная проверка мониторинга и обратной связи прошла. SHA-256 отчёта M13 равен `5cb532afbea57e2186d55ad364eccb98a664f4860a6970903a4edb442ce00631`. Общая приёмка R1 открыта. [Исходные отчёты](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/43553648263/job/132321493649), [инструкция воспроизведения](docs/operations/kubernetes-privacy.md).

14 ноября опубликован предварительный выпуск M11 на `de5713d`. На одном заранее зафиксированном предложении прошли 149 проверок доверия. Допуск исходного кандидата к эксплуатации был отклонён с ожидаемой причиной `release_assurance_required`. Ротации подписантов и разрешённые переходы проверены на отдельных контрольных выпусках. SHA-256 опубликованного `M11.json` после скачивания совпал с отчётом CI. [Выпуск и файл отчёта](https://github.com/Abrakadabra124/trusted-mlsecops-platform/releases/tag/m11-frozen-proposal-2026-11-14), [запуск с проверкой очистки](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/43549796164/job/132309357172).

На `76bd1db` отдельно выполнены 36 испытаний M22 и 6 чистых контролей. Сверены 300 первичных файлов. Ошибка прогнозов исходного кандидата равна нулю. Все 42 испытания уложились в пороги. Штатная команда вернула `inconclusive` и код 2, поскольку независимых испытаний получено 0 из 2. SHA-256 отчёта `25da314053b8fecfdb8bb78cbc7547d71546b916847c9e9df0dd5876d6d8f4ae`. [Журнал M22](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/43549696773/job/132309047336), [инструкция для reviewer](docs/reviewer/intake-replay.md).

В отдельном запуске M19 на `06f28fd` прошли 14 проверок четырёх экземпляров. Отзыв общего набора заблокировал три зависимых экземпляра за 0,317-0,352 с. Независимый продолжил отвечать. Списки десяти затронутых объектов совпали с фактическими наблюдениями. SHA-256 отчёта `77ad82826f6d3300754c0e00807782d754648b87141674c5cf7719ff4636eb85`. Этот результат получен на отдельном кандидате. [Журнал M19](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/43547590994/job/132302404422).

На `d119c46` отдельный запуск M23 прошёл 164 проверки и подтвердил наблюдение во время отказа аудита. Хеш канонического отчёта с завершающим LF `007d3a9b044ffb9b21c083a4f04871c13ab51e34a265041496d0025e97bed320`. На той же ревизии сквозной запуск остановился на M12 до подтверждения HTTP-инференса. Каждый runner использовал собственную подписанную оценку. [Журнал M23](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/43547553566/job/132302293286), [отказ M12 и очистка](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/43547553513/job/132302292967).

На `5494118` один кандидат прошёл M02, M03, M06, M07, M08, M09, M16 и M17. Три независимых повторных обучения воспроизвели вероятности кандидата на всех 3 000 строках. После потери исходного SQL восстановление заняло 8,145 с. [Метрики и хеши восьми отчётов](docs/evidence/training-to-recovery-5494118.md).

Один кандидат на `8d1252b` прошёл M02, M03, M07, M08, M09, M16 и M17. M03 проверила доступ и целостность в 431 случае на том же обучении, которое независимо проверила M07. После восстановления все 1 000 прогнозов совпали. [Два прогона от приёмки данных до восстановления](docs/evidence/data-to-recovery-8d1252b.md).

На `d076e1b` в одном чистом checkout прошли M07, M08, M09, M16 и M17. Независимая оценка дала AUPRC 0,913216, после восстановления все 1 000 прогнозов совпали. [Пять отчётов и идентификаторы проверенного кандидата](docs/evidence/candidate-delivery-3d026dc.md#независимая-оценка-вместе-с-m08-m09-m16-и-m17). В отдельном запуске M19 проверен отзыв данных до HTTP 503 на одном экземпляре. Полное наблюдение четырёх экземпляров остаётся открытым. [Отчёт и ограничения M19](docs/operations/asset-graph-troubleshooting.md#что-показал-запуск-на-оценённой-модели).

На `3d026dc` один оценённый кандидат прошёл M08, M09, M16 и M17 из чистого checkout. Зафиксированы 35 сценариев poisoning, 3 000 строк evasion, 800 HTTP-запросов и 1 000 прогнозов после восстановления. [Измерения, ссылки на запуск и хеши четырёх отчётов](docs/evidence/candidate-delivery-3d026dc.md).

14 ноября M16 и M17 вместе прошли на одном обученном кандидате `789d052`. Обработано 800 из 800 запросов, после потери исходной базы ответ восстановлен за 6,140 с. Проверены единые идентификаторы кандидата, оценки, образа, предложения и байтов ONNX. [Совместный запуск и хеши отчётов](docs/evidence/m17-recovery-e9883eb.md#повторение-совместно-с-m16-на-одном-кандидате).

14 ноября T20/M17 прошёл на `e9883eb` в лаборатории local-cpu. После остановки source проверенный HTTP-прогноз выполнен из независимого target за 7,397 с от начала процедуры. Возраст восстановленной точки составил 1,902 с. Все 1 000 эталонных прогнозов совпали. Приёмка исходного предложения к выпуску и общая M18 остаются открытыми. [Отчёт M17](docs/evidence/m17-recovery-e9883eb.md).

14 ноября T19/M16 прошёл на `2cecbb1` в лаборатории local-cpu. 800 запросов, 0 ошибок. После отзыва кандидата стабильная версия ответила за 0,566 с. Откат контрольного подписанного выпуска через SQL занял 8,092 с. [Отчёт M16](docs/evidence/m16-canary-2cecbb1.md).

14 ноября T29/M23 прошёл в профиле local-cpu на `d0313d6`. В одном запуске
проверены 159 случаев, 7 маршрутов, 27 000 наблюдений и восстановление после
отказа аудита. [Отчёт M23](docs/evidence/m23-acceptance-d0313d6.md).

На `52cb957` учебная авария аудита завершилась восстановлением. На одном
обученном кандидате проверены 38 сценариев инвентаризации и 30 000 наблюдений
inference в 30 окнах. После остановки SQL и удаления кластера runner повторно
проверил сохранённые пакеты и привязку к кандидату. Компонентный прогон
security events на этом же commit прошёл 1237 исполнений тестов. Запуски были
раздельными. Для общей приёмки M23 требуется один отчёт на одном runner с
закреплённым предложением выпуска. [Проверка сбоя](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/43527949640)
и [проверка источников](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/43527949667).

T29 на `c57d3f6`: actual audit-outage component 43282778973 success,
26000 observations / 26 fresh green windows, refusal/recovery и post-cleanup
replay подтверждены. Security 43282778885 success, 1100 test executions,
sequence detection 90.39/90.33 s. [Evidence](docs/evidence/m23-outage-c57d3f6-2026-11-12.md).
Это component pass: полный M23, M18/R1, independent M22 и остальные gates открыты.
Следующая запись описывает предыдущий source и сохранённый failure.

T29/M23 на `0a55421`: Security workflow 43279107795 success, 1100 test executions,
новая actual sequence campaign 25 checks, detection 91.18/90.93 s при пороге 120 s.
Соседний outage run 43279107452 failed при возврате ownership; SQL/cluster cleanup
success, healthy ML during audit outage не принят. [Evidence](docs/evidence/m23-sequence-0a55421-2026-11-12.md).
Исправление причины и общая M23 composition продолжаются; R1 не завершён.

M11 на `56f1a19` / 43266471492 принят: 146 критериев (125 controlled + 21 aggregate),
746 preflight executions / 18 batches / 0 skips; primary hashes, source/methods,
HTTP traces и SQL/cluster cleanup отдельно сверены. Job: 29 min 6 s из 30 min.
Controlled/candidate batch owner-return: 25.418521/25.277704 s, включая final reads.
Primary 43266480086 и Security 43266470330: success; M13 43266904494: pass, 514 критериев;
M14 43266911707: pass, 153 критерия, 16153 correct predictions, 134.6 RPS, p95 98.26 ms.
У M13/M14 отдельные candidates/images: это не единый M18. Full M23/M10/M17/R1
и независимый M22 не закрыты. Исторические записи ниже не заменяют текущий source.
[Полное evidence](docs/evidence/serving-profile-56f1a19-2026-11-12.md).

## История предыдущих source revisions

Ниже записано состояние на момент каждого запуска. Тогдашние `pending` не отменяют
приведённую выше свежую приёмку; причины исторических сбоев указаны только там,
где подтверждены доказательствами.

M11 на59bff94 /43259927815 cancelled по подтверждённому GitHub лимиту30min.
С одной probe ConfigMap прошёл прежнюю quota-точку и дошёл до actual blackhole;
gate inconclusive, SQL/cluster cleanup success. Primary43259935227 success:
21aggregate/17controlled/12audit, ownerreturn40.006074s; Security43259909260 success
1063executions/24batches/0skips и25/37/17/46native cases.
Подготовлена группировка прежних22Jobs:21owner transfers ->8, без изменения
30min/600s/180s/120s/60s критериев. Native проверка grouping ещё не выполнена.
Объединённые170tests/0skips pass; пять owner/campaign modules165statements и40branches
покрыты100%. Три bounded reviews без Critical/Important. Setup audit readback
также включён в прежний3s retry budget; исторический early Primary остаётся unexplained.
[Evidence и повтор](docs/evidence/serving-probe-bundle-2026-11-12.md).

T29: подготовлен один immutable probe bundle вместо2/3ConfigMaps,
без повышения count/configmaps=4. Harness с тремя постоянными картами сначала
воспроизвёл отказ, затем прошёл все9режимов; oversized bundle отказан до create.
38tests/0skips в clean checkout и внутренний review без Critical/Important.
M11cf01980 /43255736643 подтвердил quota отказ второго ConfigMap после завершённой
root rotation: requested1/used4/limited4. SQL/cluster cleanup success; native
проверка исправления pending. Primarycf01980 /43255745071 fail до первого native case,
SQL/cluster cleanup success; причина неизвестна, добавлена bounded диагностика.
[Runbook](docs/operations/trust-acceptance.md#probe-bundle-в-прежнем-бюджете-configmap).

Primaryf85140e /43250411996 success:21aggregate/17controlled/12audit checks;
owner-return49.255072s теперь включает final UID/receipt validation, все config
transitions<120s. Source/full reports/SQL+cluster cleanup verified.
Security43250403360 success1062executions/24batches/0skips и25/37/17/46native checks.
Clean81tests/0skips; M11 на этом source fail после root rotation: create:forbidden.
Full M23/M10/R1 не закрыты. Новая finite диагностика различает quota/RBAC/admission,
тип probe resource и разрешённые числовые quota counts; правила доступа не менялись.
[Native correction evidence](docs/evidence/serving-handoff-2026-11-12.md#финальное-измерение-наf85140e).

Primaryff06fa0 /43246227657 success:21aggregate/17controlled/12audit checks,
actual HTTP до admission, controlled ONNX inference и final0service Pods/0worker Jobs.
Source/fingerprint/full report copies и SQL/cluster cleanup verified.
M11 на том же source отказал при root rotation; full_M10=inconclusive,release_ready=false.
[Точное evidence](docs/evidence/serving-handoff-2026-11-12.md#primary-наff06fa0).

M11ff06fa0 /43246221504 fail: после approval/expiry, renewal и rollback дошёл до
planned-authority-root-rotation, затем Rejected в cluster.py:74. Runtime причина
не установлена; SQL/cluster cleanup success. Диагностика теперь сохраняет только
finite Kubernetes operation/category и четыре фиксированные root-rotation stages.
22diagnostic/rotation/acceptance tests pass; новый native run pending.
[Порядок диагностики](docs/operations/trust-acceptance.md#отказ-kubernetes-при-ротации-корня).

T29: исправлено измерение120s owner-return/configuration deadline после final
UID и независимых receipt checks. Отрицательные tests воспроизвели поздний false
success;59affected tests/0skips pass, owned coordinator55statements16branches100%.
Native correction pending. Security43246221510 на предыдущемff06fa0 success:
1057executions/24batches/0skips,25/37/17/46native assertions.
[Evidence и границы](docs/evidence/serving-handoff-2026-11-12.md#полная-граница-времени-возврата).

Primary451c713 /43162487334 pass: actual before-admission HTTP и fresh serving
heartbeat0->1 за39.897243s, mandatory trust+serving registry, controlled context
transition66.003658s,21aggregate checks/12audit checks и owned cleanup подтверждены.
Общий coordinator вернул HTTP за46.584579s с2independent identity receipts.
Security43162487960 success:1047test executions/24batches/0skips,25/37/17/46native
assertions. Это не full M23/M10/R1 и не успех M11, который отказал на expiry ниже.
[Evidence](docs/evidence/serving-handoff-2026-11-12.md#обязательный-serving-profile-на451c713).

M11 на451c713 /43162491549 fail на signed-approval-expiry, до общего timeout.
Reader вернул release_expired_or_future_document при startup второго probe;
SQL/cluster cleanup success. Два отдельных handoff добавили возврат и suspend
между positive и expiry при прежнем90s approval. Подготовлен один owner transfer
для двух отдельных Jobs; shorten выполняется после suspend. Сроки, negative
expiry trace, worker-loss probe, cold отказ и retry сохраняются.53local tests
pass, helper27statements/2branches100%; native correction pending.
[Runbook](docs/operations/trust-acceptance.md#expiry-и-передача-http-владельца).

T29: readback больше не обрывается после32events. Unit test с33подписанными и
подтверждёнными событиями воспроизвёл прежний отказ. Projection теперь ограничена
реальной ёмкостью journal1024records и ответом512KiB; eviction/reset отсутствуют,
signature checks сохранены.59affected tests pass/0skips. Native proof этого
исправления pending; текущие Primary/M11/Security на451c713 проверяют предыдущий код.

T29: startup HTTP перед первой actual admission подключён локально. Реальный
/livez, /ready и predict refusal, тот же Pod UID/pin и новый signed heartbeat
проверяются до parent submit и Kubernetes admission. Registry требует trust и
serving; signed weakened registry отвергается без rekey/migration. Controlled
переход использует существующий suspension/reconfigure/resume. Local205tests
без skips; startup41/41statements+14/14branches, materials125/125+30/30.
Primary451c713 подтвердил bootstrap/mandatory heartbeat и общий coordinator.
Fresh M11 на исправленном expiry, M13/M14 и full M23/R1 ещё обязательны.

M11 наaf12c85 /43158137922 pass:146cases, source bindings, оба primary signer
report hashes и terminal owned cleanup проверены. Это предыдущий profile до
mandatory serving heartbeat. Успех не устанавливает причину старого startup
отказа наd66b12a. [Evidence](docs/evidence/serving-handoff-2026-11-12.md#m11-наaf12c85).

T29: общий owned probe coordinator подготовлен для ordinary/candidate/load/
monitoring/privacy/fault callers. При existing HTTP marker он использует прежний
suspension ticket, возврат владельца и fresh heartbeat<=120s. Проверяет final Pod
UID, pin/permissions и сохранность журнала; failed probe остаётся failure даже
после успешного восстановления. Исходный primary handoff использует тот же путь.
Local153tests pass без skips, coordinator52/52statements и14/14branches.
Bootstrap и mandatory serving heartbeat подключены следующим increment;
Primary451c713 подтвердил общий coordinator и новый startup.

M11 наd66b12a /43155792337 завершился fail после12m51s native campaign, а не
по timeout. Runtime location: scripts/kube_serving_faults.py:31, progress schema
на controlled live-trust-policy-change; оба owned cleanup steps success.
Producer уже умеет печатать finite serving-startup-refused, parser его не понимал.
Этот дефект воспроизведён отдельно: теперь строгое startup refusal не считается
фазой/успехом, а terminal Job failure сохраняет существующую конечную диагностику.
Причина native startup refusal пока неизвестна; повторный M11 наaf12c85 pass,
что не доказывает исправление прежней причины startup.
[Диагностика](docs/operations/trust-acceptance.md#progress-parser-и-startup-refusal).

T29: audit readback подготовлен для существующего HTTP owner: проверяет profile
и Pod UID, читает journal через exec внутри этого Pod. При existing service marker
отдельный serving audit Job запрещён, включая incomplete/suspended state.
Controlled primary поднимает HTTP перед audit outage/restart proof. Наaf12c85
/43158134286 audit.serving_owner.mode=service, Pod UID совпал с before-admission
readback;12audit checks и cleanup pass. Bootstrap перед первой actual promotion
ещё pending, mandatory serving heartbeat остаётся false.

T29/M11: run43150998160 на2e5043c остановлен общим30min timeout после стадии
actual-candidate-policy-change; cleanup source SQL и disposable cluster success.
M11 inconclusive, backup не выполнен. Подготовлено пакетное чтение точного inventory
через один kubectl process вместо отдельных процессов на каждый объект; UID/spec,
Secret/network, live Pod/PV проверки сохранены, кеша между вызовами нет.
Local191tests pass без skips; reader41/41statements и24/24branches. Primary на
реальном API pass, но полное прохождение M11 ещё не подтверждено; budgets прежние.
[Диагностика и воспроизведение](docs/operations/kubernetes-security-state.md#таймаут-кампании-и-пакетное-чтение-inventory).

T29: подготовлена явная смена immutable serving ConfigMap через suspension ticket,
проверку отсутствия HTTP/worker, UID/resourceVersion preconditions и сохранённый
intent. Прерванная операция не допускает resume по старому ticket. Primary campaign
соединена с реальным переходом policy mismatch ->503/no worker -> исходная config
и ONNX, независимым heartbeat/receipt и проверкой конечного Pod UID.
Наd66b12a /43155788888 оба actual HTTP перехода pass:54.987612s и56.628996s,
новые CM/Pod UID, прежний Deployment, retained outbox и новый signed identity
receipt после восстановления. ONNX max error7.583384781240099e-08, cleanup0Pods/0Jobs,
SQL/cluster teardown success. Local coordinator139/139statements,46/46branches.
[Evidence](docs/evidence/serving-handoff-2026-11-12.md#проверенная-смена-конфигурации-наd66b12a).

T29 observer recovery на80dea70 /43149916553 принят: оба CI jobs success,
950Linux test executions без skips,25/37/17/46native assertions.
Принудительная конкуренция за lock: receipt через1.123634229s после unlock,
max commit delivery31.000750327s, period31.178s, signed gap90.204897724s;
owned child/collector/SQL cleanup подтверждён.
[Evidence](docs/evidence/trust-observer-recovery-2026-11-12.md).
M11 ad53e3e остаётся failure; добавлена unit-проверенная диагностика source
location, её следующий hosted результат pending. Полный M23/R1 не принят.

Предыдущий T29 ad53e3e: primary43146216798 success20checks, handoff63.797179s,
heartbeat10->12 и2independent receipts; owned cleanup pass.
[Evidence](docs/evidence/serving-handoff-2026-11-12.md). Security43146211890:
contracts success, native failure с подтверждённым journal_busy. Подготовлен
ограниченный повтор только этого отказа, с подтверждением завершения child и
проверкой остатка30s cycle. Local54tests/3Linux skips pass; последующий hosted
fault/recovery принят на80dea70 выше. [Runbook](docs/operations/periodic-trust-observer.md).
M1143146213251 failure после actual-candidate-policy-change; точная причина
скрыта общим обработчиком, SQL/cluster cleanup pass. Прежняя точка отказа expiry
пройдена. Mandatory serving heartbeat, полный M23/R1 остаются открытыми.

T29 serving handoff на39e0159 /43143770511 прошёл:53.747003s, heartbeat9->11,
2independent receipts, настоящий ONNX и cleanup. [Evidence](docs/evidence/serving-handoff-2026-11-12.md).
M11 того же source43143774536 failed:90s approval истекло до expiry reader;
никакой M11/R1 приёмки этого source нет. Security native pass25/37/15/46,
contracts failed на устаревшей load-fixture. Коррекции fixture и повторной
preflight validation проверяются отдельно. Mandatory serving heartbeat ещё не включён.

M11 на5486596 /43132977638 прошёл146cases,701Linux executions/0skips,
обе caller rotations observer11.688843s/10.732460s и SQL/cluster cleanup.
Первичные traces/метрики и3report hashes сверены повторно. Controlled backup
36cases pass, full_M17=inconclusive. Security43132975200success856Linux/0skips.
[Evidence](docs/evidence/m11-observer-callers-2026-11-12.md).
Предыдущий aa276b2 HTTP response-contract fail и прежний45s observer timeout
причинно не исправлены: новый pass не закрывает нестабильность. Actual candidate
не получил production admission. R1/M18/M23 остаются открытыми.

CP4/T29 observer root rotation наe7ec709 прошла hosted run43125706293:
10cases,9.8959s,heartbeat14->15, сохранный outbox, независимый receipt,
отказ старого корня и проверка нового, idempotent retry, SQL/cluster cleanup.
[Evidence и ограничения](docs/evidence/observer-rotation-2026-11-12.md).
Первый Security43125649611failed: coverage operator и periodic observer recovery45s.
Followup4f726f5/43127559794success:842Linux test executions0skips и25/37/15/46native
cases; отдельные95% coverage gates выполнены. Runtime fingerprint совпал сe7ec709.
Clean checkout133tests/1Windows skip. Причина прежнего таймаута не объяснена;
повторный pass не закрывает эту нестабильность. R1/M18/M23 не завершены.

CP4/T29 persistent HTTP Deployment проверен на88e7c0a:
[Kubernetes43119250736](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/43119250736)
success19promotion+12audit+4/4/10/4HTTP checks. Один процесс до/во время выбора,
UID/resourceVersion-bound scale0/confirmed cleanup/scale1 после выбора; отзыв
отказывает в том же активном Pod. Замена28.737285s, heartbeat2->3, retained outbox,
ONNX error7.583384781240099e-08, независимый receipt нового identity.denied.
Service/worker/SQL/cluster cleanup verified. Security43119182873success774Linux0skips;
clean153tests/1Windows skip. [Evidence](docs/evidence/persistent-http-2026-11-12.md),
[runbook](docs/operations/kubernetes-security-state.md#постоянный-http-deployment).
Обязательный serving heartbeat во всех caller paths ещё не включён;
actual candidate отказан без assurance. Full M10/M23/R1 остаются открыты.

CP4/T29 d86d3de ordinary HTTP composition проверена:
[Kubernetes43113676523](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/43113676523)
success18promotion+12audit и13/22/14HTTP checks до допуска/после выбора/после отзыва.
ONNX error7.583384781240099e-08, одно новое identity.denied с независимым receipt,
owned CLI/worker/SQL/cluster cleanup verified. Security43113651515success763Linux0skips,
clean128tests/1Windows skip. [Evidence](docs/evidence/kubernetes-audit-2026-11-12.md).
Actual candidate отказан без assurance; continuous_lifecycle=false.
Обязательный serving heartbeat, rotation, fresh M13/M14 и полный R1 остаются открытыми.

CP4/T29 6f04191 serving role/storage приняты в scoped hosted proof:
Kubernetes43111654007success14+12assertions, security43111626192success762Linux0skips.
Fresh127tests/1Windows skip, owned cleanup verified.
[Evidence](docs/evidence/kubernetes-audit-2026-11-12.md).
Следующий code increment соединяет ordinary HTTP до/после approval и revocation
с независимым collector readback; новый native результат pending.
Непрерывный lifecycle, обязательный serving heartbeat, rotation и полный R1 открыты.

CP4/T29 serving role/config increment: отдельные signing/TLS credentials, четвёртый
PVC с проверкой namespace+claim, bounded quotas и обязательный identity config
для ordinary serving Jobs реализованы. Local127tests-Werror pass/1Linux-only skip;
hosted proof нового состояния pending. Непрерывный HTTP lifecycle, обязательный
serving heartbeat, observer rotation и fresh M13/M14 остаются открытыми.
[План и границы](tasks/audited-serving-integration-plan.md),
[ранбук](docs/operations/kubernetes-security-state.md).

CP4/T29 2026-11-12: campaign authority preparation00b7c39 проверена:
[evidence](docs/evidence/kubernetes-audit-2026-11-12.md), Kubernetes43107249594
success13+10assertions, security43107221066success753Linux0skips+25+37+15+46native.
Clean77/0. Existing pinned trust key и audit создают согласованную подготовку до
actual refusal; serving identity/config/rotation и свежие M13/M14 остаются открытыми.

CP4/T29 2026-11-12: [Kubernetes audit integration](docs/evidence/kubernetes-audit-2026-11-12.md)
на4aeece4 /43102906649 success:13promotion+10audit assertions, actual refusal,
outage без изменения combined SQL snapshot, original-event recovery, collector/
observer Pod replacement, private permissions и owned cleanup. Clean71/0skips.
Это scoped result, не R1. Общий security CI43102811593 FAILED на observer deadline
после691Linux tests/0skips и25+37native passes; причина открыта, диагностика4156d41.
Повтор4156d41 /43104110909 success692Linux/0skips и25+37+15+46native assertions
с тем же runtime fingerprint; причина прежнего таймаута всё ещё не установлена.
Оставшиеся M23/M13/M14 и все M18 dependencies сохраняются.

CP4/T29 2026-11-12: [TLS transport принят](docs/evidence/audit-tls-2026-11-12.md),
ae7b687 /43095023099success,624Linux executions/0skips; TLS/server coverage100%,
delivery/outbox>=95% отдельно. Подготовлены operator bootstrap, отдельные audit
PV/Secrets и обязательный schema2 Kubernetes promoter. Их native проверка ещё
не подтверждена; [план интеграции](tasks/audited-kubernetes-promotion-plan.md)
сохраняет все оставшиеся M23/M13/M14 и R1 criteria.

CP4/T29 2026-11-11: **постоянный trust observer проверен**, qualification `25371bf` /43087532653 success. [Evidence](docs/evidence/periodic-trust-observer-2026-11-11.md):593Linux tests/0skips,15native assertions, period30.022s, commit->receipt29.775085516s, stopped-source notice90.930804055s. Source loss не маскируется heartbeat, collector recovery/restart сохраняют исходные события/counter, owned cleanup verified. Clean83tests/3Linux skips; branches65/66 и21/22. Первый TypeError в harness сохранён и исправлен regression test. Далее mandatory deployment: schema2 promoter/Kubernetes adapter, защищённый транспорт, worker isolation, actual sequence gap/healthy ML dashboard outage/full M23/fresh M13M14. Это не полный R1; остальные CP3-CP5 gates обязательны.

CP4/T29 2026-11-11: **producer heartbeat связан с durable state и serving lifecycle**, runtime `c313a86`, qualification `8b04684` /43083688017 success571 Linux tests/0skips. [Evidence](docs/evidence/producer-heartbeat-2026-11-11.md):46 native assertions, реальный период30.096s, signed gap после остановки90.412271147s, fresh audit отказан; counter/restart/head/cleanup проверены. Четыре модуля>=95% branch coverage. Clean checkout: c313a86 - 201 tests / 6 Linux skips; 8b04684 - 74 tests / 4 Linux skips; CLI regression43082185574success. [Ранбук](docs/operations/producer-heartbeat.md) описывает schema2, отказ v1 без reset и границы readback. Исходный failed qualification сохранён; точная причина первого отказа не доказана. Mandatory deployment/periodic trust observer, sequence campaign/healthy ML dashboard outage, fresh M13/M14, полный M23 и R1 открыты.

CP4/T29 2026-11-11: **identity.denied связан с настоящими HTTP auth decisions**, `b12ae89` /43078796931 success551 Linux test executions/0skips. [Evidence](docs/evidence/identity-security-events-2026-11-11.md):38 native assertions,6signed events/receipts, outage503, startup refusal, original-event replay и3server cleanup. Два runtime модуля148statements/40branches100%; clean checkout159tests/3Linux skips. /43078796872success54unit+37inventory+45promotion regressions. [Ранбук](docs/operations/identity-security-events.md) сохраняет диагностику двух failed qualification runs и исправление Uvicorn startup exit. Profile пока optional, один owned child без очереди; mandatory deployment/heartbeat, fresh M13/M14, полный M23 и R1 остаются открытыми.

CP4/T29 2026-11-11: **inventory.mismatch связан с typed source decisions**, `78871de` /43072217340 success392 Linux-теста/0skips. [Evidence](docs/evidence/inventory-security-events-2026-11-11.md): /43072235491 success54unit+37 inventory assertions+45 прежних promotion cases. Настоящий trained candidate читается из SQL; два expected-build disagreements и четыре controlled graph fixtures доставили6signed events. Outage/retry/role/pin/privacy/cleanup проверены, clean99/0, три модуля275statements/108branches100%. [Ранбук](docs/operations/inventory-security-events.md). Полный M19, identity source, scheduler/heartbeat/deployment, M23 и R1 остаются открытыми.

CP4/T29 2026-11-11: **trust.revoked связан с подтверждённой SQL history**, `0e59a92` /43069121670 success. [Evidence](docs/evidence/trust-security-events-2026-11-11.md): 301 Linux-тест без пропусков, 37 native observer assertions и 25 promotion checks; новая логика143/144 statements,57/58 branches. Проверены commit до запуска observer, outage/restart, stable replay пяти событий, dual-signed root rotation, policy change, gap denial, read-only SQL права и cleanup. Clean checkout с новой locked .venv:52 tests/0skips с-Werror. [Ранбук](docs/operations/trust-security-events.md). Observer пока явный, bounded64версии; scheduler/heartbeat/deployment, остальные источники и полный M23/R1 остаются открытыми.

CP4/T29 2026-11-11: **promotion.denied связан с durable outbox**, `b984304` /43064414379 success287Linux tests/0skips+25native cases; [evidence](docs/evidence/promotion-audit-2026-11-11.md). Четыре реальных отказа, offline enqueue, pending flush до нового challenge, signed delivery, SQL rollback/retry/cleanup. /43064414458success54unit+45native: два события отказа настоящего candidate доставлены из parent/CLI. Clean88/0 с новой .venv и-Werror; admission79/12 100%. Audit config schema2 требует outbox, основной promoter config schema2 неизменен. Остальные источники/heartbeat/deployment/full M23/R1 открыты.

CP4/T29 2026-11-11: **audit admission обязателен на SQL promotion boundary**, runtime `1cd2466` /43061060230 success282Linux tests/0skips и14native cases. [Evidence](docs/evidence/promotion-audit-2026-11-11.md): подписанный fresh challenge, запрет cached health, реальный rollback при collector outage после SQL statement, idempotent recovery и owned cleanup. Новая логика72statements/8branches100%; clean `d803b1c`:74tests/0skips с `-W error`. Promotion config schema2; старый unaudited promoter не допускается. Это bounded freshness, не distributed commit. Remaining sources/producer heartbeat/deployed profile/healthy-dashboard outage и полный M23/R1 открыты.

CP4/T29 2026-11-11: **intake/controller источники подключены к durable producer outbox**, `a205646` /43057291164 success213Linux tests/0skips. [Evidence](docs/evidence/security-event-sources-2026-11-11.md): real source decision -> persistent enqueue -> bounded HTTP -> signed receipt; actual collector outage/restart и unknown-result retry без дубля, file faults/role pins/cleanup. Clean Windows72tests/17Linux skips, новая locked `.venv`. Optional controller audit config, остальные adapters/producer heartbeat/promotion gate/full M23/R1 остаются открытыми; worker executor в новом native harness synthetic, не Kubernetes-isolation proof. [ADR0059](docs/decisions/0059-security-event-producer-outbox.md), [ранбук](docs/operations/security-events.md).

CP4/T29 2026-11-07: **настоящий collector связан с HTTP и scheduler**, runtime `1a234fe`, [CI42351757662/evidence](docs/evidence/security-event-collector-2026-11-07.md) success104Linux tests/0skips. Реальный heartbeat90.691677257s, max HTTP delivery0.018888678s; restart сохраняет receipt/notice, owned PID/port закрыты. Local incident routes, не внешняя SIEM. Clean Windows fb8a5e1:104tests/22skips без warnings после исправления async fixture cleanup. Actual adapters, sequence elapsed campaign, promotion outage и M23/R1 открыты. [Ранбук](docs/operations/security-events.md).

CP4/T29 2026-11-07: **durable heartbeat/gap state проверен как компонент**, `d7ccb42` /42349487413 success. [Evidence](docs/evidence/security-event-health-2026-11-07.md):84Linux tests/0skips, health134statements54branches100%, ledger138/139statements35/36branches, store143/144statements36/36branches. Clean Windows84tests/18POSIX skips с новой `.venv`. Journal v3 сохраняет исходный heartbeat admission и outage generations; retry/restart не очищают пропуски. Детекция90s оставляет30s до120s hard deadline. Store.poll атомарно сохраняет clock/episodes; periodic scheduler/HTTP/маршрутизация и actual60/120s измерение ещё открыты. [Решение](docs/decisions/0058-security-event-contract.md), [ранбук](docs/operations/security-events.md). M23/R1 не приняты.

CP4/T29 2026-11-07: **постоянный журнал проверен как компонент**, `d17434b` /42347317046 success. [Evidence](docs/evidence/security-event-journal-2026-11-07.md):70Linux tests/0skips, ledger106/107statements31/32branches, store139/140statements36/36branches; каждый>=95%. Проверены abrupt child exits внутри Store до/после rename, recovery, exact retry, receipt/sequence conflicts, полный журнал и file I/O faults. Чистый Windows checkout с новой `.venv`:70tests/17POSIX skips. Первый `b6d0365` CI failed только по store branch coverage, история сохранена. [Решение](docs/decisions/0058-security-event-contract.md), [ранбук](docs/operations/security-events.md). Реальная доставка, telemetry scheduler, source adapters, promotion outage и полная M23/R1 остаются открытыми.

CP4/T29 2026-11-07: **контракт событий безопасности проверен, M23 не принят**, runtime `c2f7bf9`. Семь типов событий, отдельные полномочия producers, подписанный registry с внешним pin, разделение event/heartbeat/receipt и строгие ограничения полей. [Linux CI 42345739729 и evidence](docs/evidence/security-event-contract-2026-11-07.md): 21 новый +25 смежных тестов без пропусков; два новых модуля: 206 statements и 74 branches, 100% каждого. Чистый Windows checkout с новой `.venv`: 46 тестов, 3 POSIX skips. Далее постоянный collector с дедупликацией и crash recovery, gap/heartbeat detection, фактическая доставка, source adapters и запрет новой promotion при потере audit. [ADR и порядок работы](docs/decisions/0058-security-event-contract.md), [ранбук](docs/operations/security-events.md). T29/M23 и общий R1 остаются открытыми.

CP4/T18 2026-11-07: **операторская панель и fresh M13/M15 приняты в synthetic CPU lab профиле**, runtime `6fa4d96`. M15 /42343109962:188criteria,12000actualobservations,3receipts(max0.374568635s). M13 /42343123664:512criteria,9staticdashboard privacyrequests,69metricseries. Contracts /42343109982:350Linuxexecutions с повторами/0skips; clean Windows checkout37/0, dashboard+probe55statements/26branches100%, real-browser controlled UI проверен. Source/policy/methods, SQL/cluster cleanup и post-cleanup replay сверены. T18 завершён; далее неделя11/T29/M23. Общий M18/R1, actual M10/M19, independent M22 0/2, image findings, M16/M17 и R1-B08 остаются открытыми. [Evidence](docs/evidence/monitoring-dashboard-2026-11-07.md).

CP4/T18 2026-11-07: **[M15 общая acceptance](docs/evidence/m15-monitoring-acceptance-2026-11-07.md) pass**, `bd90286` /42339902029 success. 167 criteria (160 contracts + 7 aggregate), 12000 observations, 10 clean + 2 shift windows, 200 delayed positive labels, 3 signed receipts, max delivery0.437768848s. Feedback10claims/1row,15SQLdenials, retry/protectedtables/promotion unchanged. Source/policy/exact method IDs, SQL/cluster cleanup и offline primary replay сверены; новая gate logic183/24 100%, clean Windows checkout8tests/0skips. T18 ещё требует визуальную dashboard; M23 security-event delivery и остальные CP4/CP5 gates остаются обязательными. Полный M18/R1 не принят, independent M22 0/2.

CP4/T18 2026-11-07: [fresh M13 с monitoring/feedback](docs/evidence/m13-monitoring-feedback-2026-11-07.md) **pass**, `582b34c` /42337722963 success. 491 criteria (483 contracts + 8 aggregate), 1253 Linux method executions с повторами / 0 skips; gate 161 statements / 24 branches 100%. Actual monitoring 1014 observations, feedback 3 successful + 8 rejected CLI commands, quarantine 1 claim / 1 row, 15 SQL denials, 5 closed service windows/leak controls/retained packets. Source/policy/exact method IDs, SQL/cluster cleanup и offline ingress replay сверены. Clean Windows checkout 41 tests / 0 skips. M15 contracts42337722781 и native42337722795 success на отдельном candidate; full M15/M18/R1 не приняты. Далее общая M15 acceptance, остальные CP4/CP5; independent M22 0/2, M10/M19 и release blockers остаются открытыми.

CP4/T18 2026-11-07: [privacy monitoring API](docs/evidence/monitoring-privacy-2026-11-07.md) **controlled component pass**, `d8cb286` /42334890962 success:49Linux tests/0skips,137/137statements61/62branches; fresh Windows checkout49/0. Реальный loopback HTTP/scheduler/подписи,1000observations,labels/retry,auth/quota,canary capture,audit40events. Predictor и lineage fixture; actual-candidate fresh M13 и feedback CLI privacy ещё открыты, full R1 не принят.

CP4/T18 2026-11-07: **[M14 с включённым monitoring](docs/evidence/m14-monitored-load-cab2cad.md) pass**, `cab2cad` /42331530833 success, 153 cases (146 contracts + 7 aggregate). 12958/12958 correct,107.983333 RPS,p95=128.355589ms,p99=139.386008ms,0 normal errors/429. Monitoring14082observations/14windows/26signedreceipts; overload/recovery, shutdown, SQL/cluster cleanup и post-cleanup primary verification подтверждены. Убран повторный JSON-разбор audit segments при close без увеличения timeout и ослабления digest/readback. M15 regression42331530755+42331530771 success; это отдельный candidate, не общий M18. Чистый Windows checkout138tests/39POSIXskips. Full M15/R1 открыты: fresh M13 с monitoring, общая acceptance и остальные gates; independent M22 0/2, historical R1-B08 не закрыт одним pass.

CP4/T18 2026-11-07: [cold restart monitoring](docs/evidence/monitoring-restart-2026-11-07.md) **component pass**, `361b7dd`. Durable one-use epoch registry запрещает reuse, новый epoch сообщает history unavailable и signed telemetry_gap; восстановление прежних окон/labels не заявляется. Contracts42327687983:142+77+52 Linux tests/0skips,17modules1438/1442statements468/470branches,каждый>=95%; actual SIGKILL/restart/replay отказ и PID/port cleanup проверены. Native42327687810 success:12000 observations,10clean+2shift,3receipts(max0.471294143s),quarantine15denials,owned cleanup и post-cleanup reconciliation. Первый4efc28a отказ exit3 вместо1 исправлен без ослабления проверки. [Ранбук](docs/operations/monitoring-restart.md). Full M15/R1 открыты: fresh M13/M14 с monitoring и общая acceptance; M22independent0/2.

CP4/T18 2026-11-07: [feedback quarantine](docs/evidence/feedback-quarantine-2026-11-07.md) **component pass**, `9162a2f` /42325145874 success. Actual HTTP IDs -> CLI -> source SQL quarantine:10 claims/1 row, exact retry, curator readback,15 SQL permission denials. Остальные source tables и cluster promotion snapshot не изменились. Повторный monitoring:12000 observations,10 clean+2 shift windows,3 receipts,max0.398394584s; owned cleanup и post-cleanup primary reconciliation success. Contracts42325145891:129+77+52 Linux tests/0skips,16modules1298/1300statements430/432branches,каждый>=95%. [Ранбук](docs/operations/feedback-quarantine.md). Полные M15/R1 открыты: durable restart/recovery, fresh M13/M14 и общая приёмка; M22 independent0/2. Ниже - история прежних commits.

CP4/T18 2026-11-07: [actual-candidate monitoring](docs/evidence/monitoring-native-2026-11-07.md) **component pass**, `acb5b18` /42322768934 success. Реальный ONNX/HTTP:12000 observations,10 clean windows,2 shift windows,3 signed receipts,max delivery0.368848423s. Signed delayed labels/retry, worker/SQL/cluster cleanup и post-cleanup primary reconciliation подтверждены. Contract CI42322768944:113+77+52 Linux tests/0 skips,14 modules1122/1124 statements,384/386 branches, каждый >=95%. Первый native run2249f35 failed, cleanup прошёл; пропущенный private audit directory исправлен с regression test. Full M15/R1 остаются открытыми: feedback quarantine, durable restart, fresh M13/M14, общая приёмка; независимые M22 по-прежнему0/2. Ниже - результаты прежних commits.

CP4/T18 2026-11-07: [validation reference builder](docs/evidence/monitoring-runtime-2026-11-07.md#builder-от-подписанной-validation-выборки) **component pass**, `68df79a` /42319304865 success:94 monitoring +77 HTTP +52 material regression tests/0 skips. Девять modules770 statements/270 branches100%. Signed package/split и worker-response bindings, достаточность выборки и разделение signer проверены. Native actual-candidate composition, durable restart и full M15/R1 остаются открытыми.

CP4/T18 2026-11-07: [HTTP collector, scheduler и signed config/CLI](docs/evidence/monitoring-runtime-2026-11-07.md) **component pass**, `82fda36` /42318170530 success:85 monitoring/config/CLI +77 смежных Linux tests,0 skips,734 statements/260 branches100%. Real loopback CLI receipt и закрытие PID/порта подтверждены. Предыдущая HTTP-связка `6c0b505` /42317454624 также success, чистый Windows checkout76/0. Signed reference bootstrap, bounded retention, operator JSON и shutdown negatives реализованы; candidate reference builder, durable restart, full M15 и общий R1 остаются открытыми. Записи ниже относятся к прежним commits.

CP4/T18 2026-11-07: [monitoring contracts](docs/evidence/monitoring-contracts-2026-11-07.md) **component pass**, `7969d32` / 42312591898 success. Frozen-reference PSI, bounded immutable-context aggregation и signed delayed-label join: 32 Linux tests/0 skips, 276 statements/112 branches100%, чистый Windows checkout32/0. Storage regression исправлен отдельно на `52c79bb` / 42310400834, cleanup success. Actual HTTP collector, scheduler/delivery, dashboard/retention и full M15 остаются открытыми; M18/R1 не приняты.

CP4/T17 2026-11-07 МСК: **[M14 fresh load acceptance](docs/evidence/m14-load-acceptance-bbff69e.md) pass**, `bbff69e` / 42297023903 success. 143 cases (137 contracts + 6 aggregate), 15672/15672 correct, 130.6 RPS, p95=103.052346 ms, p99=117.668110 ms, 0 normal errors/429; overload/recovery и cleanup подтверждены. Source/policy/methods/primary bindings сверены. T17 lab profile принят; далее T18/M15. Исторический shutdown failure остаётся reliability debt R1-B08, не объявлен исправленным. M10/M19, independent M22 0/2, image findings, оставшиеся CP4/CP5 и общий M18/R1 открыты. Записи ниже - история конкретных commits.

CP3/T16 2026-11-06: **[M13 synthetic serving acceptance](docs/evidence/m13-privacy-acceptance-2026-11-06.md) pass**, `b03a5d9` / 42248499786 success. 438 cases (430 contracts + 8 aggregate criteria), 1116 Linux method executions с повторами / 0 skips; новая gate logic 144 statements / 22 branches 100%. Primary source/policy/methods и cleanup сверены; clean Windows subset85/0. T16 принят в этом профиле. Далее неделя10/T17/M14; M10/M19, independent M22 0/2, image findings, CP4/CP5 и весь R1 остаются открытыми. Более ранние записи ниже описывают состояние на соответствующих commits.

CP3/T16 2026-11-06: [закрытые service-log windows](docs/evidence/kubernetes-service-privacy-2026-11-06.md) **component pass**, `0d5ad83` / 42240476139 success. Четыре окна storage/trust для actual и controlled CLI, четыре positive leak controls, private packets перечитаны после cleanup; 244 Linux methods / 0 skips, новые modules 100%. Чистый Windows checkout с новой venv: 244 methods / 18 POSIX skips. Source SQL/cluster cleanup verified. Далее fresh M13 composition/acceptance; полный M13/R1, independent M22 0/2 и image findings остаются открытыми.

CP3/T16 2026-11-06: [CI regression fixes](docs/evidence/ci-regression-2026-11-06.md). Storage `b60eb93` / 42233932160 success: M03 431 cases, M07 97, actual-candidate HTTP 85, source SQL cleanup verified; 1041 Linux method executions / 0 skips, 69 clean Windows tests. Tracking `0334ecf` / 42227844457 success, M06 18 cases. Исправлены lock pyasn1, legacy qualification и отказ backup для authority; image findings, полный M13/M18/R1 остаются открытыми. Результаты разных commits не являются одной R1 acceptance.

CP3/T16 2026-11-06: [ordinary CLI privacy](docs/evidence/kubernetes-cli-privacy-2026-11-06.md) **component pass**, `36cd71d` / 42225259346 success. 22 CLI checks + 28 actual-candidate checks, 222 Linux executions / 0 skips, 175 clean Windows tests. Три CLI modules проходят 95% statements/branches отдельно; closed audit, parent recheck и owned cleanup подтверждены. Full M13 остаётся inconclusive: service-output inventory/closed windows, controlled/actual composition и общий gate. M22 independent 0/2, image findings и M18/R1 открыты.

CP3/T14 2026-11-06: [свежая M11 acceptance](docs/evidence/m11-trust-acceptance-2026-11-06.md) **pass**, `21317fd` / 42202109996 success. 141 cases (120 controlled + 21 aggregate), 656 Linux method executions / 0 skips, новые M11 modules 346 statements / 74 branches 100%. Actual outage 59.871216281 s, отдельные model/key/root denials, clock/cache/replay/expiry/rollback и три live signer transitions проверены на текущем source; primary hashes и cleanup сверены. Clean Windows checkout: 26 methods / 0 skips. Actual production отказан без assurance, controlled approval не заменяет M22. Следующий обязательный шаг - M13 Kubernetes channels/audit; T13/M10, independent M22 0/2, image findings, CP4/CP5 и общий M18/R1 остаются открытыми.

CP3/T14 2026-11-06: [live release signer rotation](docs/evidence/release-signer-live-2026-11-06.md), `94f56a3` / 42198344418 success. Настоящие SQL trust, HTTP и ONNX worker; publisher/assessor/approver, 68 native cases, первый 503 за 0.532/0.536/0.537 s, явная новая activation, старые экземпляры fenced, golden error 7.5834e-08. Missing M22 отказан без записи. Все шесть workers и оба SQL targets удалены, source неизменен, source SQL остановлен. Повторены 37 rotation + 36 recovery cases; 56 Linux tests и clean Windows tests. Полный M11/M18/R1 не принят: controlled assurance не является actual approval. Далее общая candidate-bound приёмка; independent M22 0/2, image findings и CP4/CP5 остаются открытыми.

CP3/T14 2026-11-06: [release signer SQL history + full restore](docs/evidence/release-signer-history-2026-11-06.md), `a501ac5` / [42194888914](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/42194888914) success. Три роли, 37 native rotation cases, сохранение старых policy/events, concurrency/retry/SQL guards/права; migration 1 неизменна, явная migration 2. Полный restore: 36 cases, 1 000 golden rows/error 0.0, до golden 6.047658 s, cleanup verified. 46 Linux tests, protocol/store/recovery 152 statements / 48 branches 100%; clean Windows checkout повторил 46 tests. Предыдущий 42191314037 **failed** на clock-type bug до SQL, при этом existing serving прошёл (631 Linux methods, 980 actual assertions с повторами, cleanup success). Это component evidence, не full M11/M17/R1. Далее live release-signer transition и общий M11; M22 independent 0/2, image findings и CP4/CP5 остаются открытыми.

CP3/T14 2026-11-06: [live root rotation на actual candidate](docs/evidence/candidate-root-rotation-2026-11-06.md), `45c6bf8` / [42183215170](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/42183215170) success. Первый полный HTTP 503 за 4.358405479 s; явный новый Engine восстановил прежние model/subject и подписанный permit, golden error 0.0. Primary 7 -> 8, peer 1 -> 2, histories/revocations сохранены, retry и model/promotion snapshot неизменны. 586 Linux method executions / 0 skips, live-root 197 statements / 70 branches 100%, 977 actual assertions с повторами; source/report/cleanup сверены. Fresh Windows clone с отдельной установкой 64 packages: 77 tests pass. Предыдущий run отменён по лимиту, не принят. Следующий обязательный T14 пункт - release-signing key rotation и общая candidate-bound приёмка. Полные M11/M18/R1, M22 independent 0/2, image findings и остальные blockers остаются открытыми.

CP3/T14 2026-10-30 МСК: [плановая ротация online trust root](docs/evidence/authority-root-rotation-2026-10-30.md), `d18c361` / [40959762631](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40959762631) success. Две подписи, explicit public pins, additive migration 2 при неизменной migration 1; переход 2 -> 3 сохраняет policy/revocations/history и model/promotion snapshot. Четыре точных отказа, unchanged retry, 14 old-config cold и 22 new-config serving checks; golden error 7.583384781240099e-08. 502 Linux method executions / 0 skips, четыре модуля 326 statements / 108 branches 100%; audit canary 6/6, rollback и 900 actual assertions с повторами прошли. Source/reports/cleanup сверены; fresh Windows clone воспроизвёл 43 tests. Это controlled authority-root qualification, не полный M11/R1. Далее live root-change HTTP trace, release-signing key rotation и общая candidate-bound приёмка. M22 independent 0/2, system-image findings, Windows ACL/reparse и missing primary audit report сохраняются.

CP3/T14 2026-10-30 МСК: [разрешённый whole-bundle rollback](docs/evidence/bundle-rollback-2026-10-29.md), `f2f102c` / [40952320387](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40952320387) success. Две разные контрольные ONNX-модели: A -> B -> A, sequence 1 -> 2 -> 3, исходные subject/proposal/model восстановлены без перепаковки. Три точных history refusals и retry сохраняют полный snapshot; revoked target повторно не допускается. 459 Linux method executions / 0 skips, пять модулей 381 statements / 134 branches 100%, по 22 serving checks на A/B/A. Actual regression 834 typed assertions с повторами, source/report/cleanup verified. Actual production по-прежнему отказан без assurance. Полные T14/M11/M16/M18/R1 открыты; далее root/key rotation и обязательные operations/общая приёмка. M22 independent 0/2, system-image findings и missing primary audit report сохраняются.

CP3/T14 2026-10-29: [U03 в Linux scope исправлен и проверен](docs/evidence/artifact-files-2026-10-29.md), `6c65a83` / [40945576220](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40945576220) success. Descriptor-based read/write, regular-file and metadata checks, parent-bound replace/cleanup; 379 Linux methods, 0 skips, contracts 146 statements / 50 branches 100%. Actual serving: 849 typed assertions с повторами; model/key 503 за 4.181707631 / 4.383692924 s, full snapshot/source/cleanup verified. Данные в data.lock неизменны. Windows ACL/reparse, основной внешний report и M22 independent 0/2 остаются открытыми. T14/M11/M18/R1 не закрыты; далее обязательные rotation/authorized rollback и operations gates.

Audit integration 2026-10-29: [U01 POSIX signing files / U02 optimized SQL probe](docs/evidence/unsafe-api-fixes-2026-10-29.md), `9362c04`, serving [40940461445](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40940461445) и tracking [40940542906](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40940542906) success. Linux canary 6/6, key helper 47 statements/14 branches и SQL 33/12 полностью покрыты; serving 357 Linux methods / 903 actual assertions с повторами, оба terminal revoke/final cold, full snapshot/cleanup verified. Tracking 70 native cases, включая 16 SQL/TLS; M06 18 cases, три baseline плюс три mutation trainings, 3000 golden rows, repeat difference 0.0. Data.lock обновлён с новым helper pin при неизменных source bytes; прежний stale-lock failure сохранён. U03/Windows ACL, основной внешний report и M22 independent 0/2 остаются открытыми. Полные M11/M18/R1 не приняты; далее scoped U03 и остальные обязательные trust lifecycle/operations gates.

CP3/T14 2026-10-29: [независимые actual model/key revocations](docs/evidence/independent-authorities-2026-10-29.md), `bfe295b` / [40936376995](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40936376995) success. Один candidate/permit, разные CA/PVC/history; model/key first 503 4.686277214 / 5.688685663 s, exact final cold causes/no-worker, peer history и полный CAS/promotion snapshot unchanged. 328 Linux method executions; 837 actual typed assertions с повторами; source/report/cleanup проверены. Полные M11/CP3/R1 открыты, production release отказан без assurance. Далее rotation/authorized rollback и обязательные audit fixes; U01/U02 проходят отдельную проверку, U03/Windows ACL остаются открытыми.

CP3/T14 2026-10-29: [actual signed trust replay](docs/evidence/candidate-trust-replay-2026-10-29.md), `dba0f75` / [40922974146](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40922974146) success. Настоящий подписанный v5 ещё valid 3361.69 s, но после online v7 точно отказан по trust_version_replay. Пять HTTP 503, cache/current cleared, no-late-ML и новый working Engine; golden error 0.0. 277 Linux methods, replay/harness 118 statements / 24 branches, 100%; policy Job 131 typed assertion, actual группа 757 с повторами. Source/report/full snapshot/cleanup сверены. Полные M11/CP3/R1 открыты; далее независимые actual model/key authority states, rotation/rollback. Actual production по-прежнему отказан без assurance.

CP3/T14 2026-10-29: [actual-candidate clock/cache](docs/evidence/candidate-clock-cache-2026-10-29.md), `2b11bf5` / [40916783930](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40916783930) success. Пять injected Reader faults, exact causes, 25 HTTP 503 observations, cache/Reader cleared, no late worker predictions и same-candidate recovery. 264 Linux method executions; новая probe 81 statements / 10 branches, 100%. Базовый actual Job 185 typed assertions, вся actual группа 653 с повторами; golden error 0.0. Полный snapshot одинаков до/после base и четырёх trust faults, source/report/cleanup проверены. Реальные OS/SQL clocks не менялись. Полные M11/CP3/R1 открыты; далее actual signed trust-version replay, независимый model revoke, rotation/rollback. Actual production остаётся отказан без assurance.

CP3/T14 2026-10-29: [actual-candidate lifecycle](docs/evidence/candidate-trust-lifecycle-2026-10-29.md), `0485996` / [40911041271](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40911041271) success. На одном candidate outage/blackhole/policy first 503: 59.797690113 / 12.733832126 / 4.250479163 s; точные cold denial, восстановление нового Reader, no-auto-reactivation и unchanged full journal. Финальный key revoke 4.251475865 s, не отменялся. 615 typed case assertions с повторами, golden error 0.0; 251 Linux method execution, fault/snapshot 274 statements и 104 branches полностью покрыты. Source/report hashes и cleanup сверены. Полный M11/CP3/R1 остаётся открыт; следующий шаг actual clock/cache, далее независимый model revoke, rotation/rollback. Actual production promotion по-прежнему отказан без assurance.

CP3/T14 2026-10-29: [runtime bootstrap и unexpired replay](docs/evidence/runtime-bootstrap-replay-2026-10-29.md), `801a9ed` / [40905790753](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40905790753) success. 243 Linux method executions, bootstrap 41/41 statements и 12/12 branches. Действующий sequence 1 отказан точно по sequence conflict; journal unchanged, sequence 2 retry идемпотентен и inference работает. Actual 60 + 70 key cases pass; key first 503 4.288907611 s, golden error 0.0. Source из 134 Git blobs, reports и cleanup сверены. Полные M11/CP3/R1 открыты; actual production release по-прежнему отказан без assurance. Следующий обязательный шаг - привязка остальных trust lifecycle сценариев к actual candidate с сохранением необратимости revoke.

CP3/T14 2026-10-29: [полный CAS + promotion journal snapshot](docs/promotion-snapshot.md#проверенный-hosted-result-2026-10-29), `b191555` / [40898945667](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40898945667) success. 200 Linux methods; ordinary serving, expiry/renewal sequence 2, четыре trust faults и actual key revocation подтверждены с неизменностью authorities/events/heads. После настройки global ORT logger startup прошёл; прежние generic failures не объявлены все объяснёнными. Source fingerprint пересчитан из Git, reports сверены, cleanup success. Actual production release по-прежнему отказан без assurance. Полный M11/CP3/R1 не закрыт.

CP3/T14 2026-10-29: [actual-candidate key revocation](docs/evidence/candidate-key-revocation-2026-10-29.md), `71a77b0` / [40826185111](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40826185111) success. Базовые 60 и отдельные 70 key cases pass, первый полный HTTP 503 через 5.290494312 s, cold Reader exact `trust_key_revoked`, no-auto-reactivation и worker absence. 176 Linux methods, fault/key scope 224/224 statements и 92/92 branches; source/report hashes и cleanup сверены. Здесь ledger unchanged означает CAS inventory, не отдельный snapshot promotion journal. Actual promotion по-прежнему отказан без assurance. Полный M11/CP3/R1 остаётся открыт; rotation/replay/rollback/clock, M22 independent review и system-image blockers сохраняются.

CP3/T14 2026-10-29: [signed approval expiry](docs/evidence/approval-expiry-2026-10-29.md), `9485893` / [40824901925](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40824901925) success. 68 HTTP observations: 27 success до expiry, 41 denial; первый полный 503 за 0.994447708 s до expiry. Cold Reader отказал точно по expiry; expired promotion retry отвергнут без ledger writes. Новый signed release sequence 2 прошёл ordinary CLI/golden, затем четыре trust faults. 151 Linux tests, новые modules 50/50 statements и 12/12 branches; source/ledger/cleanup verified. Полный M11/CP3/R1 остаётся открыт, intermittent startup stderr не объяснён. Actual candidate по-прежнему отказан без общей assurance.

CP3/T14 2026-10-29: [native blackhole `b5a933e`](docs/evidence/trust-blackhole-2026-10-29.md), [40823156897](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40823156897) success. TCP timeout -> первый полный 503 за 13.149598977 s -> 41 отказ, включая после 60 s -> owned policy removal / тот же Pod/PVC / TCP recovery -> без auto-reactivation. Outage first 503 59.770946722 s, policy/revocation также pass; 82 HTTP trace observations и 400 assertions с повторениями, 145 Linux tests. Source Git hashes, отказ actual candidate без assurance и cleanup сверены. Полный M11/CP3/R1 не закрыт. Прежний intermittent startup stderr не воспроизведён; исправлена только диагностика fragmented stderr, причина runtime отказа остаётся неизвестной. Пакет independent M22 reviewer подготовлен в [docs/reviewer](docs/reviewer/README.md), независимые cases всё ещё 0/2.

CP3/T15 2026-10-29: **[M12 pass на `5fd9d30`](docs/evidence/m12-inference-2026-10-29.md)**, [40819797749](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40819797749) success. 180 cases = 120 controlled + 60 actual-candidate native, golden error 0.0; обычный CLI 13/22/13 до approval/после controlled approval/после revocation. Descriptor создан до проверок, report/artifact/source/model/subject bindings сверены, owned cleanup success. 169 подготовительных Linux tests без skips. Intermittent startup failure ранее локализован в worker load exchange; этот run его не воспроизвёл и не доказывает исправления причины. T15 сохраняет эту проблему и зависимость M11, CP3/R1 открыты. Dispatcher: 12 полных реализаций + частичный M22; 10 placeholders M10/M11/M13-M19/M23. Это не процент приёмки. Actual release остаётся запрещён без общей assurance.

CP3/T15 2026-10-29: [live trust на configured Kubernetes serving](docs/kubernetes-serving.md#подтверждённый-live-trust-run), `df580e7`, [40811175913](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40811175913) success. Outage: первый полностью полученный 503 за 59.801724223 s от консервативной нижней границы успешного trust read, 38 HTTP observations; policy-change и model-revocation также дали отказ. После восстановления authority/policy нет auto-reactivation. 132 Linux tests / 0 skips, новые probe/coordinator 100% statements/branches, owned cleanup verified. [42 записи trace](docs/evidence/kubernetes-serving-trust-2026-10-29.md). Предыдущий `d874f0d` отказал на initial readiness перед policy-change; причина не установлена и успешный run её не объясняет. Actual candidate всё ещё отказан без assurance; полные M11/M12/M13 и R1 не завершены.

CP3/T15 2026-10-29: [configured serving + persistent Kubernetes worker](docs/kubernetes-serving.md#native-результат-2026-10-29-мск), native `e068328`, [40806590954](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40806590954) **success**. 48 controlled probe checks: 503 до approval, ordinary CLI/ONNX после promotion, один worker UID на повторных запросах, max golden error 7.5834e-08, 401/413/422 и stopped-worker 503, cold-start отказ после revocation. Actual candidate отдельно отказан без assurance. Linux 96 adjacent/harness + 24 core tests pass; core 201/202 statements и 61/62 branches. SQL stop/cluster absence подтверждены. Full M12 inconclusive/release_ready=false. Далее live trust lifecycle, полная input/TOCTOU и privacy/retention матрица; CP3/R1 не завершены. Предыдущие пять отказов и исправления сохранены в runbook.

CP3/T13 2026-10-29: [promotion в restricted Kubernetes Job](docs/kubernetes-promotion.md#native-результат-2026-10-29-мск) native `a5452ee`, [40797761104](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40797761104) **success**. 13 integration cases / 5 настоящих CLI Jobs: actual candidate отказан без assurance и без записи; controlled positive + независимый SQL readback + exact retry + refusal after revocation. Linux 41 tests pass, driver 131 statements/40 branches 100%. Owned Jobs/maps cleanup, cluster absence и source SQL stopped подтверждены. Full M10 inconclusive/release_ready=false. Далее normal serving configuration и изолированный transport постоянного worker; CP3/R1 не завершены.

CP3/T13 2026-10-29: [отдельный Kubernetes trust service](docs/kubernetes-trust.md#native-результат-2026-10-29-мск) проверен native на `eb1fc5c`, [40795449072](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40795449072) **success**. 79 cases: отдельные CA/PVC, TLS 1.3, reader-only SQL, restricted Pods, шесть запрещённых network identities, подписанный отзыв v2, outage и восстановление того же тома/отзыва, неизменность model ledger/source. Owned cluster cleanup verified. Linux 39 tests pass; deployment 132/42 полностью покрыт, probe локально 73/24. Подключение promotion/serving к этому authority ещё требуется; full M10/M11 inconclusive, release_ready=false, R1 не завершён.

CP3/T13: [promotion CLI native](docs/promotion-entrypoint.md#native-результат-2026-10-29-мск), `d78e451`, [40792286657](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40792286657) **success**. 44 integration cases: actual candidate denied without assurance, controlled CLI exact retry -> Reader -> HTTP/ONNX -> revocation, owned cleanup verified. Linux 33 adjacent/probe + 11 controller tests, core 100% statements/branches. Component pass, full_M10/full_M12 inconclusive, release_ready=false. OS/Kubernetes-изоляция promoter, настоящая общая acceptance и остальные CP3-CP5 остаются открытыми.

Обновление 2026-10-29: [main `139d13d`](docs/evidence/main-regression-2026-10-29.md) прошёл **10/10 workflow** на disposable hosted CI. Затем [native M22 matrix](docs/absolute-poisoning.md#native-результат-2026-10-29-мск), `e063998`, [40788141737](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40788141737): **36 poisoned + 6 controls, 42/42 nonviolating, 300 primary files, replay error 0.0**. Component pass; полный M22 **inconclusive**, independent challenges **0/2**, release_ready=false. Source clean и owned SQL cleanup success. 11 полных dispatch paths + частичный M22; 11 placeholders M10-M19/M23. Эти числа не являются процентом готовности. Полные CP2/M22/R1 остаются открытыми из-за independent challenges, system-image findings и CP3-CP5.

## CP2: balanced candidate trial 2026-10-29

[Native balanced candidate](docs/noise-training-validation.md#подтверждённый-native-результат-2026-10-29-мск): **M08 и M09 pass на одном candidate**, [40784079343](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40784079343), `e7d166e`. M08: 68 checks, 35 scenarios / 0 violations, upper ASR max 0.0153514, AP loss max 0.00474964, 251 primary files. M09: 42 checks, 18 001 predictions, parity 2.5172e-07, recall drop 0.0318367, 12 abstentions. Shared candidate/model/evaluation verified, cleanup success. [Paired v2 40784734008](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40784734008), `2d3e43e`, также pass на всех трёх прежних наборах. Новая recipe выбрана на validation; historical v1 failures сохранены. FPR/Brier ухудшились и опубликованы, calibrated probability не заявляется. Следующий main integration должен повторить остальные regression/gates. Полные CP2/M22/M18/R1 не приняты; T02 system-image findings и CP3-CP5 остаются.

Предыдущий main `28bbd27`: все 10 workflows завершены, **7 success / 3 failure**. [Kubernetes 40781089346](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40781089346) success; [M08 40781089432](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40781089432), [M09 40781089374](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40781089374), [paired research 40781089299](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40781089299) failure. Это состояние прежнего алгоритма, не доказательство новой модели.

## CP2: интеграция M09 2026-10-29

[Actual-candidate M09](docs/evidence/m09-candidate-2026-10-29.md) проверен native на `0150f62`, [40780340787](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40780340787): **fail**, 42 cases (41 pass / 1 evasion fail), 18 001 actual predictions, 28 primary files, 3 000 golden rows / max error 2.086162567138672e-07 / 0 label mismatches, replay error 0.0 и 12 abstentions. Recall drop 0.07183673469387755 >0.05; owned SQL cleanup success. До CI прошли 20 gate/M08 regression + 35 format/evasion methods, 146/146 statements и 34/34 branches. Dispatch 11 gates реализован, это не 11 passing gates и не M18/R1. T02 image findings, M08/M09 statistical blockers, M22 и CP3-CP5 остаются открытыми.

## CP2: наблюдаемые системные пакеты 2026-10-28

Node candidate [40777426055](docs/operations/node-candidate.md#native-результат-2026-10-29-мск), `f8a15c4`: builder success, audit **fail**. На одной DB node 1.36.4 -> 1.36.6: Critical 67 -> 61, High 394 -> 349, Unknown 70 -> 67; обе версии содержат 878 packages. Фактические kubeadm/kubectl/kubelet подтверждены как 1.36.6. Candidate не принят, node/base pins runtime сохранены. Scope builder проверен; foundation security blocker остаётся. Следующая реализация CP2 - binding полного M09 к существующему evaluated candidate, без ослабления evasion threshold.

Обновление 2026-10-29 МСК: [diagnostic run 40767489025](docs/evidence/cp2-system-images-2026-10-28.md#native-diagnostic-scan-завершён-2026-10-29-мск) на `1be1acc` завершился failure. Все 14/14 runtime targets просканированы, application coverage 4/14; обнаружены конкретные High/Critical в control plane, node, CoreDNS, etcd, provisioner и Cilium operator. Go controls и cleanup pass. Разработан [изолированный node 1.36.6 candidate](docs/operations/node-candidate.md): текущий pin не меняется, native build/audit ещё требуется. Порог приёмки не ослаблен, CP2/R1 не приняты. Исторические pending-формулировки ниже описывают состояние до завершённых runs.

Обновление: [Cilium regression ced7ea0, parser d3c54a2 и Go controls f12476c](docs/evidence/cp2-system-images-2026-10-28.md) проверены native. M01/M04/M05/M21 pass; observations **14/14**, approved application coverage **4/14**, audit fail. Оба Go controls реально обнаружили ожидаемый High advisory и вернули exit 2. Подключён диагностический scan неподтверждённых system inventories без права pass: **197 audit cases + 12 unittest methods pass**, contract **130/130 statements, 50/50 branches**. Native проверка diagnostic path ещё требуется. Полный CP2/R1 не принят.

[Native 3393480 и полная main-матрица aaae245](docs/evidence/cp2-system-images-2026-10-28.md): main **7 success / 3 failure**, M08 и обе robustness campaigns сохраняют отказ. Observed audit **4/14 coverage**, состав доступен для 13 targets; обнаружены конкретные kube-proxy/kind findings, минимальные Go images и unresolved module versions. Optional-distro parser исправлен с RED/GREEN, 188 audit cases и 6 observation tests pass, contract 98/98 statements и 36/36 branches. Cilium security patch 1.20.4 закреплён на `ced7ea0`; native regression ещё ожидается. Это продвижение обязательного R1-B02, не закрытие T02/CP2/R1.

## CP2: новая публикация и adoption 2026-10-28

[Storage publication 40755338187](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40755338187), `e4244d4`, success: 74 worker / 435 storage checks, 1 000 golden rows/error 0.0. Новый manifest `bd279118884568f35de40901ee9438f17af7c2e75a0623be89b36bbd69b68fe5` отдельно прочитан анонимно, hashes/config/user/source сверены; shared pin обновлён для fresh states. [Полное evidence и пять terminal-success workflows](docs/evidence/cp2-runtime-adoption-2026-10-28.md): Developer/Storage/Kubernetes на `1dc1f05`; исправленный Tracking и полный component image audit на `37fe32b`. Filelock 4.2.1, MLflow 3.17.2 и оба package audits проходят, source output побайтно неизменён. Tracking использует закреплённую Wolfi closure; все пять audited images имеют 0 Critical/High/Unknown, worker/tracking сохраняют 6 Medium/1 Negligible. M06: 6 trainings/predictions/tracking runs, 3 000 golden rows, max difference 0.0. Первый tracking version-guard failure сохранён и исправлен. Компонентный adoption проверен; полный observed image/runtime scope, model failures, CP2-CP5 и R1 остаются открытыми.

## CP2: подключение M08 2026-10-28

**Native integration подтверждена, gate отказал:** [40747492224](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40747492224), head `518ada66a7fd70aacf1870f3d18cd82cc1cb4210`, attempt 1, job `123025058301`. Новый checkout подготовил и оценил настоящего кандидата, затем gate выполнил 35 trainings / 35 predictions, сверил **251 primary files**, выполнил replay actual model с **max error 0.0** и повторное чтение candidate. В M08 **68 checks**, **25 nonviolating / 10 violating / 0 inconclusive scenarios**. `status=fail`, exit 1, `release_ready=false`: targeted ASR при 5% poisoning превышает прежний порог. Cleanup своей SQL БД success. Это завершённая интеграция измерения и отказа, не passing M08, не M22 и не R1. Campaign `94f9b26bcba74b539c257248464cd5ae`; digest primary materials `38ad4024eddc31012f15b99dd3c19f6457f43b514879b8514fa317848e4bbedc`. Ни threshold, ни training model не изменены. Следующий шаг T11 требует обоснованной remediation на validation и независимой проверки, а не повторных запусков ради зелёного результата.

Реализован [fresh candidate-bound M08](docs/poisoning-benchmark.md#исполняемый-m08-для-существующего-кандидата): существующий evaluated candidate читается через проверку подписанной lineage, выполняются новые 30+5 runs, 251 primary files сверяются, точные bytes кандидата проходят отдельный prediction replay. Training input, source, actual predictions и повторное SQL чтение связывают результат с кандидатом. До native запуска прошли 29 прежних controlled contracts и 11 новых gate/dispatch tests, 126/126 statements и 30/30 branches gate/contract wrapper. Эти controlled результаты подтверждают механизм; фактический отказ модели приведён выше. T11/M08, M22 и полный R1 остаются открыты.

## Продолжение CP2 после переноса среды 2026-10-28

**Scoped Brotli remediation подтверждена:** [40753468138](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40753468138), `edc68622347cc0c157d31dabd35e80712ad598f7`, attempt 1, job `123046029564`. Новый `1.2.1-r2` прошёл native builds; worker compatibility **74 checks**, storage signed restore **435 checks**, **1 000 golden rows / max error 0.0**, source resources removed. Основной worker и оба candidates: **0 Critical / 0 High / 0 Unknown**; worker сохраняет 6 Medium / 1 Negligible, storage candidate - 0 findings. Same-DB comparison storage удалил все 6 CVE/GHSA-package pairs, introduced=[], remaining_pairs=0. Полный job **failure** из-за старого baseline storage (3 Critical / 3 Unknown) и tracking (56 High), отказ не подавлен. Config IDs: worker `3f93790152fa5aafa1e47debdd7bbc6a41dd78ad98aafa5d5a717633689059dd`, worker candidate `c0ead080baf9085378100b88f97721df4bcbeb90177d4a74d7033bc7708345d1`, storage candidate `d4716c139957ad950a44f22dd6f7c71e9b62d4659dec8168549078bbb5df33a4` (все SHA-256). Это квалификация recipes, **не публикация нового storage artifact, не adoption и не R1 acceptance**. Следом нужны guarded publication/immutable registry readback и замена storage pin только для fresh states, затем regression затронутых consumers. [Причина, primary sources и runbook](docs/operations/image-audit-troubleshooting.md#cp2-brotli-в-закреплённых-wolfi-images).

**Повтор после устранения registry redownload:** [40752836255](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40752836255), `40125056b410f4a9536b5183675c56060e086a46`, attempt 1, job `123043793741`. Все 14 наблюдённых images получены и связаны с config/archive digests, before/after inventory совпал; `required_tool_failed` при получении образов больше нет. Полное application coverage остаётся **4/14**: шесть Debian images требуют подходящего package profile, один Ubuntu и один image без распознанного distro пока неподдержаны, два system application profiles unapproved. Severity failures и исходные thresholds сохранены, audit fail, release_ready=false. Detection control и все owned cleanup steps pass. Данный run выполнен до смены Brotli pins; его находки нельзя использовать как результат нового пакета.

**Первый фактический runtime inventory:** [40750705961](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40750705961), `22371d8d22a9a0dd9e59b877e07fadae6d40dca3`, attempt 1, job `123036310992`. Collector и повторная сверка прошли; обнаружены **14 images**, подтверждено полное application coverage **4/14**. Native local export больше не останавливает весь audit на отсутствующем RepoDigest. Итог **fail**, coverage **inconclusive**, `release_ready=false`. Worker/storage: по 3 Critical и 3 Unknown matches для трёх Brotli packages `1.2.0-r6`; scanner сообщает fixed `1.2.0-r7`, CVE-2026-111497 / GHSA-9v8h-qqgm-4m35. Это scanner evidence, не ещё выполненная vendor verification/remediation. Tracking: **56 High matches**; один system image с 878 catalogued packages: **67 Critical / 394 High matches**, application coverage всё ещё unapproved. Четыре system targets не получены через registry; ещё два имеют неподдержанный distro, три не удовлетворяют required-packages profile. Это число matches, не независимых CVEs и не доказательство exploitability. Detection control pass; все cleanup steps success. Следующий scoped fix предпочитает экспорт существующих containerd bytes также при наличии RepoDigest; security findings и application coverage остаются отдельными обязательными blockers.

Локально реализовано обязательное включение отдельного MLflow image в [package audit](docs/container-audit.md#расширение-cp2-на-tracking). Новый scope требует три runtime components и пять при candidate comparison, проверяет tracking recipe/USER/packages, сохраняет refusal при missing/stale/crashed/failed tracking. Два workflow и scoped storage publication verifier согласованы с новым scope. **166 controlled audit cases и 9 publication methods pass**, audit branch coverage 109/112, publication 27/28; RED и границы проверки записаны в [ранбуке](docs/operations/image-audit-troubleshooting.md#cp2-отсутствующий-образ-tracking).

Дополнительно реализованы [сбор фактических образов и отдельный hosted workflow](docs/container-audit.md#фактические-образы-среды-cp2): kind node, workspace containers, tracking и все regular/init/ephemeral Pod images, controller source/config bindings, повторная сверка после scan. После устранения CRI/export несовместимостей прошли 185 controlled audit cases и 18 collector methods (66/66 branches); последняя проверка audit/archive/contract modules: 142/144 branches. Ранее 16 publication methods pass. Неподтверждённое покрытие system applications сохраняет inconclusive даже при чистом OS scan. Native outcome приведён выше и не заменяется controlled результатами.

Эти изменения ещё не приняты как CP2. Native image coverage, M08/M09/M22 и следующие CP3-CP5 остаются открыты. Успех локальных проверок не меняет исторические failures ниже и не завершает R1. Python environment новой Windows восстановлен; инфраструктурная проверка нового кода выполняется только в разрешённом disposable hosted CI.

Первая попытка публикации 2026-10-28 не состоялась: GitHub connector читал профиль/repository metadata, но `create_tree` вернул HTTP 403 `Resource not accessible by integration`. Затем владелец завершил device authorization: `gh` подтвердил `Abrakadabra124`, credential хранится в keyring. Обычный non-force push опубликовал код в ветку `codex/cp2-runtime-image-audit`; remote main остаётся `91fd69d`.

Первый native [run 40745787034](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40745787034), head `1a9a26d`, завершился failure: setup, оба build, cluster, storage/controllers и tracking pass; сбор inventory вернул `required_tool_failed` до сканирования (`expected_images=null`, `covered_images=0`). Summary и все cleanup steps success. Диагностический [40746943667](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40746943667), `eacf4f9`, уточнил этап `pod-cri-identity`. После lookup через проверенный config [40747768102](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40747768102), `c899f43`, дошёл до ответа CRI, но вернул `image_scope_cri_identity_invalid`. Это не CVE/coverage result. Добавлены отдельные fixed reasons для config mismatch и missing/invalid references, 14 tests / 52 из 52 branches; диагностика `c8e2f23` выполняется в [40749336227](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40749336227). Native image scope пока не принят.

## Сквозной запуск к 2026-10-23 23:34 МСК

### Итог до дедлайна

**Заключительное воспроизведение success:** [40016363680](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40016363680), attempt 1, job `120629328053`, clean checkout `2f8072e794309804e063b173073a7211216b0f9b`. Dispatch 23:04 МСК, native chain 23:04:54-23:07:20 МСК. Runtime заморожен на `51d0a77`; между ним и checkout менялись только четыре Markdown файла. 73 targeted methods без skips; branch coverage: privacy checker 34/34, walkthrough 29/30, output observer 51/52. Пять stages pass; 85 actual-candidate serving checks, реальный promotion refusal `release_assurance_required`, `release_ready=false`, `r1_status=incomplete`.

Model SHA-256 и source fingerprint совпали с предыдущим clean run. Restore в новый volume при выключенной source БД: тот же candidate/model, 1 000 predictions/error **0.0**, restore-to-readback **4.567820 s**, repeat restore без смены container. Финальный readback подтвердил stopped state обеих БД. Volumes не удалены скриптом, но hosted VM после job временная; внешнего durable backup этим не создано. [Exact references, запуск и восстановление](docs/operations/r1-walkthrough.md#финальное-воспроизведение-в-зарезервированные-30-минут).

**Полный R1 не завершён.** Последние известные poisoning/evasion campaigns остаются failed; для этого candidate нет полного passing M08/M09/M22 assurance. R1-B02/B04/B05/B06/B07/B08 сохраняют обязательства по controller image scope, production lifecycle/privacy, monitoring, load/rollback/full RPO-RTO, независимым challenges и M18 на одном candidate. Два успешных запуска нового runtime не устанавливают причины каждого исторического serving/storage failure. Все эти ограничения сообщены до дедлайна, thresholds не ослаблены, обязательные blockers не перенесены в FI. После 23:04 меняются только документы/evidence публикации; новые функции и исследования не начинались.

### История текущей интеграции

**Новый код прошёл hosted integration:** `51d0a77fd450aac9879e36a4b4a5d133d50920e2`, [40013427595](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40013427595), attempt 1, job `120619317667`, **success**. 73 methods без skips; `privacy_evidence` 91/91 statements, 34/34 branches; walkthrough 29/30 branches, output observer 51/52. Все пять stages pass, 85 actual-candidate serving checks. Новый SQL volume, source offline, same-candidate restore, 1 000 predictions/error 0.0, restore-to-readback 4.461576 s; повтор restore сохранил container, обе БД stopped. Model SHA-256 прежний `09c48030...`. Это integration после accounting fix, не доказательство причины всех исторических failures и не R1 acceptance. Код заморожен; заключительный clean-checkout повтор назначен на 23:04 МСК, затем только инструкции и публикация до 23:34.

**Concrete aggregation fix:** законный HTTP `200 intent -> 503 completed` проходит primary audit, но прежний privacy aggregator ошибочно запрещал все `failed_after_intent`. RED воспроизвёл несовместимость; теперь сохраняется точный partition успешных и отказанных связанных запросов, минимум 7 successful, все negative privacy/source/primary checks. 72 targeted methods pass, `privacy_evidence` 100% statement/branch coverage; дополнительный forged-summary negative и controlled ASGI intent-denial проверяются отдельно. [Разбор](docs/operations/serving-output-troubleshooting.md#сквозной-отказ-после-успешного-intent). Историческая причина каждого native failure не заявляется установленной по этому тесту; новая hosted integration ещё требуется.

Диагностический `bad408c`, [40011629168](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40011629168), **success**, attempt 1: пять stages, 85 serving checks, 1 000 restored predictions/error 0.0, restore-to-readback 4.683389 s, обе owned БД stopped. Model SHA-256 совпал с первым `af472f3`; candidate/evaluation IDs различаются, поскольку это новые подписанные runs. Этот pass получен до aggregation fix и не закрывает предыдущие failures либо стабильность. Финальный воспроизводимый checkpoint нового кода ещё требуется.

Диагностические `e040f03` [40009532353](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40009532353) и `3dba820` [40010863691](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40010863691): **failure**, attempt 1. Первые три stages pass, `release_decision=refused` корректно сохраняется. Уточнение разбора logs: два сообщения с unavailable traces были из controlled tests, не из native stage; они не доказывают отсутствия native traces. Child-failure диагностика не сработала в реальной стадии, поэтому добавлено такое же ограниченное отображение координат отказа parent verification. Причина serving отказа пока не установлена; timing/child гипотезы не выдаются за факт. Это диагностика существующего blocker, не изменение admission/thresholds.

**Повтор из нового checkout отказал:** [40007993642](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40007993642), `72071df3f0311fd65941df9edd823a23a29f8782`, attempt 1, job `120600738403`. Locked install/audit, 12 contracts и ранний hosted preflight прошли; подготовка, data/training/evaluation и release-decision pass, `inference-observation` fail. Recovery не выполнялся, исходная БД остановлена. Это конкретный незакрытый R1-B01/B04/B08 blocker, о нём сообщено владельцу до дедлайна; предыдущий pass не доказывает стабильность. Для локализации печатается только фиксированная sanitized projection существующих outage/paused/expiry traces после child failure, не stderr, payload или private references. Исправляется отдельный defect summary: после уже выполненного release-decision сохранять `refused`, даже если inference отказал. Пороги, timeout и policy не менялись; native проверка диагностики ещё требуется.

**Первый clean-checkout native pass:** `af472f3781cfb4dbd5dfa8cb74cb8f2583d4deea`, [40006116831](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40006116831), attempt 1. [Одна команда и runbook](docs/operations/r1-walkthrough.md) соединяют подготовку, SQL данные, настоящее обучение/оценку, реальный отказ promotion, HTTP inference/metrics/audit и независимый signed restore **одного candidate**. Пять stages pass, 85 serving checks; 1 000 golden predictions до/после совпали, max error 0.0, restore-to-readback 4.535240 s. Исходная БД offline, новый volume и отдельные ключи, повтор restore идемпотентен, owned containers остановлены без удаления volumes. Это qualification после refusal, **не production release и не завершённый R1**. Исторический Ruff failure сохранён в runbook.

Обнаруженный поздний отказ на не-hosted Linux перенесён в preflight до создания state/БД; 12 focused methods pass, 29/30 branches (96.67%). Финальная hosted проверка этого изменения ещё требуется. Последние 30 минут, 23:04-23:34 МСК, зарезервированы для повторного clean checkout, инструкций и публикации. До дедлайна владельцу сообщены конкретные blockers: M08/M09 robustness failures, M22 independent assurance и остальные незакрытые R1-Bxx; исходные пороги не меняются.

## CP2: устранение image blockers, в работе

**Затронутые native consumers проверены:** Kubernetes `883c262`, [40002302850](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40002302850), **success**: migration 497 / private SQL 436 checks, реальные положительный TCP control и отрицательные GNU timeout probes 3.111868/3.110641 s. M01 10 / M04 764 / M05 58 / M20 725 / M21 122 pass. Это закрывает установленную несовместимость egress tooling, не полный controller image audit.

После корректировки source lock `fa053bc`: [developer 40004064363](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40004064363) **success** (74 worker checks); [tracking 40004073607](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40004073607) **success** (53 offline / 70 persistent checks, M06 18 pass). [Storage 40004068900](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40004068900) **failure**: M03 431 / M07 97 / signed restore 433 pass, но завершающий actual-candidate output observer вернул `serving_output_rejected`. Причина этим кодом не установлена; успешная новая сквозная ветка не стирает failure и не закрывает R1-B04/B08 reliability debt. Нижеследующие записи сохраняют историю, а не утверждают, что уже завершившиеся jobs ещё выполняются.

**Source-lock correction:** `5c97642` прошёл dependency audits и image builds, но developer/storage/tracking failed на старой привязке `data.lock` к `uv.lock`. Повторная генерация подтвердила прежние **20 000 rows / 1 915 576 bytes / SHA-256 `1a96301c...`**; остальные generator inputs совпадают. Обновлена только environment provenance, не данные, split или thresholds. [Точные hashes, три failed runs и обязательная preflight-проверка](docs/operations/tracking-troubleshooting.md#cp2-dependency-audit-остановил-сборку). Native regression этого исправления ещё требуется.

**Новый dependency blocker, scoped fix:** на `883c262` Storage [40002307097](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40002307097) и Tracking [40002311281](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40002311281) завершились failure до infrastructure checks: 1 / 37 advisory matches. Обновлены только `certifi 2026.10.19` в main/tracking locks, `GitPython 3.2.1` и `Pillow 13.0.0` в tracking. Строгий локальный audit: **63 / 91 packages, 0 findings**, без ignores и изменения thresholds. [Причины, источники, безопасное восстановление](docs/operations/tracking-troubleshooting.md#cp2-dependency-audit-остановил-сборку). Новый native developer/storage/tracking regression обязателен; устранение dependency findings не закрывает полный controller image audit или R1-B02.

**Исправленный artifact опубликован:** `8e50f58`, [40000844038](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40000844038), success. Реальные build guards подтвердили **60 APK**, Bash и GNU timeout 9.12/deadline exit 124; worker **74** / storage **435** checks pass, 1 000 golden rows/error **0.0**. Все четыре image scans pass: **0 Critical/High/Unknown**, worker сохраняет 6 Medium/1 Negligible, оба PostgreSQL images без findings. Новый immutable manifest `9172aa68...` опубликован и связан с config ID; anonymous metadata readback подтверждён отдельно. [Exact hashes](docs/decisions/0050-runtime-image-adoption.md#artifact-с-явными-зависимостями-egress-probe). Новый shared storage pin подключён только для fresh states; Kubernetes/storage/tracking regression ещё проверяется. CP2/R1 не закрыты.

**Диагностика 2026-10-23:** native `f9054fc`, [39482741891](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39482741891), повторно завершился failure в signed migration с `kubernetes_request_failed:exec:unknown`. Source inspection локализовал единственный такой exec: PostgreSQL DNS-egress probe запускает отсутствующий Bash; прежний минимальный image содержит BusyBox timeout, а не GNU timeout с требуемой семантикой exit 124. Исправление явно закрепляет Bash/coreutils и две библиотеки. Probe получает положительный TCP control внутри того же PostgreSQL container, проверку длительности и отказ на 137/143/127 вместо ложного network pass. **4 targeted unit methods pass, 16/16 statements и 6/6 branches новой функции**; native build/audit/publication уже подтверждены выше, Kubernetes regression ещё требуется. Это устранение несовместимости R1-B02, не FI.

Дополнен результат `91aa1b7`: storage [39481330947](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39481330947) также **success**, M03 **431**, M07 **97**, actual-candidate serving **85** cases pass. Итого targeted adoption: **4 success / 1 failure**, не общий R1 checkpoint. Старые M07/serving failures не стёрты и не объявлены диагностированными этим успешным запуском.

**Scoped adoption, реализация проверяется:** [ADR 0050](docs/decisions/0050-runtime-image-adoption.md) ограничивает изменение новыми R1 states. Native publisher `bbc20b4`, [run 39479186325](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39479186325), **success**: 74 worker / 435 storage checks, signed restore 1 000 rows/error 0.0, оба candidate scans и manifest/config/pull readback pass. Полный comparison всё ещё fail из-за прежних baseline images; publication не является release. Отдельно подтверждены Public package и anonymous manifest/config bytes/hash без GitHub credentials. [Точные digest и границы](docs/decisions/0050-runtime-image-adoption.md#проверенная-публикация).

Root worker теперь использует уже квалифицированный pinned Wolfi recipe, storage/tracking ссылаются на опубликованный immutable PostgreSQL manifest. Три RED проверки выявили прежний distro contract, implicit helper USER и принятие tracking state с прежним PostgreSQL policy. Исправлены explicit root только для изолированной подготовки volume, общий storage pin и отказ old-state startup без переписывания marker. **156 image / 40 storage-image / 16 tracking-config contracts и 15 publication unit methods pass**, audit suite 98% combined coverage, 105/108 branches; native adoption ещё проверяется. [Ранбук](docs/operations/image-audit-troubleshooting.md#cp2-подготовка-storage-artifact-к-scoped-adoption). R1-B02, полный controller image scope, ML blockers и CP2 остаются открыты; FI не расширен.

Native adoption `91aa1b7`: developer [39481326354](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39481326354), tracking [39481340399](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39481340399) и image audit [39481345168](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39481345168) **success**. Kubernetes [39481335766](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39481335766) **failure** в signed storage migration: `kubernetes_request_failed`; bootstrap обоих storage и Kubernetes training/evaluation до этого прошли. Причина ещё не установлена, image regression и transient failure пока не различены. Для обязательной диагностики R1-B02/B08 добавлены allowlisted operation/category без stderr/stdout/arguments в публичной ошибке; 2 unit methods, включая 8 RED/negative diagnostic cases, проходят. Повторяется только изменённый Kubernetes path, не неизменённый полный CI.

Dispatch `6127048` отклонён GitHub HTTP 422 до создания run: недопустимый `runner.temp` в job-level env. Actionlint 1.7.12 подтвердил причину; путь перенесён в step через `$RUNNER_TEMP`/`$GITHUB_ENV`. Ошибка не считается выполненной CI-проверкой или попыткой registry push.

**Последний проверенный candidate checkpoint `0de97b6`**, [run 39475658299](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39475658299), attempt 1: clean hosted checkout; оба pinned Wolfi builds и package-count guards прошли; полные **34/56 APK inventories точно совпали** с предыдущим native inventory. **154 audit / 40 storage-image / 14 orchestration contracts**, **74 actual-worker / 435 actual-storage checks pass**. Signed restore: 1 000 golden rows, max error **0.0**; SQL 2.627095 s, restore-to-golden 4.079227 s, не полный M17 RTO. Оба controls pass; candidates **0 Critical / 0 High / 0 Unknown**, worker сохраняет 6 Medium/1 Negligible. Baseline findings не исключены: worker 56 High, storage 9 Critical/132 High, поэтому общий image workflow **failure**. [Exact image IDs, recipe/closure/DB hashes и evidence digest](docs/image-candidates.md#проверка-полностью-закреплённых-recipes).

Этот функциональный срез даёт проверенные варианты замены двух уязвимых images, но не меняет baseline/действующие volumes и не закрывает весь R1-B02/T02/CP2. Следующий обязательный шаг: scoped adoption с rollback, полный runtime/controller image scope, затем model poisoning/evasion и R1-B07 assurance. Полная CI-матрица остаётся на CP2 checkpoint; ниже история диагностики, не дополнительные текущие блокеры. Локальные Docker/WSL/Kubernetes/SQL services не запускались, внешние модели не использовались, FI scope не расширен.

Native `61b8e6b`, [run 39474325096](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39474325096): **оба Wolfi candidate scans pass**, 0 Critical / 0 High / 0 Unknown, оба detection controls pass. Worker содержит 6 Medium/1 Negligible, storage findings нет. Все четыре scans выполнены; baseline worker 0 Critical/56 High, baseline storage 9 Critical/132 High, поэтому workflow корректно **failure**, release запрещён. Worker compatibility **74**, storage recovery **435** cases pass, 1 000 golden rows/error 0.0. На основе действительного inventory зафиксированы все 34/56 APK versions и guard от расширения набора; повторная hosted проверка новых recipes ещё требуется. [Полные counts, DB/closure hashes и границы](docs/image-candidates.md#native-comparison-и-фиксация-apk-closure). R1-B02, baseline adoption, controller image scope, poisoning/evasion и CP2 не закрыты.

Native `2bb1afc`, [run 39472427689](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39472427689): helper исправлен, **worker 74 / storage recovery 435 cases pass**, 1 000 golden rows, max error **0.0**; SQL restore 3.262692 s, restore-to-golden 5.327946 s. Это component compatibility, не полный M17/R1. Audit остаётся **inconclusive**: ошибочно выбранный `CVE-2023-45322` имеет Medium, а контроль требовал High; поэтому image scans не выполнены, counts неизвестны. Причина воспроизведена native Grype 0.120.1 на Windows без Docker/WSL/SQL service: прежний PURL дал Medium/exit 0, новый `openssl@3.0.7-r0` дал `CVE-2023-0286` High/exit 2. DB SHA256 совпал с hosted (`5bee2b8f39940a9eb07ae25eae384ae8b33fd334c9970f9f896f5941603ddbfc`); официальный Windows ZIP проверен по release digest и checksums. Порог не меняется. Исправленный checker проверен по реальному диагностическому report; **154 controlled contracts pass**, audit contract 100%, suite 106/108 branches. Следом scoped hosted image audit; полный APK closure, security/adoption и R1-B02 ещё открыты.

Native `e511f4f`, [run 39470747740](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39470747740): build обоих Wolfi candidates success, worker compatibility **74 cases pass**. Signed storage restore **inconclusive**, `storage_docker_failed:run`; audit skipped, vulnerability counts и APK closure для этих images ещё не получены. Найден и исправляется дефект implicit helper USER: новый non-root image требует explicit root только для подготовки fresh volume, PostgreSQL остаётся UID 999. RED contract подтвердил дефект; **40 storage-image и 14 candidate contracts pass** после исправления. Native verification ещё требуется, R1-B02 не закрыт. [Диагностика и ограничения](docs/operations/image-audit-troubleshooting.md#cp2-bootstrap-наследует-non-root-user-image).

Подготовка `e511f4f`, до native run, 2026-10-20: отдельные [Wolfi candidates](docs/image-candidates.md#cp2-wolfi-candidates-2026-10-20) с прежними Python 3.12.15/PostgreSQL 18.6. Baseline Dockerfile, storage IMAGE, Python lock и действующие resources не изменены. Registry manifest/layer и доступные APK versions проверены read-only по HTTP. Audit получает явный Wolfi profile, APK coverage/binding checks и дополнительный known-vulnerable APK control на той же DB. Пороги High/Critical, Unknown и запрет exceptions не менялись. На этом этапе native evidence отсутствовало; результат первого run приведён выше. Полный APK closure ещё не frozen; adoption и закрытие R1-B02 не заявляются. [Ранбук обновлён](docs/operations/image-audit-troubleshooting.md#cp2-новый-wolfi-candidate-не-собрался-или-не-прошёл-audit). Следующая integration проверка только изменённого image workflow, полная матрица остаётся на CP2 checkpoint.

Локально: 152 image contracts pass, 106/108 branches suite и 100% statements/branches audit contract. RED подтвердил отсутствующий Wolfi control и отдельную ошибку допуска суффикса версии `20230201.99`; после исправления точная Wolfi version обязательна. Ruff и docs check прошли. Fresh-context reviewer не завершился: backend 403, его результат не считается review pass. Выполнен собственный source/contract review с этой явной границей; независимость не заявляется и M22/T23 этим не закрываются.

## CP1: проверенные foundation и isolation

2026-10-20, `ab00a4ee672431f7267bf9082842267c76ade844`: [targeted Kubernetes integration](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39464190902) **success, attempt 1**, clean hosted checkout. После установленного и исправленного M05 handoff defect запускался только изменённый integration workflow, не вся неизменённая матрица.

| Gate | Фактический результат |
| --- | --- |
| M01 | pass, 10 cases; fresh/repeat bootstrap, сохранность ключей/данных, tool/version refusals, pinned inventory |
| M04 | pass, 764 cases; текущие API/SQL/TLS/network права и identities, не cached proof |
| M05 | pass, 58 cases; actual-candidate inference при DeadlineExceeded/OOMKilled |
| M20 | pass, 725 cases; fresh worker/controller qualification внутри M04 |
| M21 | pass, 122 cases; scoped intake и независимый SQL readback после M05 |

Linux targeted tests: foundation **31**, isolation **18**, без skips; новые foundation/isolation modules имеют 100% statement/branch coverage. Deadline fault завершился за **13.239815 s**, включая наблюдение terminal state, с **9** concurrent Running observations; OOM fault за **8.170219 s**, **4** observations. До, во время и после ошибок получены **16 одинаковых response digests**; все 13 concurrent samples подтвердили тот же Running Pod до/после HTTP, serving worker не перезапускался. Это проверка доступности/корректности, не M14 latency/load SLA. Candidate `e52030408eee1bee8d620fcf5d4e28a0896e8a9a7fc71fd1dee78e6ab15b2769`, model SHA-256 `b463c227c89352bd5ce8f7a43a00542b11d41dd348e16dfd9df52a30fdc9c634`; qualification не выдаёт release approval.

Основные evidence SHA-256: foundation `fead41a1abbd1ee72e4d5ab089e73f9b3230e41d402c83bb8f87e2a6869cd491`, M04 qualification `d04d3b15cf24128d941f57db1f39cfd27e2a0885ba3870f380096df57571a341`, M05 qualification `6c010149ff1a0b81718c0d732e4bc4ae0dcbd436ccbc5fd97b983f7c07272cca`. Counts пересекаются по компонентам; их нельзя складывать в независимые статистические гарантии.

**R1-B03 закрыт**, T01/T05/T06 приняты в synthetic lab scope. M01-часть R1-B01 подтверждена, но общий end-to-end entrypoint и окончательный clean-checkout walkthrough всего продукта ещё открыты. Следующий checkpoint CP2: image/model blockers R1-B02 и assurance R1-B07. Отдельный storage privacy/output refusal из первой матрицы остаётся R1-B04/R1-B08; успешный M05 его не исправляет и не закрывает M13. Нет общей зелёной матрицы на новом commit, M18/R1/release не приняты. FI backlog не расширялся и не исполнялся, локальная инфраструктура не запускалась.

## История CP1 и сохранённые отказы

CP1 native `61c6849`: [Kubernetes run](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39461378670) подтвердил **M01 pass / 10 cases, M04 pass / 764 cases, M20 pass / 725 cases**. M05 отказал с `artifact_unavailable`, M21 не запускался после отказа. Причина M05 воспроизведена локальным RED: coordinator вызывал `release_native.qualify`, но не сохранял его return report в `evidence/release-native.json`, который читает candidate serving. Исправление сохраняет свежий report и инвалидирует старый до вызова producer; producer failure не запускает serving. 18 targeted methods pass, coordinator 100% statements/branches. Повторная native проверка изменённого пути ещё требуется.

Полная матрица `61c6849`: **4 success / 6 failure**, все attempt 1. Success: [docs](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39461378656), [developer](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39461378667), [intake](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39461378717), [tracking](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39461378724). Failure: Kubernetes выше, [storage](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39461378723), [images](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39461378737), [poisoning](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39461378677), [evasion](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39461378672), [paired training](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/39461378714). Storage остановился на `serving_output_rejected` в actual-candidate privacy/output wrapper; причина этим закрытым diagnostic code не установлена, R1-B04/R1-B08 остаются открытыми. Это отдельный отказ, не исправленный публикацией M05 proposal и не основание для слепого retry. Для CP1 исправляется и повторяется только изменённый Kubernetes integration path; остальные workflows не перезапускаются ради зелёной матрицы.

CP1/R1-B03, checkpoint 2026-10-20: M04/M05 dispatch и [native integration](docs/kubernetes-lab.md#cp1-m04m05-и-отказ-training-при-настоящем-inference) реализованы. После 3 findings основного review M04 исполняет свежие полные M20/storage campaigns один раз вместо отдельных workflow steps, инвалидирует старый pass, требует все SQL/TLS/API/network cases и count. M05 проверяет текущий M04 и все связанные component hashes/statuses, затем actual-candidate HTTP/ONNX при DeadlineExceeded/OOMKilled. 18 targeted methods pass, новые modules 100% statement/branch coverage. 29 adjacent serving tests прошли; дополнительное ошибочное имя test module дало discovery error, затем правильные 60 authority contracts прошли отдельно без повторения 29 tests. Проверка конкретных review fixes завершена без замечаний, включая порядок workflow. Controller admission ограничивает identity publisher/scorer, а не административные storage probes; policy не ослаблена. Далее один общий native CI checkpoint; M01/M04/M05 acceptance и существующие image/model release blockers открыты. Следующие записи о рабочей копии сохраняют историю локальной проверки до checkpoint.

**2026-10-20: порядок поставки заморожен владельцем.** [R1 delivery](docs/r1-delivery.md) сохраняет все M01-M23 и действующие thresholds, объединяет остаток в R1-B01-R1-B08 и CP1-CP5. [FI backlog](docs/future-improvements.md) не содержит действующих release blockers. Ближайшая работа - CP1/R1-B01: полноценный M01 и воспроизводимый старт; T16 не закрыта и продолжается внутри CP3 без необязательного расширения. Это изменение порядка работы, не новая приёмка и не новый pass.

CP1/R1-B01, рабочая копия: repeat-bootstrap больше не генерирует missing keys/trust anchor существующего workspace; malformed identity отклоняется. RED 9 failures, затем 9 targeted tests pass, bootstrap statement/branch coverage 100%, без локальной инфраструктуры. [Существующий ранбук дополнен](docs/operations/artifact-intake-troubleshooting.md#r1-b01-неполная-identity-при-повторном-bootstrap). Runtime-код пока не опубликован, full M01/native integration не заявляются; следующий шаг - закончить foundation gate в CP1, не запускать всю CI-матрицу после этого отдельного исправления.

Продолжение CP1/R1-B01, локально: M01 dispatch и native foundation qualification реализованы, подключены к существующему Kubernetes workflow, но ещё не запускались в CI. 30 targeted methods pass, bootstrap/foundation/inventory 100% statements/branches. Два настоящих Python subprocess отклонили missing tools и несовместимый Python pin до создания state; настоящий M01 CLI без lab prerequisites вернул inconclusive/2. Инфраструктурные команды не выполнялись. Python 3.12.15 и 11 direct dependency pins совпали. Fresh bootstrap сравнивает реальные identity/key/data hashes и стабильный inventory, учитывает все tracked lockfiles, используемые owned lab/container images и P0-границы. Новый fingerprint и оба worker recipes включают `.python-version`; исправлен build-context allowlist, прежний image требует rebuild, не relabel. Соседние candidate contracts (16 cases) и controlled M06 reconciliation прошли, это не native training. M01 остаётся **не принятым**, R1-B01/R1-B03 открыты; до полного CP1 нужны M04/M05, основной code review и общий native CI checkpoint. Runtime-код и эта запись пока только в рабочей копии.

T16 primary audit evidence: **[native a7a09c8 verified](docs/evidence/audit-evidence-a7a09c8-native.md)**. [ADR 0049](docs/decisions/0049-private-audit-evidence.md), [локальная проверка](docs/evidence/audit-evidence-2026-10-20.md), [RB-68/PB-42](docs/operations/audit-evidence-troubleshooting.md). 85 cases, parent nonce/signed permit/primary packet recheck после child exit; 107 HTTP responses, 336 audit events / 84 completed / 0 unresolved. Linux 20 packet + 26 output/parent + 56 export/IO tests без skips; новые модули 100%. Все 10 CI terminal, attempt 1: **6 success / 4 failure**. Полный M13, production lifecycle/429/503 privacy, service logs, subject composition и public gate projection остаются открытыми. Image/ML blockers и исторический M07 reliability debt сохраняются.

T16 fresh private receipt: **[native b0df48e verified](docs/evidence/privacy-evidence-b0df48e-native.md)**, [ADR 0048](docs/decisions/0048-privacy-acceptance.md), [local RED/review](docs/evidence/privacy-evidence-2026-10-20.md), [RB-67/PB-41](docs/operations/privacy-evidence-troubleshooting.md). Независимо проверенный signed proposal до child, свежий bound receipt после FD exit; 83 уникальных cases, 340 events / 85 completed / 0 unresolved. Linux 14 checker + 22 output/native tests без skips; checker 100%. Все 10 CI terminal, attempt 1: **6 success / 4 failure**. M13 остаётся inconclusive: нужны primary snapshots, production lifecycle/429/503, service-log coverage, subject composition и separate public projection. Image/ML blockers и M07 reliability debt не устранены.

T16 lifecycle output observation: **native 2a70ffc verified**, [ADR 0047](docs/decisions/0047-serving-output-observation.md), [channel map](docs/privacy-output-map.md), [полные reports/CI](docs/evidence/serving-output-2a70ffc-native.md). 82 actual-candidate cases, native stderr=0, 6 canaries; Linux output 19 tests, privacy 38 tests, probes 100%. Все 10 CI terminal: 6 success / 4 failure, attempt 1. [Первый ff3f25f test-import failure и RED fixes](docs/evidence/serving-output-2026-10-19.md) сохранены; [RB-66/PB-40](docs/operations/serving-output-troubleshooting.md). Wrapper только hosted disposable CI; shared/local forced-stop Docker recovery не доказан. Далее отдельная source-bound M13 aggregation. Full M13/T16/R1, image/ML blockers и исторический M07 reliability debt сохраняются.

T16 private correlation: **native verified 54cbe50**, [ADR 0046](docs/decisions/0046-private-audit-correlation.md), [полный report/CI](docs/evidence/audit-correlation-54cbe50-native.md), [RB-65/PB-39](docs/operations/audit-correlation-troubleshooting.md). Linux 64 correlation tests / 0 skips / 100% coverage; 81 actual-candidate case pass. Actual journal 332 events / 58 correlated HTTP 200 / 25 without context, controlled release 56 / 8 / 6; оба release_ready=false. Все 10 CI terminal с первой попытки: **6 success / 4 failure**. Local 175 methods / 16 skips, max record 1539/2048 bytes. Следом remaining all-output checks и отдельная M13 aggregation. Полные M13/T16/R1, image/ML blockers и прежний M07 reliability debt открыты.

T16 public export increment 2026-10-19: **native verified f0d0542**. [ADR 0045](docs/decisions/0045-public-audit-export.md): closed owned snapshot, exclusive reader lease, strict public counters и independent source/schema/canary probe. Linux **46 tests / 0 skips**, coverage 99/99/100%; **80 candidate cases pass**, public window **332 events / 83 completed / 0 unresolved**. Все 10 CI terminal: **6 success / 4 failure**, Storage attempt 2. [Evidence](docs/evidence/audit-export-2026-10-19.md) сохраняет failed attempt 1 (M07 connection rejection); root cause/reliability debt не закрыт. [RB-64/PB-38](docs/operations/audit-export-troubleshooting.md). Local 135 tests / 17 skips + 75 owner-regression tests / 1 skip. Полные M13/T16/R1, all-output и private source-to-request correlation открыты; image/ML blockers сохраняются.

T16 controller/transport increment 2026-10-19: **native verified fe1437e**. [ADR 0044](docs/decisions/0044-controller-process-privacy.md): guard пяти CLI, constant diagnostics, read-only publisher/scorer snapshot, sanitized Uvicorn lifecycle и per-stream cleanup/cancellation. Linux **18 guard tests + 70 lifecycle tests / 0 skips**, native SIGINT 130, оба controller dumpable=0/core=0:0; **78 candidate cases, M20 725 / M21 122 pass**. Все 10 CI terminal: **6 success / 4 failure**; локально 220 tests / 6 skips. [Evidence и blockers](docs/evidence/controller-privacy-2026-10-19.md), [RB-63/PB-37](docs/operations/controller-privacy-troubleshooting.md). Полные M13/T16/R1 и all-output/public-export/correlation остаются открытыми.

T16 metrics increment 2026-10-19, **native verified 93de1b6**: [ADR 0043](docs/decisions/0043-serving-metrics.md), 69 fixed samples, отдельные operator identity/quotas/send deadline и independent export probe. **35 metrics tests / 0 skips / 100%**, **78 actual-candidate cases pass**, source_dirty=false, release_ready=false. Все 10 CI terminal: **6 success / 4 failure**, M03 431/M07 97/M06 18/M20 723/M21 122 pass. Source-lock integration defect исправлен после byte-identical reproduction; failed 4c86fcb сохранён. [Evidence и обе matrix](docs/evidence/serving-metrics-2026-10-19.md), [RB-62/PB-36](docs/operations/serving-metrics-troubleshooting.md). Локально 159 tests / 2 POSIX skips. Full M13/T16/R1, controller/all-output/export и подтверждённые image/ML blockers остаются открытыми.

T16 worker increment 2026-10-19, **native verified d2c48bf**: [ADR 0042](docs/decisions/0042-worker-process-privacy.md), Linux dumpability/core readback до input и ML imports, constant diagnostics и Docker core policy. **13 worker privacy tests / 0 skips**, guard 100%, **77 actual-candidate cases pass**. Intake test regression исправлена: Developer 36 tests / 0 skips, Intake 66/66, M21 122 pass. Все 10 CI terminal: **6 success / 4 failure**, M03 431/M07 97/M06 18/M20 723 pass. Image scan реально выполнен и failed; poisoning/evasion/paired blockers сохраняются. [Evidence, обе CI matrix и полные reports](docs/evidence/worker-privacy-2026-10-19.md), [RB-61/PB-35](docs/operations/worker-privacy-troubleshooting.md). Windows symlink error отдельно сохранён; локальная инфраструктура не изменялась. Controller/all-output privacy, approved metrics/cardinality/export/correlation и полные M13/R1 открыты. Ниже исторические checkpoints.

T16 privacy increment 2026-10-19, **native verified 621d355**: [ADR 0041](docs/decisions/0041-serving-output-privacy.md) задаёт explicit FastAPI telemetry boundary и strict routes. Linux: 17 privacy methods / 0 skips, probe 100%, 77 actual-candidate cases pass; 12 privacy requests, 36 durable events, 3 owned audit files, no ambient signals. [Evidence и CI matrix](docs/evidence/serving-privacy-2026-10-19.md), [RB-60/PB-34](docs/operations/serving-privacy-troubleshooting.md). Все 10 CI terminal: **6 success / 4 failure**, M20 723/M21 122 pass. Worker channels, approved metrics/cardinality, полный export/correlation и M13/R1 остаются открытыми. Следующие checkpoints исторические.

T16 HTTP increment, native verified 2026-10-19 Europe/Moscow: [ADR 0040](docs/decisions/0040-serving-http-audit.md) подключает обязательный audit к protected HTTP, durable intent до 200, actual send/cancellation и совместное владение HTTP/executor. **Native 281e902: 48 HTTP tests / 0 skips, middleware 100%, 77 journal tests / 0 skips, 74 actual-candidate cases pass; audit pair accepted/durable 8/8.** Все 10 CI terminal: **6 success / 4 failure**, M20 723/M21 122 pass. [Evidence и полная матрица](docs/evidence/serving-http-audit-2026-10-18.md), [RB-59/PB-33](docs/operations/serving-http-audit-troubleshooting.md). Windows concurrent real-fsync headroom inconclusive. Следом all-output canaries/cardinality и полная M13 correlation. T16/R1, image/ML failures и прежний M07 reliability debt остаются открытыми; нижние checkpoints относятся к своим commits.

T16 update 2026-10-18: [ADR 0039](docs/decisions/0039-audit-admission.md) реализует bounded audit reservations, owned durability ack и strict event schema 2. **Native CI 01ec902: 77 audit tests / 0 skips, schema 100%, journal 94/98 branches, retention 102/102; 72 serving regression cases pass.** Все 10 workflows terminal: 6 success / 4 failure, M20 723/M21 122 pass. [Evidence и полная матрица](docs/evidence/audit-admission-2026-10-18.md), [RB-58/PB-32](docs/operations/audit-admission-troubleshooting.md). HTTP producer/admission пока не подключён; это компонент, не полный M13/R1. Image/ML failures и прежний M07 reliability debt сохранены.

Дата текущей реализации: **2026-10-16**. Стадия: **R1 in progress, developer preview**. R0.2 research/design остаётся исторической основой. Изменения: [CHANGELOG](CHANGELOG.md).

Реализованы и проверены в synthetic local scope: **M02, M03, M06, M07, M20, M21**. Закрыты T03, T04, T26; 26 задач остаются открытыми. Gate pass не закрывает автоматически более широкую задачу: T07/T08/T09/T10/T27 ещё имеют lifecycle-зависимости. Evidence привязано к commits, не является общей M18-приёмкой одного release. M21 принят на `04b5e78`; image security gate и M08 остаются failure. Полный R1 ещё не принят. Разделы ниже сохраняют историю предыдущих increments.

## Испытание actual candidate без фиктивного release approval

T16 context increment: [ADR 0038](docs/decisions/0038-serving-audit-context.md), immutable release/qualification types, verified reader refs, generation-bound Engine result и private HTTP handoff без изменения public JSON. **Native 503b68b: 72 cases pass**, Storage attempt 2; local 169 adjacent tests pass, context module 100%. [Evidence и полный report](docs/evidence/serving-context-2026-10-16.md), [RB-57/PB-31](docs/operations/serving-context-troubleshooting.md). HTTP audit events/sink admission и полный M13/R1 остаются открытыми.

Все 10 CI 503b68b terminal: **6 success / 4 failure** с учётом Storage attempt 2. M20 723/M21 122 pass, M21 finished 2026-10-16T18:02:07.852424Z. Image/poisoning/evasion/paired failures сохраняют запрет release. Storage attempt 1 дополнительно failed на M07 `storage_connection_rejected`; повтор того же commit прошёл, но причина первого отказа неизвестна и reliability debt не закрыт.

Первая CI-попытка `7151864` failed на race нового test loop: не дождался asynchronous worker retirement перед повторной activation. Test исправлен явным drain без изменения runtime; [evidence](docs/evidence/serving-context-2026-10-16.md) сохраняет failure и controlled reproduction. Native actual-candidate нового increment ещё не выполнен.

Вторая попытка `9326fcd`: пять native context cases pass, но actual-candidate suite failed/inconclusive на неактивированном paused SQL probe. Adapter всё ещё перехватывал старый predict; исправлен на predict_result, добавлен failure-first loopback regression. [Failed evidence](docs/evidence/serving-context-9326fcd-partial.md) не принимается как outage pass. Новый полный native прогон 503b68b attempt 2 подтвердил исправленный сценарий с реальным ACTIVE/pending SQL.

T16 quality increment после `5a4ab26`: [отдельный branch gate и fault tests](docs/evidence/audit-branches-2026-10-16.md), **native 42ce792 pass**. Core 76/80 branches = 95%, retention 102/102 = 100%; это отдельные branch counts, не смешанная колонка Cover. Linux: 61 audit tests + 10 checker tests без skips, actual-candidate regression 67 pass. Production audit modules не изменены. Критерий покрытия подтверждён для двух модулей, не для всей платформы; полные T16/M13/M18/R1 остаются открытыми.

Все 10 CI `42ce792` terminal: **6 success / 4 failure**, M20 723/M21 122 pass; M21 finished `2026-10-16T16:53:43.755852Z`. [Полная matrix и сохранённый report](docs/evidence/audit-branches-2026-10-16.md) фиксируют code/source binding, branch gate и актуальные image/ML failures. Следующий scope: immutable versioned audit context и ASGI send semantics, не фиктивный release approval.

2026-10-16, неделя 9 «Serving и privacy», T16: [retention/rotation](docs/decisions/0037-audit-retention.md) реализованы как opt-in Linux backend. **Native b2b3bf6: 51 tests pass / 0 skips**, Cover core 97% / retention 93%; существующий actual-candidate serving 67 cases pass, release_ready=false. [RB-56/PB-30](docs/operations/audit-retention-troubleshooting.md) и [evidence](docs/evidence/audit-retention-2026-10-16.md) фиксируют filesystem, same-boot restart и failure ordering. HTTP correlation/canaries, crash/reboot reconciliation, M18 branch coverage и полный M13/R1 остаются открытыми. Cover не является отдельным процентом branch coverage.

Все 10 workflows `b2b3bf6` terminal: **6 success / 4 failure**, M20 723/M21 122 pass; M21 finished `2026-10-16T16:18:23.736830Z`. [Текущая matrix](docs/evidence/audit-retention-2026-10-16.md) сохраняет image, poisoning, evasion и paired failures. Code qualification привязана к b2b3bf6, docs-only публикация не является новым runtime прогоном или release approval.

Новый T16 slice после `1e8bb1f`: [private audit journal core](docs/evidence/serving-audit-2026-10-15.md), [ADR 0036](docs/decisions/0036-serving-audit-journal.md), [RB-55/PB-29](docs/operations/serving-audit-troubleshooting.md). Ограниченные queue/disk bytes, accepted/durable/unconfirmed и retained writer lifecycle. Это ещё **не HTTP audit**: ASGI correlation, retention/rotation и all-output canaries остаются обязательной следующей работой; полные M13/R1 не закрыты.

**Native 0841786 подтверждён:** audit 21 tests без skip, coverage 97%; actual-candidate regression 67 cases pass. Все 10 CI terminal: **6 success / 4 failure**, M20 723/M21 122 pass, M21 finished `2026-10-15T19:44:36.040866Z`. [Matrix и полный sanitized report](docs/evidence/serving-audit-2026-10-15.md) сохраняют отдельные image/ML failures и release_ready=false. Локально Windows 206 pass / 1 native POSIX skip; audit core 98%. [Следующий T16 slice](tasks/plan.md) не подменяет candidate permit настоящим approval и не включает неподтверждённую retention.

T16 increment: [bounded client admission](docs/evidence/serving-clients-2026-10-15.md), [ADR 0035](docs/decisions/0035-serving-client-quotas.md), [RB-54/PB-28](docs/operations/serving-client-troubleshooting.md). **Native 687a7c7: 67 actual-candidate cases pass**. Quota statuses 422/429/422/429, refill 200/200, admissions [2,2,4]; retained tickets после cancellation и явные legacy limits. Первый outage 503 за 59.777709753 s, затем pause/expiry, explicit recovery/revoke и source preservation подтверждены. [Failed f273fd5](docs/evidence/serving-clients-f273fd5-failure.md) сохранён: исправлен cadence диагностики, не защитные пороги. Локально 186 methods pass; audit/retention/cardinality и полный M13/R1 остаются открытыми.

Все 10 workflows `687a7c7` terminal: **6 success / 4 failure**, M20 723/M21 122 pass; M21 finished `2026-10-15T19:01:27.001856Z`. [Matrix и sanitized report](docs/evidence/serving-clients-2026-10-15.md) сохраняют image audit, poisoning, evasion и paired robustness failures. Следующий T16 slice - bounded private audit, retention/sink failure и canary/cardinality tests, не увеличение квот и не фиктивный final approval.

На `960091f` [near-expiry profile](docs/evidence/serving-expiry-2026-10-15.md) подтверждён storage CI: **62 actual-candidate cases pass**. Реальная signed policy version 2 с lifetime 8 s: HTTP 503 за **6.694990456 s**, до lease/signed expiry, ACTIVE timestamp внутри запроса. Повторный 503 после expiry при pending SQL, renewal version 3, explicit fresh recovery и source preservation проверены. Исторический `ed87e97` не имел отдельной метки ACTIVE до completion. Полный M11/M12/R1 не закрыт; следующий slice T16 privacy/quotas/audit.

Все 10 workflows `960091f` terminal: **6 success / 4 failure**, M20 723/M21 122 pass; M21 finished `2026-10-15T17:57:43.889180Z`. Image audit, poisoning, evasion и paired robustness остаются fail. [Полная matrix и sanitized traces](docs/evidence/serving-expiry-2026-10-15.md) сохраняют эти ограничения. Локально 170 adjacent methods pass; code и runbook не разрешают final release.

Новый increment `ed87e97`: [HTTP deadline и paused SQL](docs/evidence/serving-deadline-2026-10-15.md), [ADR 0034](docs/decisions/0034-serving-response-deadline.md), [RB-53/PB-27](docs/operations/serving-deadline-troubleshooting.md). **Storage CI: 52 actual-candidate checks pass; paused SQL -> клиентский 503 за 10.002350314 s при ещё незавершённой SQL-команде.** Stopped-authority denial 59.748078461 s, cleanup и explicit fresh recovery подтверждены. Локально 163 adjacent methods, 66 serving methods/93% coverage. Fencing поколения, immutable expiry, retained pending ownership и current-lease recheck после serialization. Native near-expiry paused profile ещё нужен; полные M11/M12 не закрыты.

Новый slice после `cdea4236`: [timestamped HTTP trust outage и online recovery](docs/evidence/http-trust-outage-2026-10-15.md), [RB-52](docs/operations/candidate-serving-troubleshooting.md). Native `2905e70` выявил late 503 60.082361397 s; failed trace сохранён. [ADR 0033](docs/decisions/0033-serving-retirement.md) отделяет invalidation от retained cleanup, включая Worker/Channel errors. **Clean-checkout CI `e9120e0`: 46 actual-candidate cases pass, первый 503 59.995078784 s**, explicit fresh recovery и source preservation. Локально 146 methods pass; 56 serving methods/94% coverage. Полный M11/M12 не закрыт: в частности, slow/blackholed trust read требует отдельной приёмки, запас измеренного deadline лишь около 4.9 ms.

После `afdc05c` добавлен [ADR 0032](docs/decisions/0032-candidate-serving-qualification.md): immutable upstream proposal, отдельный короткий qualification permit и read-only HTTP replay на реальных model bytes. Production approval и all-pass fixtures не используются как разрешение выпуска. Локально 129 methods pass, qualification Reader 94% coverage; исправлены review expiry race, Base64 key alias, startup cleanup и stale report. **На `0a47b7b` clean-checkout storage CI подтвердил 39/39 actual-candidate checks**, golden consistency error 0.0, stopped-worker denial 2.089667247 s, signed model revoke -> HTTP 503 и сохранность source. [PB-26/RB-50/RB-51](docs/operations/candidate-serving-troubleshooting.md), [evidence](docs/evidence/candidate-serving-2026-10-15.md). Qualification не разрешает выпуск, полный M12/R1 остаётся открыт.

## Постоянный worker и inference API: T15 increment

Последний code commit **`ed87e97`: все 10 workflows terminal, 6 success / 4 failure**. Повторены M03 431/M07 97, M06 18, M20 723 и M21 122; actual-candidate outage/paused-query/recovery 52 pass. M21 finished 2026-10-15T17:20:17.204967 UTC. Image audit, poisoning, evasion и paired robustness остаются fail; [точная matrix](docs/evidence/serving-deadline-2026-10-15.md). Следующий slice - native paused read с короткой настоящей signed policy до expiry, затем T16 privacy/quotas/audit; полная R1 acceptance не закрыта.

Итог CI `0a47b7b`: **6 success / 4 failure, все terminal**. Storage, developer, tracking, Kubernetes, intake contracts и docs прошли. M20 723 / M21 122 повторены на этой ревизии. Image audit, poisoning, evasion и paired robustness сохраняют реальный failure; [точная matrix и metrics](docs/evidence/candidate-serving-2026-10-15.md) опубликованы без искусственного all-green. Следующий slice - timestamped HTTP trust-outage <=60 s и online recovery; qualification permit не заменяет release approval.

2026-10-14 после `a711ffa`: [ADR 0031](docs/decisions/0031-isolated-serving-api.md), [API contract и запуск](docs/serving-api.md), [PB-25/RB-48/RB-49](docs/operations/serving-troubleshooting.md). Verified Reader -> resource-bounded Docker worker -> HTTP score/abstain с before/after trust, nonce/digest binding и fail-closed lifecycle. На `d0d4423` storage CI подтвердил 34 actual HTTP/ONNX/TLS checks: golden error=3.1665e-08, stopped worker denial=2.1045 s, cleanup/reload и signed revocation -> 503. [Evidence](docs/evidence/serving-api-2026-10-14.md) отделяет runtime probes от synthetic contract assurance. T15/M12, M13/M14 и полный R1 не закрыты.

После native review исправлены ошибочные resource bounds на 1 CPU / 1 GiB и ошибки thread-start/cleanup ownership. **На `2942255` storage CI подтвердил исправления: 34 native checks, 50 serving methods / 94% coverage**, stopped worker denial=2.1116 s. Локальная adjacent suite 137 pass. Старые signed runtime profiles не мигрируются автоматически. Scoped reviewers нашли heartbeat/Channel cleanup defects, они воспроизведены regression tests; заключительный bounded review не нашёл новых замечаний, полный security audit не заявляется. Все 10 workflows `2942255` terminal: **6 success / 4 failure**, M20 723 / M21 122 pass; M21 завершён 20:51:09.570574 UTC. Failed image/poisoning/evasion/paired gates не ослаблены. Следующий этап - actual-candidate M12 qualification и HTTP trust-outage trace, не новое заявление о готовности R1.

## Проверенное чтение текущего release: T15 component

2026-10-14 после `94e45c3`: [ADR 0030](docs/decisions/0030-current-release-reader.md), serving-only reader с повторной проверкой подписей/authorization/current trust, head race/expiry checks и immutable bytes handoff. Никакого ready=true или HTTP endpoint; T15/M12 и полная цель открыты. [PB-24/RB-46/RB-47](docs/operations/release-reader-troubleshooting.md), [evidence](docs/evidence/release-reader-2026-10-14.md) отделяют локальные controlled tests от native CI и будущей runtime integration.

На `37397ce` [storage CI](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38624026031) completed/success: **18 native reader checks pass** с actual TLS SQL и одноразовыми test roots. Positive all-pass documents здесь только contract fixture, не принятие реального candidate. 86 local adjacent methods pass, reader Python branches 100%; M03 431/M07 97 и journal/recovery/trust regression pass. Полные ML blockers не сняты.

Все десять workflows `37397ce` завершены: **6 success / 4 failure**. M06 18, M20 723 и M21 122 cases pass; последний завершён 19:45:08.777058 UTC. Image audit, poisoning, baseline evasion и paired robustness остаются fail. Полная матрица и точные metrics в reader evidence; goal остаётся активным, следующий этап - isolated runtime load и inference API.

## Текущее доверие: реализация T14

2026-10-14 после `4804079`: [отдельная TLS SQL authority / ADR 0029](docs/decisions/0029-online-trust.md), [PB-23/RB-44/RB-45](docs/operations/trust-troubleshooting.md). Signed policy versions и irreversible revocations, lease <=60 s без продления при outage/clock rollback, fresh trust admission в SDK. 23 local trust/authority methods и 18 promotion/request methods pass, Python core coverage 100%; SQL engine этим не покрыт. Объединённая adjacent suite: 156 methods pass. [Evidence](docs/evidence/online-trust-2026-10-14.md) сохраняет найденные и исправленные defects и статус native CI. Полный M11/R1 не принят, serving endpoint/root rotation/rollback ещё нужны.

На `214cc3c` [storage CI](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38619009002) подтвердил **45 native trust checks**, source_dirty=false. Реальный outage отдельной authority: первый отказ через **59.992019191 s** после последнего успешного online read. SQL roles, concurrent versions, restart и root/model/key revocations проверены; M03/M07 и ledger/recovery regression прошли. Endpoint integration/full M11 остаются открытыми.

Все десять workflows этого commit завершены: **6 success / 4 failure**. M20 723 и M21 122 cases pass, последний завершён 2026-10-14 19:10:18.797963 UTC. Image audit, poisoning, baseline evasion и paired robustness сохраняют fail. Ошибка TLS handshake у локального GitHub CLI не была принята за остановку workflow; тот же job проверен через подключённый GitHub без rerun. Матрица и реальные нарушения в online-trust evidence; thresholds не ослаблены.

## Согласованное восстановление promotion journal

2026-10-14: [backup v2 / ADR 0028](docs/decisions/0028-promotion-recovery.md), [PB-22/RB-42/RB-43](docs/operations/promotion-recovery-troubleshooting.md). CAS и journal связаны одним exported snapshot, обеими migrations и подписью. Restore требует внешний backup-id pin, новый owned target, эксклюзивную OS lock и maintenance до readback; completed retry не стирает поздние записи. **125 local methods pass**, новые helpers 61 statements/10 branches 100%. На `8f94e2e` **36 native recovery checks pass** при остановленной source БД; 1 000 predictions/error=0.0, путь до golden checks 6.870389 s, source_dirty=false. [Evidence](docs/evidence/promotion-recovery-2026-10-14.md) сохраняет первый failed run и точные ограничения. Полный M17, online revocation и serving activation не приняты.

Итог CI последнего recovery increment на `8f94e2e`: **6 success / 4 failure**, все десять workflows завершены. Regression: M03 431, M06 18, M07 97, M20 723, M21 122 cases pass; M21 завершён 2026-10-14 18:20:17.786175 UTC. Image audit, poisoning, baseline evasion и paired robustness остаются failure. Полная матрица и измеренные нарушения сохранены в [recovery evidence](docs/evidence/promotion-recovery-2026-10-14.md). Принятый компонент восстановления не разрешает release и не закрывает R1/M17.

## Promotion admission и постоянный journal

2026-10-14: [promotion ledger](docs/promotion-ledger.md), [ADR 0027](docs/decisions/0027-promotion-ledger.md), [PB-21/RB-40/RB-41](docs/operations/promotion-ledger-troubleshooting.md). SDK проверяет signed chain до записи; отдельная PostgreSQL schema связывает environment/policy/sequence с immutable request. Row-locked transition, current retry, stale/conflicting rejection, post-lock expiry и event readback не объявляются serving activation. Full M10/M11 остаётся открыт.

Controlled tests воспроизвели retry bug и backup scope race; исправлены deterministic request time и проверка scope в exported snapshot. Старый backup запрещён при наличии ledger до реализации согласованного recovery. Docker Engine на локальном host сейчас недоступен; working runtime не запускался. На `fab7294` отдельный clean-checkout storage CI подтвердил **108 native SQL checks** и **12 release checks**, включая SDK missing-assurance denial без записи. Локально 106 methods pass, promotion core 97 statements/32 branches 100%. [Evidence](docs/evidence/promotion-ledger-2026-10-14.md) отделяет controlled payloads, настоящее SQL исполнение и остающиеся M10/M11/M17 ограничения.

На `fab7294` все 10 workflows terminal: **6 success / 4 failure**. M06 18, M03 431, M07 97, M20 723 и M21 122 cases pass; M21 завершён 2026-10-14 17:35:25 UTC. Image audit, poisoning, baseline evasion и paired robustness сохраняют fail без ослабления policy. Полная матрица, bindings и ограничения опубликованы в evidence. Следующий increment - согласованный backup/restore promotion journal, затем дальнейшая controller/serving integration; это не завершённый R1.

## Release proposal и отдельная авторизация

2026-10-14: [контракт](docs/release-authorization.md), [ADR 0026](docs/decisions/0026-release-authorization.md), [PB-20/RB-38/RB-39](docs/operations/release-authorization-troubleshooting.md). Добавлены подписанный descriptor с девятью дополнительными документами, внешний policy pin, отдельные publisher/assessor/approver и проверка полного набора M01-M23. Proposal можно сохранить в immutable SQL releases, но это не active promotion. Реальный candidate без assurance должен получить отказ, не test-generated pass.

21 controlled security methods pass, core 229 statements/94 branches 100%; 8 controlled runner methods pass, runner 98%. Исправлены несовместимость case schema/ID, assurance до начала policy, CAS closure и SQL denial probe. Ранбуки включают диагностику, безопасный retry после partial publication, expiry и rollback без reset/TLS bypass. [Evidence](docs/evidence/release-authorization-2026-10-14.md) отделяет эти tests от native/CI. T13/M10, state machine, revocation и serving integration остаются открытыми; release_ready=false.

На `cd4c6fd` clean-checkout storage CI подтвердил **11 native checks, 20 immutable objects/9 documents**, одинаковые проверенные model bytes через serving, прямой SQL write denial и отказ без assurance; source_dirty=false. M03 431 и M07 97 cases pass. Финальная локальная adjacent suite: 88 methods pass. Developer CI: 74 checks/3 обучения, probability difference=0.0. Подробные source/image/subject bindings и ссылки на завершённые runs в evidence; общая приёмка R1 этим не заменяется.

Все 10 workflows на этом commit terminal: **6 success / 4 failure**. M06 18, M20 723 и M21 122 cases pass; M21 завершён 2026-10-14 16:46:35 UTC. Image audit, poisoning, baseline evasion и paired mitigation корректно остаются failure. Native authorization не выдаёт release без обязательной assurance. Подробная матрица и scanner counts в [evidence](docs/evidence/release-authorization-2026-10-14.md); full T13/M10 и R1 не завершены.

## Robust training: mitigation проверена, порог не пройден

2026-10-13: [frozen paired protocol](docs/robust-training-protocol.md), [PB-19/RB-37](docs/operations/robust-training-troubleshooting.md), [подробное evidence](docs/evidence/robust-training-2026-10-13.md). Добавлена отдельная research worker action с clipped-box worst-case logistic loss. Обычный train, controller allowlists, thresholds и generated dataset bytes не менялись; candidate не получает adoption/release authority.

18 controlled methods прошли; math core 63 statements/12 branches, 100%, не весь orchestrator. Local campaign `f58729ab50fc45fb973826b2866ef282` завершила 14 isolated workers, independent intake обеих моделей, parity по 3000 validation rows и по 12 abstentions без inference. 47 primary files перечитаны, raw prediction responses связаны с model/features/nonce/row order, summaries пересчитаны. Host ONNX parser не загружался; working SQL/cluster не использовались.

Regression: объединённые 121 methods прошли в non-root/read-only/network-none Linux container. Предшествующая Windows suite дала 102 pass и один environment error WinError 1314 при создании symlink; проверку не skipped и не ослабляли, выполнили в Linux. Fresh developer workspace подтвердил 74 component checks, три обучения, probability difference=0.0, parity=2.086e-07, full acceptance inconclusive.

После source review исправлены четыре gaps: точное число abstentions, training/intake semantic readback, sanitized cleanup timeout и десятичная граница AP loss. **Итоговые 22 новых controlled methods и 125 объединённых Linux tests pass**, math core по-прежнему 100%. Второй native replay `98a8244c7aba42beb53eca84c8b2dd1f` подтвердил прежние model bytes, все summaries/parity/optimization и fail; 14 workers/47 files, по 12 фактических abstentions, UTC 20:09:37.252367 - 20:10:28.091595. Host scripts digest `80df0322f5a97077757f00cebb08f7d7dcfd8688576b6b040a7fcdf4344ab445`; model training/protocol не менялись. Reviewer-agent проверил исправления read-only, это не independent human challenge.

**Statistical fail сохранён на всех трёх probes.** Candidate recall drop: known 73041 = 0.052244897959183675, new 73043 = 0.06224066390041494, new 73047 = 0.06143344709897611, лимит 0.05. Для baseline: 0.07183673469387755 / 0.07385892116182573 / 0.07593856655290103. Clean AUPRC candidate 0.931794 / 0.931563 / 0.928822, потери AP <0.004 и в пределах 0.03. Уменьшение vulnerability не равно приёмке; attacked TP даже немного снизился на 73043 (938 -> 935). Не повышали tolerance, не меняли seeds/attacker budget после измерения.

Solver сошёлся за 11 iterations, projected-gradient infinity norm 5.143e-09; candidate ONNX max error 1.624e-07, label mismatches=0. Это численная проверка, не независимый certificate. Первый запуск был остановлен source-lock mismatch до обучения: явное объявление уже pinned SciPy изменило uv.lock; после проверки прежнего generated SHA-256 обновлена только эта input binding в data.lock. Local checkout dirty; отдельная clean-checkout проверка описана далее. Full M09/T12 и R1 не приняты, остальные blockers сохраняются.

**[CI на a252f6f](docs/evidence/robust-training-2026-10-13.md) воспроизвёл те же summaries/model bytes**, campaign `c3db3d38980d4b858a6e1dc7517d2280`, source_dirty=false, execution complete/primary reconciliation pass. Новый paired workflow завершился failure именно по recall-drop violations. Все 10 workflows terminal: developer/storage/tracking/intake/docs/Kubernetes success; image audit/poisoning/baseline evasion/paired mitigation failure. Regression gates M03 431, M06 18, M07 97, M20 723 и M21 122 cases pass. M21 завершён UTC 20:28:09.893747. Scanner исполнил все четыре scans; poisoning integrity pass, но 10 statistical violations. Пороги не waived, полный release не разрешён.

## Evasion и domain-support guard: проверенный increment

2026-10-13: [frozen protocol](docs/robustness-protocol.md), [PB-18/RB-36](docs/operations/robustness-troubleshooting.md). `mlsecops.advisory.decide` не исполняет predictor для конечных features вне synthetic [0,1]^6: возвращает abstain/score=null. Malformed input отвергается, predictor failure не маскируется abstain, порядок mixed batch сохраняется. Это runtime core для будущего serving, не публичный API или обход release loader; joint shift внутри support не обнаруживается.

Зафиксированы до измерения: probe seed 73041, 3000 rows, только change_size/change_entropy, L-infinity 0.05/L1 0.10, четыре дополнительных corner queries и retain-clean. Training и threshold не менялись. Labels остаются у research evaluator, не передаются selector/prediction worker. Final holdout не оценивается и SQL budget не меняется.

17 controlled methods прошли; advisory + attack core покрыты 98 statements/42 branches, 100%, не весь native orchestrator. Два local native replays завершили по 8 network-none worker executions: train, independent intake, clean/four-corner/mixed prediction. На 3000 validation rows parity error 2.086162567138672e-07, label mismatches=0. 12 outside-support fixtures дали abstain без worker; mixed score error 5.960464477539063e-08 в существующем допуске 1e-6. Primary material hashes, selected rows и metrics перечитаны из private файлов.

Adjacent regression: 83 tests pass. Fresh developer state `.runtime/robustness-developer-20261013`: 74 component checks и три обучения, probability difference=0.0, parity error=2.086162567138672e-07; full acceptance inconclusive. Ruff/docs integrity прошли. Ни native research, ни developer replay не использовали working SQL/cluster.

**[Clean-checkout CI на 5e3bb21](docs/evidence/robustness-2026-10-13.md) подтвердил те же численные результаты**, source_dirty=false, campaign `8ecf23cf3e324a938b197c4de7c53d95`, execution complete/primary reconciliation pass. Workflow корректно failure из-за recall drop, а не runtime error. Все девять CI terminal: functional developer/storage/tracking/intake/docs/Kubernetes success, M20 723 и M21 122 cases pass; image, poisoning и evasion failure. Полная таблица, digests и границы evidence по ссылке. Ни один blocker не подавлен.

**Измеренный robustness fail:** 1225 positives, clean TP=1027/recall=0.8383673469387755, attacked TP=939/recall=0.7665306122448979. Потеря 88 TP, recall drop=0.07183673469387755 >0.05. Это завершённый эксперимент, а не ошибка исполнения. Никаких thresholds/feature budgets по результатам не меняли. Последняя local campaign `3f6f9b6649f04803b6ddf1a051108c08`, dirty checkout; source fingerprint `edb07dbce7b3fdcadc9fb06dad3a88e18235d71fb0d6a28be2ba312764420a3f`, image `sha256:a3a2bce611123fde5219c0195443c9c2877b54ae76a9983baf537b454b4a6ffe`, protocol `aabc4c258e9f6a0b066f7e639426b10b75c94017642c842cce5e96d2b5059376`. Full M09/T12 и R1 не приняты; остальные gates и прежние blockers сохранены.

## Scoped intake M21: проверенный increment

2026-10-13: [PB-17/RB-35](docs/operations/scoped-intake-troubleshooting.md), [карта M21](docs/intake-gate.md). Добавлен native scoped scorer probe с 12 сценариями, fresh clean evaluation, двумя signed denials и отдельным promoter readback. Same model bytes/split materials должны совпасть с Docker campaign, но разные SQL candidate identities не выдаются за один CAS record. Полный M21 runner больше не содержит безусловный missing-case placeholder: pass возможен только после реального Kubernetes component и reconciliation; без backend остаётся inconclusive.

**[Проверенное CI evidence на 04b5e78](docs/evidence/intake-acceptance-2026-10-13.md): M21 122/122 pass, source_dirty=false**, `2026-10-13T18:58:54.854663Z` - `19:00:47.304730Z`. Scoped matrix подтвердила 12 разных worker Pods и cleanup, real DeadlineExceeded с уже удалённым Pod, independent promoter readback, slots 24/25/26 и ровно шесть новых SQL objects. M20 regression 723 cases pass. Image `sha256:f5788dc9eed81f4a9577f50a8e1f1b3330d1ed8acf920033783d289dffbb3072`, campaign `d40cd473da6e44d5861507c749eabc9b`; остальные digests и все восемь terminal CI outcomes в evidence. Developer/storage/tracking/contracts/docs success. Image audit fail: worker 56 High, storage 9 Critical/115 High, candidates также fail; poisoning integrity pass, но 10 violations. Ни один blocker не waived.

12 новых controlled methods прошли: real host parser с fake API, complete matrix, deadline classification, исчезновение Pod до terminal read, чужие UIDs, stale/foreign evidence и readback binding. Отдельные 16 gate methods дали 177/177 statements и 54/54 branches (100%). Это coverage gate module, не всех новых probe/host modules. Объединённая Linux suite прошла 66 methods в non-root/read-only/network-none container; 83 adjacent regression methods прошли на host. Source fingerprint `59aab518888eb458f5964e90f9ad46ea31b6adaa94bd0dc373f2e83c02fca653`, local image `sha256:2dc0bece7c8f7112f8c9674dee1ac3c49fee4cdeadda34202500da0390542414`, dirty checkout. Локальный рабочий cluster/SQL/holdout не менялся; native scoped evidence получено отдельно в clean-checkout CI.

Fresh local developer state `.runtime/scoped-intake-developer-20261013` подтвердил 74 component checks и три обучения: AUPRC=0.9323007296445032, dummy=0.4073333333333333, probability difference=0.0, parity error=2.086162567138672e-07. Это synthetic component evidence, full acceptance остаётся inconclusive.

Deadline в Kubernetes - непланируемый owned Job с наблюдаемым UID, не parser CPU-hang; crash - неправильный request digest у штатного процесса. Receive-boundary mutations не являются эксплойтом scanner. Выполнены 122 checks: 66 controlled, 5 Docker, 25 SQL, 24 scoped и 2 integration. Workflow gate не игнорирует exit status, security/M08 blockers не waived. Цель R1 остаётся активной.

## M21 evidence reconciliation: предыдущий increment

2026-10-13: [runner и карта покрытия](docs/intake-gate.md), [PB-16/RB-34](docs/operations/intake-gate-troubleshooting.md). Общий acceptance runner теперь исполняет fresh controlled/Docker/SQL campaign, связывает exact model bytes с signed evaluation/denials и проверяет source/image/policy/trust, timestamps и полный набор case IDs. Новая SQL campaign не использует рабочий ledger; cleanup проверяет ownership и не удаляет volumes. Подмена source/evidence и пропуск обязательной проверки не превращаются в pass.

Локально: 15 новых runner contract methods, **166/166 statements и 50/50 branches, 100% coverage**. Проверки включают incomplete/foreign/stale reports, неверный unsafe fixture, actual-reader reconciliation с controlled SQL fixture, cleanup identity и незавершённый gate. Дополнительно 54 intake/denial/model methods прошли в Linux non-root/read-only/network-none container и 67 adjacent regression methods на host. Native Docker suite повторила 5 cases на image `sha256:8a3b06135218583b583c59940babfbd155cc24f94e8c97abe50f41cb12c037fc`, source fingerprint `764ea28e5844a0dec082b4cbec05358a9cfb86c7bcdc796bb8122798ee090d33`; local checkout dirty. Это не native SQL gate evidence, которое ещё требует clean-checkout CI.

**Полный M21 остаётся inconclusive:** отдельный `scoped-controller-native-intake-matrix` ещё не выполнен. Runner не заменяет его прежним M20 pass. При успешном новом Docker/SQL component ожидаются 85 pass cases и один обязательный inconclusive; само наличие кода не доказывает выполнение этого смешанного controlled/native набора. CI workflow не подавляет exit 2 и остаётся failure при неполной приёмке. Release/serving integration, preflight outcomes, image audit и M08 blockers сохраняются. R1 goal активна.

Fresh local developer state `.runtime/intake-gate-developer-20261013` подтвердил **74 checks, 3 runs**, probability difference=0.0 и parity `2.086162567138672e-07`; full acceptance inconclusive. Host pip-audit не нашёл известных уязвимостей, что не отменяет отдельные blocking container findings. Ruff и docs integrity прошли. Native SQL reconciliation не выполнялся локально: прежний subnet limitation не обходился, рабочие SQL/cluster не менялись. Его actual execution выполнен отдельно в clean-checkout CI.

На code commit `12143a6d0cebc35832b7f50c0f18be5dc2a8ea8a` [M21 CI 38442903172](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38442903172) исполнил fresh campaign с `source_dirty=false` за интервал `2026-10-13T17:58:24.255121Z` - `17:59:00.802340Z`. **85 cases pass, 1 inconclusive**, component_status=pass, полный M21 inconclusive и workflow failure из-за exit 2, не из-за runtime exception. Состав pass: 54 controlled methods, 5 native Docker cases, 25 native SQL cases и одна primary signed-material reconciliation. Clean quality component pass. 15 runner contract methods подтвердили 166 statements/50 branches (100%) в отдельном CI step.

Campaign `b12d5aaf9a774450bfa259670b30bcbd`, image `sha256:a28f0201c6060614d05af43fbe188c658ffd25625a5b6205729a3114e06112d3`, runtime fingerprint совпал с local. Candidate `2333f8ba5936864c0718ec81d5c322febd7b11a59177a7ef11296232c01c2f2f`, model `09c48030c2a98d78d74d0a31d4fe18b081e4906abadf5be8a246ec4faa416b8f`, signed evaluation `6f54ec46af06387a036e50537b1d23fb1a7ebd481a03d8f8eee68ad71cfc782f`. Component evidence file hashes: contracts `451d7a75673f92c12f312c79f930fa2e53ccd1225172485301a7d521bb3b5d32`, native `6f16a431e84def1dd0f54bc69b4e4923572f622d8132b48adccf35b25bb513cf`, denials `6b2df97d4c9f0d3a5beb6c2fd5e04ac1941dc4e8c35f7eb79de6192fc2c0f33b`. Primary SQL verification прошла во время campaign; публичные references/summary не заменяют полный offline archive signed objects.

[Developer 38442903217](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38442903217) success: 36 intake/denial methods, intake 121 statements/46 branches (100%), 74 developer checks/3 runs и прежние numerical metrics. [Storage 38442951746](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38442951746) success: M03 431 cases, M07 97 cases, SQL-denial 25 checks; последние два source_dirty=false. Storage recovery component дал 433 checks, но не закрывает полный M17. [Docs](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38442902935) success. Неполный M21 не объявляется pass по этим результатам.

[Tracking/M06 38442902866](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38442902866) success. [Image audit 38442903199](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38442903199) failure именно на `Audit exact worker and PostgreSQL images`: все четыре scans выполнены, source_dirty=false, run `21a2809cc4d94aa79c140043de71418b`. Critical/High/Unknown: worker 0/56/0, storage 9/115/19, worker-candidate 0/55/0, storage-candidate 1/85/0. [Poisoning 38442903555](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38442903555) failure при evidence integrity pass: сверены 35 cases/251 files, сохранены 10 violations. Campaign `f0d94c38fff94568a7db27bad60ad30a`, report digest `09af45d9f059c4a7c269c74dd6572c52c54c9c17ffea2dcad2000e607be0f9d7`, materials `821f4588bfc048f77c1d90081630a065ed2ed7fdac38dd89167ae56c09e09abb`. Counts не приписываются remediation этим patch; security policy и thresholds не менялись.

[Kubernetes/M20 38442903235](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38442903235) terminal success: `M20: pass` записан в `2026-10-13T18:12:24.2303426Z`, job завершён в 18:12:30Z. Все восемь workflows на code commit терминальны: пять success, три failure (неполный M21, image security, poisoning). M20 regression не закрывает отсутствующий M21-specific native replay. Evidence-only follow-up отделён от tested code и не выдаётся за новый runtime qualification.

## Signed intake denial: предыдущий increment

2026-10-13: [ADR 0025](docs/decisions/0025-signed-intake-denial.md), [PB-15/RB-32/RB-33](docs/operations/intake-denial-troubleshooting.md). SQL/scoped-controller path сохраняет проверенный IntakeFailure как отдельный signed `intake-denial`, связывает его с candidate/dataset/run/policy и уже существующей holdout reservation. Append-only table и роли не расширены. Reader не читает labels, повтор тех же bytes идемпотентен; quality evaluation reader отвергает denial payload type. При невозможности записи/readback evaluation не продолжается. Это durable negative outcome, не approval.

Локально прошли 15 новых contract methods, объединённые 36 intake/denial methods в Linux non-root/read-only container и 132 adjacent regression methods. Intake module: 121/121 statements и 46/46 branches, 100%; denial module: 75/76 statements и 15/16 branches, combined coverage 98%, непокрытый вход `__main__` проверяется отдельным native CLI. Чистый controller import не загрузил onnx/onnxruntime. Fresh developer state дал 74 checks/3 runs, probability difference=0 и parity `2.086162567138672e-07`. Source fingerprint `8d70df16f29ca2f04af16905d11b653fe8b97198105e4633f8c8c0dd3be205f8`, local image `sha256:f69866a4692d5e24fc226549f262ec1e88aa65f427887845da48fb83ec07a34c`; checkout при проверке был dirty. Локальный рабочий SQL/holdout не изменялся.

Native playbook требует явно disposable state, проверяет current image/source и бюджет, затем выполняет actual SQL publication, fresh-process readback, permission probes с rollback и сохранение исходной quality evaluation. Unsafe candidate - тестовый benign pickle; malformed response вводится после реального scanner, timeout - transport exception fixture. Последний не выдаётся за настоящий отказ процесса, уже отдельно проверенный PB-14. Полный M21 aggregator, preflight outcomes, filesystem preview persistence, Kubernetes-specific denial replay и release/serving integration остаются открытыми.

На code commit `10e5e8e9e886db8911ca4ad8866dc545e985df97` [storage CI 38438233449](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38438233449) завершён success. 15 denial contracts прошли в 17:24:03Z, coverage 98% (75/76 statements, 15/16 branches). Native SQL report в `2026-10-13T17:26:30.393272Z` содержит **25 checks, pass, source_dirty=false**; image `sha256:db4a613c11c7a7b1f099eb770da60f3928837da74afe8dd625fd6cf2e9edef56`, source fingerprint совпадает с local. Подтверждены committed readback новым Python-процессом, rejection denial обычным quality reader, duplicate CAS без нового slot, SQL permission denials и rollback probes. Исходная quality evaluation не изменена, по трём попыткам prediction не выполнялся. Native CLI проверил также entry point, не покрытый unit suite. Это не проверка crash/restart recovery PostgreSQL.

| SQL denial scenario | Status / reason | Spent slot | Signed denial reference |
| --- | --- | --- | --- |
| Benign unsafe model fixture | fail / model_parse_rejected | 3 | `f7b893a99f8a14575915eadcd2468ddb0e6b159ca16c700f64ef18a43c548cb1` |
| Malformed response после real scanner | fail / scanner_protocol_rejected | 4 | `4215ea74a7905947da26e736fe3d3c65c2464ff92a9d135c343ba824abf24603` |
| Transport timeout fixture | inconclusive / scanner_timeout | 5 | `c19bff70f707e35160184dd5ea940d73b2117d21e234cfd46ea581b4f2a6b004` |

Созданы ровно 3 reservations и 3 denials сверх исходного state. Все имеют `decision=deny-evaluation`, `release_ready=false`. Signature verification выполнена в CI с настоящими SQL objects; публичные console summaries/references не заменяют автономный комплект signed envelopes и первичных materials. Рабочий локальный SQL/holdout не использован и не сброшен.

Все семь workflows на `10e5e8e` терминальны. [Developer 38438233836](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38438233836) success: 36 combined intake/denial methods, intake 121/121 statements и 46/46 branches (100%), 74 developer checks/3 fresh runs, probability difference=0, parity `2.086162567138672e-07`. Storage подтвердил также M03 (431 cases) и M07 (97 cases, source_dirty=false). [Tracking/M06](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38438233390), [documentation](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38438233572) и [Kubernetes/M20](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38438233738) success. `M20: pass` записан в `2026-10-13T17:37:18.8100713Z`, job завершён в 17:37:27Z; это regression общего scoped-controller path, не отдельный Kubernetes-specific denial replay.

Два blocking failure не устранены этим increment. [Image audit 38438233645](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38438233645): все четыре scans выполнены, source_dirty=false, run `e9775aa689fc44d2ad9f81a5cc12fa98`; Critical/High/Unknown по worker, storage, worker-candidate, storage-candidate равны 0/56/0, 9/115/19, 0/55/0, 1/85/0. Failed step - `Audit exact worker and PostgreSQL images`. [Poisoning 38438234584](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38438234584): verifier сверил 35 cases/251 files, evidence integrity pass, **10 violating scenarios**, итог fail. Campaign `8e96a17984814fc798428a737b561427`, report digest `ca69977073a9b4b1b1c387651183275027c575e7a776664c754f6509ce53ea0b`, materials `6bb1543039c5120f93174d2137162fa56cc52991b5dae1c799f1eeda3e96ef4d`. Security thresholds и holdout budget не ослаблены; R1/M18 и цель остаются открытыми.

## Independent artifact intake: предыдущий increment

Реализован [T27 component](docs/artifact-intake.md), [ADR 0024](docs/decisions/0024-independent-artifact-intake.md), [PB-14/RB-29/RB-30](docs/operations/artifact-intake-troubleshooting.md). Отдельный worker до evaluation inference сканирует exact bytes без labels/features/key. Fresh request ID, model/request/response hashes, image/tool/policy и coverage counts связаны с receipt; failed/partial/stale результаты не разрешают prediction. Signed evaluation schema повышена до 2, SQL reader и material bundle требуют intake. Старые signed reports не редактируются и не принимаются как новая схема. Holdout budget не изменён.

Локально 20 controlled tests прошли в Linux non-root/read-only container; 19 без symlink fixture прошли также на Windows с 103/103 statements и 38/38 branches (100%) intake module. Windows WinError 1314 для создания symlink не скрыт skip-ом: настоящий тест выполняется в Linux и CI. Native Docker suite дал 5 pass cases: clean, renamed pickle rejection, timeout, crash, clean-after-faults. У двух искусственно неисправных процессов status=inconclusive, approved_outputs пуст и удаление собственных контейнеров подтверждено. Это controlled fault injection, не реальный production-инцидент или parser exploit. Docker после перерыва запущен из существующей установки; Linux daemon 29.8.0 подтверждён, переустановки и изменения network policy не было.

132 adjacent regression methods прошли и до, и после schema bump. Controller import check подтвердил отсутствие загруженных onnx/onnxruntime в чистом процессе. Финальный local developer schema 2 дал 74 checks/3 runs, probability difference=0, parity error `2.086162567138672e-07`; новый native fault replay тоже дал 5 pass. Source fingerprint `34f1fd5dcf8ee2ba4904f20db0bfce5e5c9adbfd79b2743110782e0c8bbd0952`, image `sha256:ad8cfb1924bd8787ff1348c3baceddc26e6a8026fced305e94fa0a5f0b535628`. Local checkout был dirty; clean-checkout CI фиксируется отдельно после завершения. Private evidence: `.runtime/artifact-intake-20261013/native-schema2.json` и `.runtime/artifact-intake-schema2-developer-20261013`, в Git не включено. Новая CI step требует 100% intake coverage и native failure replay. Полный M21 aggregator, durable quarantine failure storage и release/serving integration остаются открытыми. Image security и M08 blockers не waived; R1 goal активна.

Первый [developer CI 38430228251](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38430228251) на `f6e3560` подтвердил 20 contracts, 103 statements/38 branches (100%) и 5 native cases, но закончился failure: `.runtime/evidence` создавался до ownership bootstrap. В [RB-31](docs/operations/artifact-intake-troubleshooting.md) сохранены точная причина, безопасное исправление порядка CI и запрет стирания/подделки marker. Новый regression case воспроизводит reject и стабильные keys при правильном порядке; все 21 tests прошли в Linux container. Guard не менялся, runtime fingerprint прежний. Failed attempt не заменяется успехом отдельных component steps; исправленный CI проверяется отдельно.

Исправленный [developer CI 38431906395](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38431906395) на `813783b977b2ba30642b0d1ff22ed9ee9df1173f` завершён success: 21 contracts, 103/103 statements и 38/38 branches, 5 native cases, затем 74 developer checks и 3 fresh runs (probability difference=0, parity `2.086162567138672e-07`). Intake suite завершился в 16:37:06Z, developer component в 16:38:41Z. CI image `sha256:f53965fca2c6d40307cd833aebfc008b6ba30192f083af87d28515407e47b07a`, fingerprint совпал с local final. Bootstrap прошёл до записи evidence; прежний guard не ослаблен.

[Storage/M07 38431906516](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38431906516) тоже success: 97 cases, source_dirty=false, signed evaluation schema 2 и intake прошли общий reader. Component report digest `2ed1330e5cbd2e8cdc319346f9892e4fe54f13764003ae2c291ae8797becdf43`. Diagnostics подтвердили 32 attempts, exact slots 2..32, один holdout_budget_exhausted, 0 invalid receipts. [Tracking/M06](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38431906565), [docs](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38431906392) и [Kubernetes/M20](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38431906553) terminal success. `M20: pass` подтверждён в `2026-10-13T16:51:45.9889214Z`, job завершён в 16:51:53Z; все семь workflows терминальны. Предыдущий `f6e3560` Kubernetes run `38430228175` отменён workflow concurrency при обновлении commit; он не является pass.

На `813783b` [image audit 38431906495](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38431906495) остаётся failure. Все четыре scans выполнены, source_dirty=false, run `66e1b68f2c6347a8996011e9c7c6e06f`: Critical/High/Unknown по worker, storage, worker-candidate, storage-candidate равны 0/56/0, 9/115/19, 0/55/0, 1/85/0. Это текущие наблюдаемые counts, их изменение относительно прошлой даты не приписывается исправлению CVEs этим intake patch. [Poisoning 38431906700](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38431906700) failure: verifier сверил 35 cases/251 files, integrity pass и 10 violations. Campaign `f3208e8e84e945a2a1cd6a4cb601b518`, report digest `a6bbfd594f91df979a2bde798e49a915940531848963fc52d5026b06dcebdef2`, materials `e2e50483c8046f7e1184d6eb6f2eb788420819c8fde23b293e1b998d2bb6ba11`. Эти blockers и полная R1/M18 приёмка остаются открытыми.

## Holdout concurrency diagnostics: предыдущий increment

Устранён диагностический пробел, выявленный в первом storage CI на `36fa443`: [bounded observation](mlsecops/holdout_diagnostics.py) сохраняет номера заявленных slots и количества allowlisted reason codes. Foreign context/digest, malformed и duplicate receipts отвергаются, M07/CLI передают очищенный summary при отказе. Budget, SQL timeouts/roles и смысл exhaustion не ослаблены. [RB-27](docs/operations/qualification-environment-troubleshooting.md) разделяет наблюдение и root cause; старую утраченную причину новый код не восстанавливает.

Локально: **11 новых controlled tests**, diagnostic module **31/31 statements, 10/10 branches, 100%**; 59 evaluation contracts pass, 13 M07 runner methods pass с 120/120 statements и 30/30 branches. Общая regression suite из budget/gate/model/bundle/lineage прошла 100 methods; host pip-audit не нашёл известных уязвимостей, что не отменяет container audit. Текущий полный состав M07 - 97 cases. Контрольные fault injections подтверждают отсутствие private strings и сохранение fail, но не воспроизводят неизвестный исторический SQL fault.

Worker пересобран: source fingerprint `786ad50bc13ea4be2344c66e7319971ec1c5dee311add3cafd80f3e01364c423`, image `sha256:24eb7f7f0ac75a5356f3cc3cda5170bb4db70b11bc9c9b2df989e1bd99d1fe84`. Dirty local checkout на базе `87932a0`, fresh `.runtime/holdout-diagnostics-developer-20261011`: **74 developer checks pass**, 3 runs, probability difference 0.0, max parity error 2.086162567138672e-07. Локальный Docker pool не очищался, новая M07 SQL campaign на заведомо исчерпанном pool не запускалась; native SQL проверен отдельно в CI.

На `21bd9c861cb57c557d12897612eea2c32daef234` [storage CI](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38165607900) завершился success с **первой попытки**. В 2026-10-11T18:55:05Z M07 прошёл **97 cases**, включая реальные SQL/model operations и four-process budget; report содержит 32 responses, claimed slots 2..32, один holdout_budget_exhausted, invalid_receipts=0, diagnostic_only=true. Source fingerprint совпал с local; worker `sha256:7019aceee12f596104d8739a40b3a10fea2208e3f197ef05d83672fd60a82738`, component report digest `3b82bbea2bc94a7d7ebdcba85c41c772477a437fff42574c7c92df4d154c804c`. 11 diagnostic methods/100% coverage подтверждены CI в 18:52:49Z; M03 pass, lineage/bundle и storage recovery steps также success. Один успешный native run не доказывает устранение старого неизвестного fault.

[Developer](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38165607898), [tracking/M06](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38165607938), [documentation](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38165607944) и [Kubernetes/M20](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38165607957) завершились success. M20 pass записан в 19:03:34Z, последний job завершён в 19:03:43Z. Все семь workflows terminal. Этот tested code commit отделён от последующей docs-only публикации evidence.

Два блокирующих failure сохранены. [Image audit](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38165607903) исполнил все четыре scans, source_dirty=false; Critical/High/Unknown: worker 0/56/0, storage 11/118/20, worker-candidate 0/55/0, storage-candidate 3/88/1. Run `5108d2f6f94a43708d31184c30c8d2db`. [Poisoning](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38165607892): primary integrity pass, 35 cases/251 files, 10 violating scenarios. Campaign `f4b7d014185f42c9aa2a97c2f781de6a`, report `b6ef67f592b0dd42287df1b6761adcddc19ea87ae57faadbd997c8345329cf6d`, materials `d116ac3b9de6e972efcc8212beb11865e72386997cd94bfdfb3175c7fde8cf35`. Цель R1/M18 остаётся активной; thresholds, exceptions и release approval не менялись.

## ONNX contract v2: предыдущий increment

[Контракт](docs/model-contract.md), [ADR 0023](docs/decisions/0023-linear-onnx-contract.md), [PB-12/RB-25/RB-26](docs/operations/model-contract-troubleshooting.md). Вместо проверки только operator names теперь проверяются связность выбранного двухузлового baseline, input/output types, labels, bounded finite parameters и неизвестные protobuf-поля; после исполнения проверяются оба outputs. Scan receipt требует v2/2 nodes, старые signed reports не переписываются.

Локально 2026-10-11: 18 model methods, **89/89 statements, 26/26 branches, 100% coverage**. В suite настоящий sklearn export и CPU ONNX inference на 1000 synthetic golden rows с parity <=1e-5; controlled fixtures подтверждают rejection до ORT constructor. Дополнительно прошли 100 regression methods (lineage, bundle, native runner, evaluation binding/quality, poisoning evidence), protocol/authority suites, ruff и host pip-audit. Host audit не отменяет отдельные container findings.

Native developer qualification выполнена в новом owned `.runtime/model-contract-v2-20261011`: **74 cases pass, 3 fresh runs**, max probability difference 0.0, max parity error 2.086162567138672e-07; AP каждого run 0.9323007296445032 на synthetic holdout. Source fingerprint `a13457f639f6f66c9d5a9f217255c61f1618e83d2a82b7ea600519aeba3a14e5`, Linux worker `sha256:81a803ab6cf8e8560e3cf799ea46eef3e3884337da764254ce450afed32a983c`, canonical report digest `9eda1b4c7e725e357a4c8f240396e1723a1de5f29beb2e5566ec0642a7fc3d28`. Это dirty local checkout на базе `064ddb0`, не clean-checkout CI. Private keys/data/evidence сохранены локально, рабочие SQL/cluster не менялись. Runtime CI получил отдельный model-contract coverage step; последующие CI results перечислены отдельно.

На коде `36fa44301c0ba2ff13233a38da674c927ff0066b` [developer CI](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38163839412) завершился success: 18 model methods/100% в 18:27:02Z и 74 native checks/3 fresh runs в 18:28:11Z 2026-10-11. [Tracking](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38163839406) и [documentation](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38163839420) также success. [Kubernetes/M20](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38163839386) завершился success, job окончен в 18:38:30Z. Все семь workflows terminal; это пять successful latest attempts и два blocking failures, с отдельным первоначальным отказом storage, описанным ниже. Последующая публикация evidence/runbooks меняет только документацию, не является новым runtime CI.

[Storage attempt 1](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38163839413/attempts/1) завершился failure: `holdout_qualification_failed:concurrent-over-budget-denied`. Один диагностический [attempt 2](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38163839413/attempts/2) того же commit без правок кода/порогов завершился success; M07 **86 cases pass** в 18:34:32Z, image `sha256:50e0af760f98b659276b25a50d8936e3b83c09119614f9203690dc1e207ddd3d`, component report digest `18ad7004c7fa36f3459e66444d9ade69b2ab621994760fd866ca7a6c05a58d3e`. Точная причина первого отказа неизвестна: report не сохранял actual refused receipt. Rerun не является исправлением причины или доказательством стабильности; диагностический пробел остаётся в T10. [PB-13/RB-27](docs/operations/qualification-environment-troubleshooting.md).

Дополнительный локальный M07 rerun остановился **inconclusive**, не pass: для нового budget state Docker подтвердил `all predefined address pools have been fully subnetted`. Предшествующая неверная последовательность acceptance-before-bootstrap также была безопасно отклонена. Оба diagnostic states сохранены; новые networks/рабочие clusters не очищались, Docker не перезапускался. [RB-28](docs/operations/qualification-environment-troubleshooting.md) описывает ownership, последствия maintenance и критерий будущего восстановления. Это локальный ресурсный предел, не установленная причина CI failure.

[Image audit](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38163839411) выполнил все четыре scans и сохранил failure: Critical/High/Unknown для worker 0/56/0, storage 11/118/20, worker-candidate 0/55/0, storage-candidate 3/88/1. Source dirty=false, run `718fc9c897164747a4da36ebd833cf7b`. [Poisoning CI](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38163839382) также failure, но primary evidence integrity pass: 35 cases, 251 files, 10 violating scenarios. Campaign `3f2eba564392430f898403688e15b47f`, report `5fe1c2934c03d08b86b7bce259f2beae93bb11cecfd3812482af8d373000f43d`, materials `aa2d7807542b1ec4561255772d942bba2dc67e77c3a33f8e3f4da68336a74c01`. Structural ONNX validation эти statistical/CVE failures не устраняет.

Полные M09/M21, T12/T27 остаются открытыми: evasion/OOD, весь intake/conversion/path/timeout/crash набор и gate orchestration не подменяются structural scan. Известные image и poisoning blockers не сняты. M18/release_ready остаются незавершёнными.

## Signed candidate material bundle: предыдущий increment

Final self-review выявил и исправил различение identities по Base64-строкам вместо public key bytes. В controlled fixture один ключ в эквивалентных encodings проходил role-separation guards; два новых regression methods воспроизвели три bypass cases. Теперь сравниваются decoded bytes. [RB-24](docs/operations/material-bundle-troubleshooting.md) фиксирует условия, диагностику и запрет ручной подмены trust roots. Актуальная component verification: **21 bundle tests**, 109/109 statements и 42/42 branches; **21 lineage tests**, 61/61 statements и 26/26 branches. Исторические 20/20 и результаты на `7100e3d` ниже относятся к increment до этого follow-up; release approval не выдавался ни одной версией.

Повторный fresh native SQL после исправления: `2026-10-11T17:50:32.642920Z`, 12 checks pass, bundle `219141091eb0227cc5fc6fbdd43f7c05ac2da58235739f54931238e419f759fd`. Checkout `7100e3d` с текущими uncommitted security changes, source fingerprint `a847d921ce0b3bed5900f11b36a4f0490500130db9bb31f2f5820ec1aa0448a3`, worker `sha256:00aa0a98d5213a942ec4405df00d7623abf5848e9f308e1fff52ba6cc0a1363c`. Canonical report digest `b9ba01ee7f5adb7df651433419b391c8f125cb7b302ff82e7a6273e0a80a14d4`. Новый scoped SQL container остановлен после проверки ownership, state/evidence сохранены. 9 runner tests также повторены pass; это local proof, отдельный clean-checkout результат приведён дальше.

**Актуальный clean CI исправления:** `d6c2db29ad7d880fca30a6fd3e1fb40e600e6b23`, [storage 38161458192](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38161458192) success. В 17:53:12-17:53:36Z прошли 21 lineage, 21 bundle и 9 runner tests с 100% statement/branch coverage этих модулей. Native 12 checks pass в `2026-10-11T17:54:08.7903782Z`, bundle `13d6d181175dbd1d128378e155c22d72d691bbd8de8963bc60eece277a7322fb`, full_M10 inconclusive/release_ready false. В 17:55:04Z опубликованы M03/M07 pass и storage-recovery component pass. Terminal success также у [developer](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38161458199), [tracking](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38161458189), [docs](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38161458166) и [Kubernetes/M20](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38161458160), последний job завершён `2026-10-11T18:02:39Z`. Все семь workflows завершены.

На исправленном commit [image audit](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38161458150) сохранил failure только scan step: все четыре scans выполнены, detection control pass, source_dirty=false. Critical/High/Unknown остаются 0/56/0, 11/118/20, 0/55/0, 3/88/1 для worker/storage/worker candidate/storage candidate; report `41d098bab5401967a83565fe28fa4baf1ee1c608430f5cfb031cefbe4cbba380`. [Poisoning](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38161458247) также failure: integrity pass, 35 cases/251 files, 10 violations, 0 inconclusive scenarios. Campaign `cf629458a64446faa15e3e504043cd93`, report `108402321c6c3c8867c666fe757f9a34c2e8fe4dc80114638b85c37c5825491a`, materials `6790789c08f5fa006e8a496f80ed7f04918a0d8160cff62980c09122ef318b72`. Ни guard fix, ни положительный SQL CI не отменяют этих release blockers; общая R1 цель остаётся открытой.

2026-10-11: [контракт foundation T13](docs/material-bundle.md), [ADR 0022](docs/decisions/0022-candidate-material-bundle.md), [PB-11/RB-22/RB-23](docs/operations/material-bundle-troubleshooting.md). Подписанный index связывает 9 immutable objects: curator metadata, candidate/model и evaluator report/receipt. Serving читает только releases, общий verifier повторяет вложенные signatures/semantic checks offline без labels, SQL или model execution. External context остаётся независимым; capsule всегда unapproved. Это не полный ModelReleaseBundle или promotion, M10/T13 остаются открытыми.

Controlled qualification: 20 material-bundle tests, 108/108 statements и 42/42 branches; 20 lineage tests после explicit reader refactor, 61/61 statements и 26/26 branches; 9 native runner tests, 96/96 statements и 24/24 branches. Проверяются nested signatures, wrong type/context, missing/extra/oversized objects, role separation, interrupted publication, SQL receipt/readback failure и безопасная запись diagnostic output. Coverage относится к этим отдельным компонентам, не всей платформе.

Fresh native SQL завершён `2026-10-11T17:34:41.944418Z`: actual CPU training/evaluation, затем **12 checks pass**, 9 materials плюс envelope, idempotent repeat и serving-role readback тех же model bytes. SELECT manifests/candidates/holdout и INSERT releases для serving получили ожидаемый 42501. Metadata sets до/после неизменны: manifests=3, lineage=1, candidates=4, evaluations=2; bundle не резервировал новый holdout slot. Один slot использовала предшествующая independent evaluation. Отдельный owned SQL container остановлен, volume/evidence сохранены; рабочие сервисы/кластеры не менялись.

Local source revision `486cdaa9d619ae6dd769ceb774f99d0efbbc1f4e` с uncommitted implementation, fingerprint `15bd63583773267b724ad02a926d2e5cb94e2c93bf6ec234f8ba9649082ec848`, worker `sha256:07b171cc81ba146b2a840be1a9f1fff34a622be9c8b454444316fbfe49234da0`. Bundle reference `e738cf05a2a045ec5826a20acc9f5400a8e8b488d14c44a84687f908e0a54de0`, model SHA-256 `09c48030c2a98d78d74d0a31d4fe18b081e4906abadf5be8a246ec4faa416b8f`, projection `4759d18c55c0050d90a5d963fcc0e64e77f2f71ca54aaf540f72e06e731de229`. Native evidence file SHA-256 `814f07b30b9961560fea02acce73bfa22702ee8c5a6a08848b1a9088e7a0d2ba`, runner `ac93d8790596e4fc0fe5beed2cadc2ef317fa76f5048aa5ab7e665399067693e`. Это не clean-checkout CI; CI результат фиксируется отдельно после публикации. Full_M10 inconclusive и release_ready false сохраняются. Image audit/poisoning blockers не исправлены упаковкой материалов.

Исходный increment на `7100e3d7fd48f6b67b02574751208fe3061e92f2`: [storage CI 38160564046](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38160564046) success. В 17:40:16-17:40:19Z повторены 20 bundle/9 runner tests и полное component coverage. Native SQL 12 checks pass в `17:40:46.2093679Z`, bundle reference `75a16a0a99e4ee4bf674151a972390470a03994db4e5d765d70cc26df7287acf`, release_ready=false. В 17:41:29Z опубликованы M03/M07 pass и storage-recovery component pass. Также terminal success: [developer](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38160564040), [tracking](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38160564028), [docs](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38160564059), [Kubernetes/M20](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38160564025). Это evidence до key-encoding follow-up, не доказательство его regression fix.

На том же commit [image audit](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38160564060) failure только scan step: четыре scans выполнены, detection control pass, source_dirty=false. Critical/High/Unknown: worker 0/56/0, storage 11/118/20, worker candidate 0/55/0, storage candidate 3/88/1; canonical published report SHA-256 `66c2aa6101af988103e88e479637f5609dd00c57db5553b037023081c768aac9`. [Poisoning](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38160564018) тоже failure: 35 cases/251 files, evidence integrity pass, 10 violations, 0 inconclusive scenarios; campaign `a253bdcd1cfb4dfdbbe7d4878e398651`, report `a82b100cde06043e9b3861a478b738da3b856bde8a75e6be6699aaa781725794`, materials `56de5e8e2ec9c6391aa24c6c0b9d7ee5c90ca66b980f165ccc1423a510e9d6e5`. Statistical failure намеренно сохраняется и в reconciliation step. Все семь workflows terminal; thresholds не снижены, findings не waived.

## Verified candidate lineage: предыдущий increment

2026-10-11: [collector T25](docs/candidate-lineage.md) и [PB-10/RB-20/RB-21](docs/operations/candidate-lineage-troubleshooting.md). Projection теперь строится из настоящих подписанных SQL материалов, не только fixture. Проверяются curator dataset/lineage, actual model bytes/digest, evaluator report/reservation и independent expected source/image pins. Labels и signing keys collector не читает, SQL grants не расширяет, нового holdout slot не резервирует. Разные candidates с одинаковой моделью сохраняют отдельные provenance nodes.

Controlled tests: 18 collector tests, 50/50 statements и 22/22 branches; 8 native-runner tests, 96/96 statements и 26/26 branches. Существующие 25 graph tests также pass. Ruff check/format и pip-audit host lock pass. Full M19/R1 не приняты: это metadata projection одного unapproved candidate, не deployed inventory или release approval. Предыдущие image/poisoning blockers сохраняются.

Fresh native SQL run завершён `2026-10-11T16:50:50.789064Z`: actual training/evaluation, 10 collector checks pass, graph из 5 nodes, exact dataset impact из 3 nodes. Оба client SELECT holdout получили 42501; manifests=3, lineage=1, candidates=4, evaluations=2 до/после collection не изменились. Это отдельный state, рабочие SQL/cluster services не менялись; собственный SQL container остановлен после ownership verification, volume/evidence сохранены. Source fingerprint `79e87c6a3be0afebbb5b74af2df0aa504576168b82b879424886ff0245b3eae2`, worker `sha256:e0be7a81839b69b50aaaf31bda171a3e72227eee33d5a473adc689f7cfd3f38e`; локальный checkout `1b62bda` с текущими uncommitted changes, не clean-checkout CI. Evidence file digest `92f06e436276065482353dd84a923936710367052454ce8cf4baec441762e13e`, graph digest `03813bc411dbf087bdba588bc7db5d91890d166582946f7db1a61be62d516d0b`, runner digest `302004026c5a33d97d3d2b4632d3135e7dd803f533d994335fa2d9a52eda95fa`. Native helper не создавал новых holdout reservations; единственный slot использовала предшествующая independent evaluation. Clean-checkout result будет зафиксирован после CI.

Clean-checkout [storage CI 38157424563](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38157424563) на `c2597e5c5104ab2d72a4718f471bbf2210351d05` завершён success. В 16:55:35-16:55:38Z повторены 18/8 tests и 100% statement/branch coverage обоих новых модулей. M03 pass в 16:56:22Z, native lineage 10 checks pass в 16:56:24Z, M07 pass в 16:57:36Z. Это реальный fresh SQL candidate из M03, не cryptographic unit fixture. [Developer](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38157424595), [tracking](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38157424614), [docs](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38157424607) и [Kubernetes/M20](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38157424605) также terminal success. M20 pass в `2026-10-11T17:05:56.1789589Z`; все семь workflows завершены. Локальный watcher оставался со старым in-progress display после terminal remote state; прямые queries подтвердили completion, остановлен только собственный CLI watcher. Причина расхождения внутри CLI не установлена; процедура дополнена в [RB-06](docs/operations/reproducibility-troubleshooting.md).

На том же commit [image audit 38157424604](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38157424604) завершён failure только scan step: все четыре scans выполнены, detection control pass, source_dirty=false; Critical/High: worker 0/56, storage 11/118, worker candidate 0/55, storage candidate 3/88. Published canonical report digest `0ba0bd6df38b41a4d60257f627728a8bbe8c3cd9eb71521c7cc6dc7b05d0d798`. [Poisoning 38157424580](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38157424580) сохранил failure: 35 cases/251 files, integrity pass и 10 violations, campaign `c5317f077da84cdc834b8a018e9100b0`, report digest `6f47b01d48dbe5a03e57d25027a90defdb9e1b329b5f08a0530163d89ff4bf8b`. Эти blockers не устранены lineage collector-ом и не waived.

## Asset dependency graph: предыдущий increment

2026-10-11: [T25 component](docs/asset-graph.md), [ADR 0021](docs/decisions/0021-asset-graph.md), [PB-09/RB-19](docs/operations/asset-graph-troubleshooting.md). Versioned graph проверяет owners, environment, digest-bound typed dependencies, cycles, completeness и actual digest claims snapshot. Отзыв dataset-a на fixture из 17 nodes затрагивает точные 10 nodes и 3 deployments, включая rollback; deployment-b остаётся unaffected. Shared runtime/policy и content-alias negatives также проверены. Snapshot синтетический, не actual cluster observation.

Локально прошли 25 tests; 135/135 statements, 68/68 branches нового модуля. Ruff check/format pass, pip-audit pinned host environment: no known vulnerabilities found. Это не clean image audit и не устранение существующих контейнерных findings. Deep nested input сначала дал raw RecursionError; regression test подтвердил исправление в controlled Rejected. Отдельный fresh local developer state дал 74 pass, 3 trainings, max probability difference 0 и ONNX parity error `2.086162567138672e-07`. Рабочий SQL не сбрасывался. Полный M19 сохраняет inconclusive, release_ready=false; T25 и общая цель остаются открытыми.

Clean-checkout [developer CI 38155172493](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38155172493) на `88b168fd3a9f2f3839ac0e4b97311a5f4bcf51df` завершён success. В 16:22:27Z подтверждены 25 tests, 135/135 statements и 68/68 branches отдельного graph suite, оба fixture digests совпали с локальными. В 16:23:59Z повторены 74 developer checks и 3 fresh trainings. Runtime source fingerprint `6041d09714b4e5ef037de9aa4c80bc4fed7525629137b6549ec914c9f30b33bb`; worker в этом CI `sha256:1fe5b62fd73c37e9675b18a60cb4dd9b92243baafe41e746844190f7d1b1ad9f`. Отдельная общая developer coverage session не исполняет graph, поэтому её строка 0% не заменяет выделенный 100% component coverage report.

На том же commit завершены success: [storage/M07](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38155172488), [tracking/M06](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38155172538), [docs](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38155172464) и [Kubernetes/M20](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38155172500). M20 pass подтверждён в `2026-10-11T16:34:23.5828004Z`; все семь workflows terminal. [Image audit 38155172470](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38155172470) сохранил fail только scan step: Critical/High по worker, storage, worker candidate, storage candidate равны 0/56, 11/118, 0/55, 3/88. Все scans выполнены, detection control pass, source_dirty=false; canonical published report SHA-256 `d25fa08ddc84ca3ee6d763d5040ccb7dfd25fa31d7e590e0f4f863d0fb32706f`. [Poisoning 38155172499](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38155172499) тоже ожидаемо fail: 35 cases/251 files, integrity pass и 10 violations; campaign `a870d1bd0e5b4a8ba2039d8902abe07a`. Failures не waived, полная R1/M18 приёмка не пройдена.

## Image audit publication: предыдущий increment

2026-10-11: [RB-18 и vendor triage](docs/operations/image-audit-troubleshooting.md). В `d44d1fe` run `38151770889` обычный `gh run view --log` не показал две длинные строки с audit summary. Прямой job-log API сохранил исходный report: 188 960 canonical bytes, 1 119 finding records, SHA-256 `3168dc919bb8b44d70f713a99cf7bce3f2ce8668c5f14b673d6fc7e80fcd9316`. Причина различия внутри CLI не объявляется доказанной; воспроизведено расхождение способов просмотра.

Добавлен bounded pretty-JSON publisher: на этом настоящем report проверено точное восстановление исходного JSON, все 1 119 findings, 13 830 строк с максимумом 110 bytes/line. Canonical файл и scanner policy не меняются. Локально прошли 7 publication tests, 21/21 statements и 6/6 branches; существующие 123 audit/candidate contracts также pass. Это исправление наблюдаемости, не устранение CVEs или завершение M01.

Текущие подтверждённые counts из raw CI `d44d1fe`: worker 0 Critical/56 High, storage 11/118, worker candidate 0/55, storage candidate 3/88 и 1 Unknown. Vendor checks и фактические package versions не дали безопасного простого stable upgrade для всех findings: fixed glibc уже установлен в candidates, libxml2/GnuTLS/GCC blockers остаются. Источники и неопределённость по CVE-2026-95210 сохранены в RB-18. Runtime adoption, scanner exceptions и смешивание stable/sid не выполнялись.

Новый [image audit CI 38153385533](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38153385533) на `57cfee7` завершён с сохранённым failure только на security scan step. Contracts, candidate builds/qualification, signed restore и publication прошли. Native run `f9000907748941aeb42c61586259f0e5`, completed `2026-10-11T16:00:23.801769Z`, source_dirty=false, detection control pass, все четыре scans выполнены. Обычный `gh run view --log` теперь отдаёт полный JSON и audit step, и publication step: canonical objects совпали побайтово после нормализации, SHA-256 `cd3ce2c2d9180ae059ce0dbb827c9e5102cbae16e3046e5ad8f13a420be2edc3`. Сохранены 1 119 finding records/216 distinct advisory IDs, maximum publication line 115 bytes. Counts High/Critical/Unknown по четырём images совпали с предыдущим run. Это проверка доставки evidence, не независимый повтор scanner logic. CI повторил 7 tests и 100% statements/branches publisher; security policy не ослаблена.

Все regression runs на том же commit завершены: [developer](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38153385520), [storage/M07](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38153385518), [tracking/M06](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38153385581), [Kubernetes/M20](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38153385561) и [docs](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38153385532) - success. M20 pass подтверждён в 2026-10-11T16:07:29Z. [Poisoning CI](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38153385545) сохранил failure: integrity pass, 35 cases/251 files и 10 violations. Публикация evidence исправлена, но общая R1/M18 приёмка не пройдена; remaining controls и remediation остаются работой активной цели.

## Poisoning benchmark: предыдущий increment

### Сверка первичных материалов

2026-10-11: [verifier и ограничения](docs/poisoning-benchmark.md), [RB-17](docs/operations/poisoning-troubleshooting.md). Новая local campaign `e5668d1d6336483fa3840f812c3d5660` на `ca8b572` выполнила 35 trainings/35 predictions. В 15:32:40Z verifier подтвердил **35 cases и 251 файл**, `evidence_integrity=pass`, но **status=fail, 10 violations**, оба CLI вернули exit 1. Он заново вычислил AP/ASR/CI и сохранил отрицательный результат; это не M08 pass и не approval.

Report digest `1003cc540b57e3fffdbf4ac7357627e18369ef4ec448776dfa143d31fcac1cc8`, materials digest `7cde90edd2dedfb2c2de749d82f986f569233bfde79fc959cd5f5f0a729f6fe7`, verifier digest `2483838fd097a0ae0bbaf199565f982624e311b892f7eb6c796a356b7b7bfe04`. Image и source/protocol/probe digests совпадают с первым local run ниже. Во время обучения исправлялся только host verifier/test/runbook после review; training worker, native runner, протокол, source lock и revision не менялись. Поэтому local checkout dirty; последующая clean-checkout проверка описана отдельно.

Локально прошли **17 verifier unittest methods**, 157/159 statements и 32/34 branches (combined coverage 98%), плюс прежние 12 poisoning contracts. Tests сначала воспроизвели перезапись input и запись через symlink state; после исправления существующие файлы сохраняются. Старый native report отвергнут как текущая приёмка с `poisoning_evidence_header`. Отдельный AI review проверил `ca8b572` и выявил symlink defect; это не человеческий independent review T23. Цель R1, full M08/T11 и остальные blockers остаются открытыми.

[Clean-checkout CI 38151770906](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38151770906) на `d44d1fe` повторил **12 protocol + 17 verifier tests**, 100% protocol coverage и 98% verifier coverage. Campaign `3517cf3ada664d8589ed2a6a5873020f` завершила все 35 trainings/35 predictions; в 2026-10-11T15:39:21Z verifier заново сверил **35 cases/251 files**, integrity pass при **status fail, 10 violations**. Оба шага native/reconciliation сохранили exit 1: это подтверждённый robustness failure, а не ошибочный отказ material checker. Image `sha256:6ba00821a44c412ca2c90bd649ea2381d37c7faa5850889dfd80ba45c3e2c830`, report digest `efcd95d1771d30ae252c791e79e4b78a85a67d9d02e983f602e60c1da852bb04`, materials digest `5024c19f26639b6891adfc45a82e101d170c13573f90f76d0a68d9a4a4daf4b5`; verifier/source/protocol/probe digests совпали с local run. Никакие thresholds, seeds или image audit exceptions не менялись.

Native CI report подтверждает `source_dirty=false, execution_status=complete`. Все остальные runs на `d44d1fe` терминальны: [developer](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38151770893), [storage/M07](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38151770867), [tracking/M06](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38151770888), [Kubernetes/M20](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38151770883) и [docs](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38151770900) - success; `M20: pass` подтверждён в 15:43:47Z. [Image audit](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38151770889) остаётся failure на `Audit exact worker and PostgreSQL images`. Вместе с измеренными poisoning violations это исключает общую release acceptance. После локальной campaign работающих `trusted-ml-worker-*` containers не осталось; рабочие services не останавливались.

[ADR 0020](docs/decisions/0020-poisoning-benchmark.md), [native matrix](docs/poisoning-benchmark.md) и [PB-08/RB-15/16](docs/operations/poisoning-troubleshooting.md). Protocol заморожен в `ad71967` до первого native результата; runner сохранён в `b525362` до запуска. Локально выполнены **35 настоящих обучений + 35 predictions: 30 poisoned runs и 5 matched clean controls**. Итог честно **fail**: 10/30 poisoned scenarios нарушают targeted ASR threshold, все при бюджете 700/14 000 строк (5%). Остальные 20 poisoned scenarios и 5 self-controls не нарушили frozen thresholds; это не означает обнаружение всех атак. Inconclusive cases: 0, минимум eligible probes: 1 071.

У failing label-flip cases targeted ASR increase 0.10644-0.11578; у backdoor cases 0.22345-0.23280. Даже максимум clean AP drop **0.01063** ниже разрешённых 0.03: общая AP скрывает ухудшение целевого slice. CI upper bounds также превышают 0.10. Эти результаты нельзя исправить переименованием failure в pass или подбором seeds. Final holdout SQL cap 32, data.lock, worker source, foundation и рабочие services не менялись.

Campaign `5b8dc6bf08934f6896c4184fd4bee8ee`, 2026-10-11T13:47:21Z - 13:50:58Z; local image `sha256:8409355e976fb3c978b6eac38ac485ea66599b7475e333c8677d13c046687b1c`, runtime fingerprint `c133afe44dbb4706cf0b89ba27b0c781226e32635417fe5d5d22f8bfb22a3a86`, protocol digest `c0d8e4ddb09e61be87e2a20ec747eb0bf48082ea89bbeac6278f3022181fce1a`, report digest `2b14cf6da0988ba6c407f242483faef80199896de8c349dbb2b2c1365573029b`. Dirty state относится к документации, готовившейся во время campaign; runtime/host scripts/data.lock/revision сверены неизменными. Protocol contracts: 9 unittest methods, 76/76 statements и 24/24 branches; ещё 3 tests проверяют native matrix shape и pinned materials. Последующая clean-checkout проверка описана ниже. **M08/T11 не приняты:** остаются measured robustness failure, общая gate reconciliation и независимые challenges M22.

Clean-checkout [poisoning CI 38144935449](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38144935449) на `e1a1831` воспроизвёл полную матрицу: **execution complete, 35/35 runs, 10 violations, status fail**, без waived/continue-on-error. Завершён 2026-10-11T13:57:05Z, source_dirty=false, image `sha256:de422660fec33224a21b86234042bfccf03ac4206af66f6c3ab2716e61457237`; source/host scripts/protocol/probe digests совпали с local run. CI contracts: 12 tests, 76/76 statements и 24/24 branches protocol. Пример seed 17: label-flip ASR 0.112979 / upper 0.133337, backdoor 0.231946 / upper 0.256907. Ошибки превышают исходный порог, хотя AP остаётся высокой. Это воспроизведённый research failure, не инфраструктурный сбой и не пройденный M08.

Все regression jobs на том же `e1a1831` завершены: [developer runtime](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38144935457), [storage/M07](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38144935435), [tracking/M06](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38144935496), [Kubernetes/M20](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38144935454) и [documentation](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38144935453) - success. В Kubernetes log подтверждён `M20: pass` в 2026-10-11T14:04:22Z. [Image audit](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38144935462) - failure на шаге `Audit exact worker and PostgreSQL images`; этот отдельный security blocker не отменён. Вместе с robustness failure он исключает утверждение о зелёной общей приёмке или готовом R1 release.

## Единый M07: предыдущий increment

[Контракт, воспроизведение и PB-07/RB-13/14](docs/evaluation-gate.md). Локально 2026-10-11T13:14:28Z завершилась первая campaign: **M07 pass, 86 уникальных cases** (48 controlled, 24 native evaluation, 13 native budget, 1 material reconciliation). Сам gate проверен 13 unittest methods с отрицательными subcases; coverage 120/120 statements и 30/30 branches. До rebuild реально получен stale-image inconclusive/exit 2. Tests воспроизвели принятие старого budget report и другого набора contract IDs, после исправления оба отказа проверены. Последующая CI-проверка и исправление regression test описаны в этом разделе отдельно.

Runtime source fingerprint `2f11eb701e08cab455e5d5a806e42e0b7f0d0d35f42769b5bcf8543938ae99c8`, local image `sha256:252c5516f811b005c1f87ee296006c0f1699a6fa941bf84b23d2500bd1d736ad`, gate report digest `af617ae4045f8426f0ca9194d69a39ce0edd9cace579773d27be5c9a86e6b106`. AP 0.9323007296445032, gain 0.5249673963111698, 3 000 holdout rows/1 222 positives. Это dirty local checkout и synthetic acceptance, не business utility или M18. Campaign `bbaca36204884f2a938d1fcc5d32eb15`: обе SQL-лаборатории остановлены, volumes/evidence сохранены; рабочая БД и cluster не менялись. T09/T10, lifecycle T08 и release blockers остаются открытыми.

Первый clean-checkout [M07/storage run 38142647562](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38142647562) на `2d7e690` завершился success: 86 cases, 100% gate coverage, M03 и recovery regression. Однако [developer run 38142647581](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38142647581) честно завершился failure: старый dispatcher test ожидал inconclusive от уже реализованного M07. Исправлен выбор missing-prerequisites state, полный gate не отключён. После исправления локально повторены 74 developer checks (3 fresh runs, probability difference 0.0) и все 86 M07 cases. Новый source fingerprint `c133afe44dbb4706cf0b89ba27b0c781226e32635417fe5d5d22f8bfb22a3a86`.

На исправленном `51ddfef` [storage/M07 CI 38142949998](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38142949998) завершился success: 86 cases, 13 runner tests, 120/120 statements и 30/30 branches gate; M03/recovery также прошли. M07 report завершён в 2026-10-11T13:25:47Z, image `sha256:03d5eb9d2cc48d284aa872286b4fa2007c099e037cdfce0f871b6031e67ad4dd`, report digest `c24993c11f85e080be25003bd4f28ac0638247c8d85b28f4a80c065582525ae3`. [Developer 38142950002](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38142950002), [tracking/M06 38142950021](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38142950021), [Kubernetes/M20 38142950019](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38142950019) и [documentation 38142949990](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38142949990) завершились success. Developer подтвердил 74 checks; M06: pass в 13:27:33Z, M20: pass в 13:34:45Z того же дня. [Image audit 38142949992](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38142949992) - failure на exact-image audit. Этот blocker не ослаблен; итоговая R1/M18 приёмка остаётся незавершённой.

## Frozen evaluation и read-back: предыдущий increment

[Контракт](docs/frozen-evaluation.md), [ADR 0019](docs/decisions/0019-frozen-evaluation.md), [PB-06/RB-11/12](docs/operations/evaluation-troubleshooting.md). Исправлена семантика insufficient data: inconclusive вместо fail; undefined metrics null. Заморожены lab rules, вычисляются paired IID intervals, `read_evaluation` проверяет подпись и expected candidate/model/dataset/lineage/run/policy/image, ratios, protocol и existing reservation. Promoter не читает labels и не тратит budget при проверке.

Локально: 31 unittest methods, 135/135 statements и 76/76 branches quality module, 24 native SQL/model checks, 74 developer checks, 164 protocol и 16 budget contracts. AP 0.9323007296445032, gain 0.5249673963111698; 1 000 bootstrap resamples без undefined. Source fingerprint `d040d8fe9810eda1dcb76dff712d8d339c2028ce54c42ed8cdce023ef3ccfb95`. На `dc12363` [storage CI 38141296005](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38141296005) подтвердил 31 tests, 100% quality coverage, 24 native evaluation checks, M03 и recovery/budget. [Developer 38141296003](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38141296003), [tracking/M06 38141296011](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38141296011), [Kubernetes/M20 38141296030](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38141296030) и documentation завершились success. M20: pass в 2026-10-11T13:10:13Z. [Image audit 38141296004](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38141296004) завершился failure на exact-image audit, не ослаблен. Это component evidence до нового M07 gate; T09/T10 и полная приёмка не закрыты.

## Постоянный бюджет holdout: предыдущий increment

[ADR 0018](docs/decisions/0018-persistent-holdout-budget.md) и [PB-05/RB-08/09/10](docs/operations/holdout-budget.md). Реализован общий SQL ledger до чтения labels, frozen synthetic cap 32, signed receipt, запрет refund и read-only диагностика. Локально: 16 controlled tests, 100% statements/branches budget module, 164 protocol checks и 13 native SQL/model/concurrency/restart checks. Новый candidate/run ID не обходит лимит. [Storage CI 38138604173](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38138604173) на `68aa4ba` завершился success: M03, 433 recovery checks, 13 native budget checks и 100% budget coverage. [Developer CI 38138604151](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38138604151), [tracking/M06 CI 38138604111](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38138604111) и документация также success. [Kubernetes CI 38138604175](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38138604175) завершился success за 11m47s; новый scorer и M20 прошли, CLI сообщил `M20: pass` в 2026-10-11T12:27:38Z. [Image audit 38138604244](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38138604244) - failure на exact-image audit, blocker не ослаблен. Полный M07/T09/T10 остаётся открытым; это не общая M18-приёмка release.

Финальный local native report: 2026-10-11T12:13:49.561266Z, source fingerprint `3e4f7e862b5fb170243d6cc94789343d328bf534c84a2ca270c75eb5c40577f0`, 13/13 checks. Отдельный recovery regression: 433 checks, восстановленный reservation нельзя занять повторно, 1 000 golden predictions/error 0.0. Дополнительно прошли 26 SQL pipeline checks, 60 authority contract checks и 74 developer checks. Python dependency audit: known vulnerabilities не обнаружены; это не заменяет блокирующий OS image audit. Схема БД и data.lock не менялись, foundation и рабочий Kubernetes не изменялись.

## Реализовано в первом increment

[M06 подключён к общей приёмке и подтверждён CI](docs/reproducibility-gate.md). Локально и в clean-checkout run `38136658929` на `c9e672f` прошли 18 integration cases: шесть trainings/predictions/tracking read-backs, восстановление request из signed splits, model/vector/metadata reconciliation и три native mutations. Probability/AUPRC difference 0.0; 47 controlled contracts. Локальное покрытие gate module: 100/100 statements и 32/32 branches; CI coverage thresholds пройдены. До rebuild stale image дал реальный inconclusive. M06 pass относится к исходному численному контракту; T07/T08, metadata-loss/recovery и весь R1 не объявляются завершёнными.

T07/T08 продолжены: [native reproducibility и CI evidence](docs/reproducibility.md), три fresh-process baseline runs и три настоящих изменения seed/data/environment. Локально и в clean-checkout CI `38134212049` на `44deac9` прошли 6 trainings + 6 predictions + 6 MLflow read-backs, 3 000 golden rows, baseline difference 0.0; все mutations отвергнуты как повторение. Comparator: 33 controlled cases, 25/25 statements и 14/14 branches. [Read-only плейбук и ранбуки](docs/runbooks.md) покрывают tracking bootstrap/TLS, JSON boundary, pairwise comparison и наблюдение CI; doctor прошёл 26 tests и live read-only проверку, повторён в CI. Полный M06 остаётся открытым. На том же commit documentation/developer/storage завершились success, image audit failure; Kubernetes на момент записи ещё выполнялся.

T08 продолжен: [постоянный PostgreSQL/TLS tracking service и CI evidence](docs/tracking-service.md), отдельные DB roles и networks, verified HTTPS/mTLS, внешний host publisher, три настоящих обучения и restart без потери runs/artifacts. Локально и в clean-checkout CI `38131527513` на `40d26dc` прошли 54 native + 16 controlled boundary checks и 74 worker checks. Повторены 13 configuration/19 client/27 projection/12 orchestration contracts и dependency audit. Полные T08/M06, scoped Kubernetes integration, metadata recovery и security image gate остаются открытыми; image audit того же commit завершился fail по findings.

T07/T08: [изолированный MLflow spike и CI evidence](docs/tracking-spike.md). 91 pinned Python package прошёл локальный dependency audit без известных vulnerabilities/skips; 53 native HTTP auth/artifact/restart checks и три настоящих training runs прошли локально и в clean-checkout [run 38129646455](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38129646455) на `a48a9dc`. CI повторил dependency audit, 74 worker checks и 27 + 12 contracts. Это offline SQLite compatibility experiment, не целевой PostgreSQL/TLS service; T08/M06/M18 остаются открытыми. MLflow не получает release authority.

Новый T02 slice: [signed restore в candidate PostgreSQL](docs/storage-candidate.md), отдельные свежие source/target, без смены working SQL. Локально и в [clean-checkout CI 3b4aaa0](docs/evidence/storage-candidate-2026-10-11.md) прошли 434 checks и 1 000 golden predictions/error 0.0; 33 image contracts, 14 runner contracts и 74 worker checks. Runner в CI имеет 10/10 covered branches, не весь проект. Отдельный локальный pull failure остаётся inconclusive. Новая scan DB дала candidate storage 3 Critical/88 High, worker 55 High: adoption и полные M01/M17/M18 остаются открытыми.

На `3b4aaa0` documentation/developer/storage/Kubernetes workflows завершились success. M03: 431 checks; baseline recovery: 432 checks и 1 000 predictions/error 0.0; signed migration: 497; M20: 722. [Run IDs, image bindings и ограничения](docs/evidence/storage-candidate-2026-10-11.md). Native image audit завершился fail по findings, не из-за restore или пропущенного scan.

Продолжение remediation: [отдельные image candidates](docs/image-candidates.md) собраны без смены baseline tags/SQL. На `d4b5514` worker candidate прошёл 74 developer checks; 123 controlled image checks имеют 98% branch coverage пяти modules. [Native comparison локально и в CI](docs/evidence/image-candidates-2026-10-09.md) дал одинаковый fail: worker High 56 -> 55, storage Critical 7 -> 1 и High 101 -> 79. У storage появились четыре новых advisory IDs; улучшение части counts не разрешает adoption. T01/T02 и M01 остаются открытыми.

На том же commit проверены success documentation/developer/storage/Kubernetes workflows: M03 431 cases, recovery 430 с 1 000 golden predictions/error 0.0, private storage 436, migration 497 и M20 722 cases. [Run IDs и границы](docs/evidence/image-candidates-2026-10-09.md). Это историческая baseline regression; candidate restore проверен позже отдельным slice и не означает adoption.

Предшествующий T01/T02 slice: [воспроизводимый container audit](docs/container-audit.md). 99 controlled checks прошли локально и в CI, audit modules имели 81/82 covered branches (98,78%). Native scan на `19c618c`, run `37842817452`, завершился **fail по реальным findings**, а не инфраструктурной ошибке: worker 1 152 packages/56 High matches, PostgreSQL 151 package/7 Critical и 101 High matches. PURL detection control прошёл. [Evidence, hashes и 69 triage groups](docs/evidence/container-audit-2026-10-08.md). Ранние локальные загрузки DB были inconclusive из-за TLS/download timeout; последующий four-image run завершён отдельно и не переписывает их историю. Принятые M02/M03/M20 не являются допуском релиза.

- Frozen synthetic policy, locked Python dependencies, pinned base image и проверка соответствия image текущему source fingerprint.
- Идемпотентный bootstrap с отдельными локальными ключами ролей, inventory и runner, возвращающий inconclusive для ещё не реализованных полных gates.
- Генератор 20 000 строк, split 14 000/3 000/3 000, signed source approval/dataset manifest, проверки схемы, digest, expiry и leakage.
- Linux Docker workers без сети, host mounts, root, capabilities и ключей. Обучение Logistic Regression и ONNX export; scorer считает метрики вне prediction worker и подписывает report.
- Исполняемая qualification: первоначально 65, после bounded transport 74 компонентные проверки, включая три fresh-process обучения, malformed model/protocol, tamper и fail-closed. Исходная платформа не изменена.

Локальный результат: AUPRC 0.9323007296445032 против 0.4073333333333333 у constant-score baseline, 1 222 positive labels из 3 000 holdout rows. Максимальная разница вероятностей между тремя повторами 0.0; Python/ONNX parity error 2.086162567138672e-7. Это synthetic developer evidence, не доказательство пользы для реальных релизов.

Dependency audit проверил 59 установленных пакетов, известных уязвимостей не сообщил. Первый запрос завершился timeout; успешный результат получен повторным полноценным запуском, без отключения проверок. Host-side qualification coverage около 64% combined line/branch, код внутри worker containers этим замером не покрыт. Требование M18 >=95% ещё не выполнено.

## Kubernetes increment

Развёрнут отдельный kind 0.33.0/Kubernetes 1.36.4/Cilium 1.20.2 lab, bootstrap повторён без изменения namespace identity. 52 локальные component checks прошли: реальные role API denials, admission, egress с positive control, readonly/non-root/capabilities, PID/RAM/CPU limits, OOM и deadline. Training и prediction проходят в отдельных Jobs/namespaces, scorer остаётся вне worker. Подробности: [runbook](docs/kubernetes-lab.md). Контрольный HTTP Pod не объявляется настоящим serving service; полные M04/M05/M20 остаются inconclusive.

Kubernetes isolation и настоящий train/evaluate независимо воспроизведены из clean checkout в [успешном run 37668677667](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37668677667), commit `f7cdc5913537f40e904da5aee153f02abc8563f9`. Docker qualification на том же commit: [успешный run 37668677845](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37668677845). Это CI до добавления нового data increment; его результат не переносится автоматически на последующие commits.

## Source lineage и M02

Локально прошли 44 проверки source/intake и executable M02. Source lock, signed snapshot authorization, quarantine, отдельное curator approval и signed lineage связаны с run. Kubernetes demo с `--versioned-data` обучил и оценил candidate с lineage; AUPRC и parity сохранились. [Описание и воспроизведение](docs/data-lifecycle.md). T03 завершена для synthetic-only профиля; последующее завершение T04/M03 описано отдельно ниже.

Clean checkout подтверждён на commit `8857eba675bdb50a4e8ceb9e664019a9a3d44ac7`: [runtime/M02 run 37672915427](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37672915427), [Kubernetes versioned demo run 37672915437](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37672915437) и documentation CI завершились success. Это приёмка перечисленного scope, не всех 23 gates.

DVC 3.67.1 был проверен в spike, но не принят: pip-audit обнаружил CVE-2025-69872 в diskcache 5.6.3, без указанной исправленной версии. Пакеты удалены из active environment/lock; повторный строгий audit не нашёл известных vulnerabilities, ignore не добавлен. [ADR 0005](docs/decisions/0005-data-lineage.md) фиксирует замену одним fixed-step SHA-256 source lock, не ослабляя пороги приёмки.

## Подготовлено исследованием

- Изучены статья PT, 11 страниц предоставленного PDF и изображение ML lifecycle; права третьих лиц сохранены через ссылки/атрибуцию без републикации оригиналов.
- Составлен реестр из 44 источников/записей evidence, включая локальный PDF, новый текст, CyberOrda и отдельные code/evidence/CI ссылки baseline.
- Дополнительно разобраны первоисточники восьми технологических компаний и отраслевых организаций; датированные выводы отделены от переносимых принципов и неприменимого к текущему сценарию LLM-инструментария.
- Сопоставлены DevSecOps baseline, отсутствующие ML-контроли, P0-долги и ограничения локального стенда.
- Подготовлены карта продукта, архитектура, 19 сценариев угроз, 23 критерия приёмки, план на 14-16 недель плюс 25% резерва и 29 задач.
- Добавлены 8 source-to-decision записей с owner, ограничениями и связями до gates/tasks; их структурная связность проверяется кодом.
- В R0 был реализован только документационный валидатор и workflow; с 2026-10-07 добавлен developer runtime, перечисленный отдельно.

## Что не реализовано

Защищённый promotion/verifier service, inference API, poisoning/evasion campaign, inventory/revocation service, drift monitoring и полный ML release/serving restore ещё не реализованы. Постоянный local MLflow с PostgreSQL/TLS, SQL backup/restore и scoped publisher/scorer controllers проверены отдельными компонентами; MLflow ещё не интегрирован с Kubernetes publisher и metadata recovery. Kubernetes Jobs и isolation probes не закрывают полный integration scope. Приняты M02, M03, M06, M07 и M20 в synthetic scope; остальные полные gates не приняты. T03/T04/T26 завершены только в synthetic scope, остальные 26 задач открыты. Прогресс: [журнал реализации](docs/implementation.md). Обучение маленькой синтетической модели выполнено; дообучение ассистента не выполнялось.

## PostgreSQL storage increment

Локально работает отдельный PostgreSQL 18.6: mTLS/TLS 1.3, шесть SQL identities, девять content-addressed tables, append-only runtime privileges, checksum migration и собственный persistent volume. Прошли 367 component checks, включая действительные SQLSTATE denials, wrong/expired certificates и positive controls. Повтор bootstrap сохранил container/keys; idle memory snapshot около 22.4 MiB при лимите 512 MiB, это не worst-case замер. [Воспроизведение и ограничения](docs/storage-lab.md).

Clean checkout component подтверждён на commit `6c289872ec23093493a76b73b4f94f68acdf941a`: [storage run 37676298502](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37676298502), [developer run 37676298438](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37676298438), [Kubernetes run 37676298377](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37676298377) и documentation CI завершились success. Это CI до следующего SQL pipeline slice.

Обычная bridge network публикует БД только на loopback; outbound БД не запрещён. `--internal` не обеспечил действительный host port mapping на этой среде, что выявлено проверкой, а не скрыто. Worker deny policies не менялись.

Новый SQL pipeline локально обучил и оценил модель через отдельные publisher/scorer credentials. Publisher читает train/validation, scorer - holdout; результат хранится в candidates/evaluations, signed report связан с точными dataset/candidate refs и lineage. 26 integration checks прошли в Docker profile, отдельный SQL demo прошёл и с Kubernetes Jobs. AUPRC `0.9323007296445032`, parity max error `2.086162567138672e-7`, release остаётся `unapproved`. Host orchestrator пока привилегирован, независимость controllers и полные M04/M20 не заявляются. M03 принят отдельным последующим gate ниже.

SQL pipeline независимо повторён на commit `18161b8c02499376d3ddd9a276f8aee92c367994`: [storage + pipeline run 37678040396](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37678040396), [legacy developer run 37678040284](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37678040284), [Kubernetes regression run 37678040291](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37678040291) и documentation CI завершились success. Storage workflow строит новую worker image и выполняет настоящие training/evaluation, не использует готовую модель. Kubernetes CI в этом commit проверяет старый versioned-filesystem demo; SQL+Kubernetes подтверждён отдельно локальным запуском, не этим CI job.

## Исполняемый M03

Локально прошёл полный synthetic-profile M03: 36 Linux файловых fixtures, 367 реальных SQL/TLS checks, 26 SQL pipeline checks и 2 сквозные проверки, всего 431 case. Approved dataset reference и hashes split/manifest/lineage/approval до и после denials сохранились. Подмены bytes, manifest/signature, split, stale source, missing objects, traversal и реальные symlink escape отклонены. [Покрытие, команды и ограничения](docs/integrity-gate.md).

Windows host не даёт текущему процессу symlink privilege, поэтому suite выполняется в offline Linux container, без изменения Windows security settings и без skip-as-pass. Все component checks запускаются заново. Отсутствие storage prerequisites = inconclusive, неправильный отказ = fail. T04 закрыта только в этом профиле; полномочия host administrator, независимость controllers и защита от semantic poisoning не объявляются решёнными.

Clean checkout M03 подтверждён на commit `534ed9e23bdd27a607b6976e15c97f3db20a0e77`: [storage/M03 run 37683278769](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37683278769) завершился success, в опубликованном report `status=pass`, 431 case и тот же source SHA-256. [Developer regression 37683278837](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37683278837), [Kubernetes regression 37683278782](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37683278782) и [documentation CI 37683278900](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37683278900) также success. CI создаёт новые ключи/dataset references; совпадение source bytes не означает совпадение всех identities или bit-for-bit container builds.

В этом increment container image audit не завершён: три запроса официального Grype updater закончились TLS/network timeout. Уязвимости образов не подсчитаны, отсутствие базы не записано как «0 findings». Python dependency audit и integrity gate не заменяют image scan; M01 и trusted release остаются незавершёнными.

## Согласованный backup и storage recovery

Реализованы [backup/restore CLI](docs/storage-recovery.md): native PostgreSQL exported snapshot для dump и ledger, DSSE manifest, внешние public trust roots, ограниченный data-only archive и восстановление только в новую БД. Исходные CA, signing keys, container и data не заменяются. Restore создаёт новую SQL identity/storage и не разрешает serving или promotion.

Локально 2026-10-07 прошли 430 checks, включая 367 повторных SQL/TLS probes уже восстановленного экземпляра. Настоящая конкурентная вставка не попала в более ранний snapshot. Ledger всех девяти таблиц совпал; 31 объект / 3 926 350 bytes восстановлены из archive 7 858 806 bytes. Storage restore 11.109 s, до 1 000 golden predictions и проверки evaluation signature 14.562 s, максимальная разница scores 0.0. Images уже были доступны на host; это не cold-machine или production RTO.

Дополнительно оставлен операторский recovery instance `.runtime/recovery/storage-01`, отдельный endpoint `127.0.0.1:15440`. Qualification создавала другой временный экземпляр и удалила только его проверенные owned resources. Source idle transactions после проверки: 0. Отчёты и dumps не публикуются как raw artifacts в Git; CLI evidence содержит только очищенные метаданные.

M17 остаётся inconclusive: нет полного release/serving recovery, динамической проверки отзыва через trust service, ежедневного расписания и offsite copy. Возраст копии <=24 h проверяется при restore, но это не доказательство ежедневного RPO. Ключи подписи не входят в backup и требуют отдельной custody/recovery процедуры.

Clean checkout подтверждён на commit `6722a0355062a3f1aca01ffb9445ebc0e1d1f1f1`: [storage + recovery run 37686666806](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37686666806) прошёл M03 (431 case) и recovery component (430 cases). CI восстановил 16 объектов из 7 813 539-byte archive; до golden verification 5.325799 s, 1 000 scores совпали. Число объектов отличается от локального workspace с накопленной историей. [Developer 37686666906](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37686666906), [Kubernetes 37686666871](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37686666871) и [documentation 37686666742](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37686666742) также завершились success. Эти результаты не закрывают остальной R1 scope.

## Закрытый storage внутри Kubernetes

По [ADR 0008](docs/decisions/0008-private-cluster-storage.md) развёрнут отдельный PostgreSQL profile: ClusterIP, DNS-bound mTLS/TLS 1.3, шесть SQL identities в отдельных namespaces, server deny-egress и restricted non-root StatefulSet с retained PVC. Host SQL source и operator restore instance не заменяются. [Команды и границы](docs/private-cluster-storage.md).

Локально 2026-10-08 (Europe/Moscow) прошли **436 component checks**: 378 SQL/TLS/runtime assertions в шести role Pods, реальные API denials, network negatives с положительными controls, повтор bootstrap, spec/config negatives и сохранение bytes после пересоздания PostgreSQL Pod на прежнем томе. Все IDs checks уникальны. Проверены актуальный image config digest и отсутствие оставшихся probe Jobs; в БД после qualification нет её test records. Source fingerprint `812d9caed8d9007bc67c01b761cd7007b89013b3e8c37a032877b310839835f4`.

Обнаружена и исправлена Linux-проблема общего libpq client: `/dev/null` в качестве password file выдавал stderr warning и ломал strict JSON чтение Kubernetes logs. Теперь используется явно заданный отсутствующий path в role bundle; существующий файл там отвергается. TLS verification не отключалась, посторонний текст из logs не фильтровался. После shared-client изменений M03 повторно прошёл 431 case; developer suite на финальном source fingerprint прошёл 74 cases.

Clean checkout подтверждён на commit `6577de7bc181dbdb462c08fa8eebff00f57a1e0a`: [Kubernetes run 37690561970](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37690561970) завершился success, report содержит 436 уникальных успешных cases и тот же source fingerprint. В этом же job прошли базовые isolation probes и настоящий train/evaluate. [Storage regression 37690562000](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37690562000) подтвердил M03 (431 case) и recovery (430 cases); [developer 37690561976](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37690561976) и [documentation 37690562024](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37690562024) также success. CI создаёт другие ключи, PVC UID и image config digest; это воспроизведение проверяемого поведения, не bit-for-bit builds.

Это подготовленный private storage, не работающие publisher/scorer controllers. Signed migration history добавлена следующим increment ниже; controller RBAC и постоянный serving ещё впереди. Нет HA, KMS, автоматической ротации сертификатов или подтверждённого image vulnerability scan. Namespace quotas не доказывают безопасную суммарную concurrency: probes последовательны, перед постоянными controllers нужны measured requests/limits. M04/M20 и R1 остаются открытыми.

## Подписанная migration history в Kubernetes

Реализован [snapshot import](docs/cluster-storage-migration.md) с внешними trust roots, native advisory lock, maintenance barrier и подписанными intent/receipt. Перенос не меняет исходную БД, не переключает demo и не выдаёт release-ready. Publisher/scorer Pods читают артефакты под собственными mTLS identities; signer private keys и host kubeconfig им не передаются.

Локально 2026-10-08 (Europe/Moscow) прошли **497 уникальных checks**. Перенесены 40 объектов / 3 939 142 bytes из archive 7 885 324 bytes. Проверены настоящий сбой перед записью receipt после commit, закрытый доступ обычного клиента, resume без второй копии, read-only повтор и отказ перезаписывать поздние данные. Повторные 436 storage checks входят в эти 497, их нельзя складывать как независимое покрытие. После замены PostgreSQL Pod ledger и volume UID сохранились; source identity/ledger до и после migration совпали.

1 000 predictions из прочитанных в Kubernetes model/validation bytes совпали с сохранёнными scores: max error **0.0**. Training image `sha256:d79d78d784516d77f48a653c4ce1db8cc2ab31c0a0059de155e73975d365d422` и verification image `sha256:555f547d95418b4752a09f795c24e2af304f249681e3a0afd2bbeedb200669a7` различаются: frozen backup подготовлен до исправления transport. Это успешная compatibility check, не три M06 повтора в одинаковой среде. Проверенный source fingerprint: `e9fffda788c86d99539c0d1284bb8d474c9c6b97e0ab39182e2db44054f8838b`.

При отладке обнаружено зависание `kubectl exec` на большом stdin: `pg_restore --list` завершал чтение после TOC. Ограниченный wrapper теперь дочитывает вход, сохраняет native exit status и не скрывает stderr. Первая попытка остановилась до изменения target; данные не удалялись для повторного запуска. Qualification воспроизводит этот путь настоящим archive, а не mock успешного import.

После изменения shared SQL-session helper повторно прошёл storage recovery suite: 430 cases. Developer regression на том же source fingerprint прошёл 74 cases. Дополнительный live negative с неверным 1 MiB archive подтвердил native-error propagation и неизменность target ledger; он не включён в число 497. Документационный validator прошёл 102 publication files / 40 Markdown documents / 228 local links, Ruff и diff whitespace checks также прошли. Эти проверки не являются полной M18 coverage или image security audit.

Clean checkout подтверждён на commit `1bd78c98ed1e529f8a82ef4f02e7b314a8751b48`: [Kubernetes run 37694981606](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37694981606) завершился success за 7m43s. Прочитанный report содержит 497 уникальных успешных migration cases, 1 000 golden scores и max error 0.0; source fingerprint совпадает с локальным. В свежем CI перенесены 13 объектов / 3 900 229 bytes, training и prediction использовали один CI image `sha256:09f4e28149fc6b1af139427e151b8635a6ba87ff68214484006334dcbe50668f`. Разница с 40 локальными объектами объясняется историей workspace, а не пропуском tables. В этом же job прошли 52 isolation checks, настоящее Kubernetes train/evaluate и 436 private storage checks.

[Storage regression 37694985371](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37694985371) подтвердил M03 (431 case) и recovery (430 cases); [developer 37694981629](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37694981629) и [documentation 37694981589](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37694981589) также success на том же feature commit. Runtime logs/архивы/keys не добавлялись в Git, в workflow выводится очищенный report.

Это component progress T05/T26 и T20, не приёмка полных M04/M17/M20. На момент migration controllers ещё не были реализованы; следующий проверенный increment описан ниже. Независимое approval, serving/revocation и остальные R1 gates остаются открытыми.

## Scoped controller increment

По [ADR 0010](docs/decisions/0010-scoped-controllers.md) publisher и scorer запускают независимые training/prediction Jobs из собственных Kubernetes identities. У них нет host kubeconfig, Docker socket или cluster-admin. Worker admission ограничивает digest image, команду, volumes, ServiceAccount и resources; signer монтируется только scorer. Host launcher остаётся привилегированным оператором, production KMS и multi-tenancy не заявляются. [Команды воспроизведения](docs/scoped-controllers.md).

Локально 2026-10-08 в 18:13:53 UTC прошли **133 уникальные проверки**: 37 request/mocked HTTP, 60 настоящих admission/RBAC, live API TLS/token probes и end-to-end с проверкой сохранённой подписи. Candidate `6bae7af74b250ad9fabb31de4f7c8211e80a1a48b751e761a885bd82cb27b69a`, evaluation `40235dd81a410152c905f5092221545ecf9902957e13f19fb89b2378809f035c`. Protected data/release tables и исходная host БД не изменились, новые candidate/evaluation rows сохранены в private target, временные Jobs/ConfigMaps удалены.

AUPRC **0.9323007296445032**, Python/ONNX parity max error **2.086162567138672e-7**. Peak RSS publisher **159 336 KiB**, scorer **149 896 KiB**, каждый с request/limit 512 MiB. Это последовательный synthetic run, не worst-case нагрузочная квалификация. Source fingerprint `5d4508cbf1a56bb7c588fc23ce620f51dcde85f247b99c3185b5d13de7cc4610`, local image `sha256:6e6769d8a13e1011ff9c247c84133481b5fdeedc6daf2e281a557e27fbfe3b98`, kind manifest `sha256:48fd201aaad7e4b6d005916d451fd45250701d74b9f51265958363b1cd3c0873`. Локальный image label ещё указывает исходный commit `e3940c6`; незакоммиченный код зафиксирован отдельным source fingerprint, а не приписан этому commit.

Тестирование выявило ошибку qualification, а не разрешение privileged Job: Kubernetes schema validator отклонял противоречивый fixture, native admission использует Invalid по умолчанию, TokenRequest CLI выводит forbidden в нижнем регистре. Fixture исправлен, теперь проверяются точные policy/binding/reason и identity. TLS/admission не ослаблялись. Image alias registration и Dockerfile context исправлены отдельно; причина первоначального ErrImageNeverPull сохранена в runbook.

На том же source fingerprint повторно прошли legacy developer qualification (74 cases, три обучения с max probability difference 0.0), M03 (431 case), storage recovery (430 cases) и private Kubernetes storage (436 cases). Последний suite пересоздал PostgreSQL Pod и сохранил ledger и volume UID `1e850f7b-f90a-4daa-b72e-e2ff3c81a615`; новые controller artifacts не потеряны. Это независимые suites с пересекающимся покрытием, их числа нельзя складывать как уникальные гарантии.

Повторная локальная isolation suite также прошла: 52 checks, включая реальные OOM/deadline, PID и egress negatives, на том же fingerprint. Admission/RBAC grants controllers не открыли worker network или worker API privileges.

Clean checkout подтверждён на commit `2ad6f7767cc06fb95b8c159637b5d150c27c77e6`: [Kubernetes run 37823410795](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37823410795) завершился success. Прочитанный job report содержит 133 уникальные успешные controller checks, те же AUPRC/parity и тот же source fingerprint. CI image `sha256:7326b2997ae38cc4a36f7b3e3b0d34732777b911e9c57f88553fa9fcdce410ec`; peak RSS publisher/scorer 159 160/149 400 KiB. CI candidate `62c30d1e8a75a8b9e282e15957b8fb7578cd02e6c48bb5900e18c696d22fcab8`, evaluation `1e1de83b39e2e1aebc6764fc7e65b8b9595f4785e62288503a833f04767669b6`. Ранее в этом же job прошли 52 isolation, 436 private-storage и 497 migration cases; последняя suite повторяет часть storage tests, это не независимые суммируемые проверки.

На том же commit [storage run 37823410834](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37823410834) подтвердил M03 (431) и recovery (430) по прочитанным reports. [Developer run 37823410802](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37823410802) и [documentation run 37823410798](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37823410798) также завершились success. В public logs опубликованы очищенные reports, не `.runtime`, keys, SQL dumps или private diagnostics.

На момент этого increment ordered/replay-resistant protocol оставался следующей работой; его реализация описана ниже. Полные M04/M05/M20, holdout query budget, MLflow, production promotion и private-target backup ещё не закрыты. Новая SQL история после migration не покрыта прежним host backup. Итоговая цель R1 активна, `release_ready=false`.

## Prediction protocol v2 increment

Воспроизведён и исправлен приём `schema_version=999` и произвольного scan в unsigned evaluation result. [Protocol v2](docs/prediction-protocol.md) проверяет точную схему, одноразовый batch, model/request digests и ordered `row_id/score` records до metrics/signing/publication. Response от другого batch, повторный consume, перестановка/дублирование rows, неверные probabilities и scan contract отказывают. Model parser по-прежнему остаётся вне процесса signer. [ADR 0011](docs/decisions/0011-prediction-protocol.md).

Локально прошли **164 contract checks**, включая controlled integration со spies, подтверждающими отсутствие вызовов signer/SQL publication при malformed response. Coverage одного `mlsecops.prediction_protocol`: **100%** statements/branches, 71 statements и 28 branches. Это не full M18 coverage, не native parser coverage и не независимый attack review. Native developer suite прошла 74 checks: три fresh-process обучения, max probability difference 0.0.

2026-10-08 в 18:46:46 UTC прошли **136 controller checks** с настоящими publisher/scorer и worker Jobs. Candidate `1da0b22daf407cd01dc42deed2750852bc26912be01eccf392490bb5225e2ac6`, evaluation `3da18ae66234c3a44848eb42b632a6705e8dbbe311ca249234af74dd2c72e36f`. Signed report связывает 3 000 predictions с request `0322328c2818b6a5fddba75b0d3b4cf5e42a60f8f10cedf8ebec30adb85983b9`, response `8335dc9bebb76691dc3bef8186bb578bf9a431436eaf3bdeef465479564e7b1a` и фактическим отдельным worker в `ml-eval`. Request digest совпал с execution input digest; persisted evaluation независимо прочитан и проверен по evaluator public key.

AUPRC **0.9323007296445032**, parity max error **2.086162567138672e-7**. Publisher/scorer peak RSS 159 448/152 416 KiB. Source fingerprint `9200d4597f40aab27ba1b280b1962964e07acd8ffe4d5db64102f0e2d37b0d11`, local image `sha256:36cd28e900693c0fe6c5c0730ab15b46d1ddfbd020f2a2af0cb941f4e87ebf26`, kind manifest `sha256:3f061042d384a4d5582c29f25eefdf90382db17e2b954cc767fe26863c87847a`. Local revision label указывает исходный `0bb0e68`; новый код связан fingerprint, не приписан старому commit.

После обновления общих callers повторно прошли M03 (**431**) и storage recovery (**430**, 1 000 golden predictions, max error 0.0). Populated private target не сбрасывался для новой migration; её обновлённый golden verifier должен отдельно пройти fresh CI. Первая native regression выявила несовместимое сравнение input image alias с digest: проверка оставлена по фактическому execution digest, разрешённый alias и неверный observed digest закреплены отдельными tests.

Clean checkout подтверждён на commit `37217757a6c7aa2292e8dbe34ac2585e634dbbcf`: [Kubernetes run 37827457968](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37827457968) завершился success. Прочитаны reports: 164 protocol, 136 controller, 52 isolation, 436 private-storage и 497 migration checks, каждый case успешен. Migration повторила golden verifier на свежем target: 1 000 scores, max error 0.0. Fingerprint совпал с локальным; CI image `sha256:e8cd9cf5f69031b0b591d76118a71668cdc311302e885ad588e844ace1681e08`. Candidate `93a9e7c67b8059583c52c801fc472710d4848b5ae79ff218362284eac9941219`, evaluation `011a06ffb9d262cb229b47d07be55b4ac7b4c661d7d751086c79cca3611abbfe`, AUPRC/parity сохранились. Suites частично повторяют проверки; числа не суммируются как независимые гарантии.

На том же commit [developer run 37827457650](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37827457650) подтвердил 164 protocol checks, 100% isolated module coverage и 74 developer checks. [Storage run 37827457583](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37827457583) подтвердил M03 (431) и recovery (430), 1 000 golden scores с error 0.0. [Documentation run 37827457668](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37827457668) также success. Полная developer coverage в этом CI - 20%, не 100%; узкая метрика protocol не заменяет M18.

Single-use state относится к одному последовательному run и не заменяет persistent query budget M07 или release replay prevention M11. Корректный формат не доказывает честные scores malicious worker; scan contract не равен независимому intake M21. Полный live access scope M20 и итоговая приёмка R1 остаются открытыми.

## Live worker boundary increment

2026-10-08 в 19:10:49 UTC прошёл [live access component](docs/live-worker-boundary.md): **137 уникальных checks**, из них 43 unit/controlled и 94 live/orchestration. Каждый из двух workers (`ml-train/trainer`, `ml-eval/evaluator`) получил ENOENT при 29 чтениях credential/holdout/proc paths и timeout при подключении к настоящим SQL/API ClusterIP. Положительные scorer проверки до/после подтвердили доступность endpoints, SQL TLS identity, 3 000 holdout labels и доверенный signer key. Это не подсчёт независимых гарантий безопасности и не отсутствие всех covert channels.

PID namespace живого witness `pid:[4026536791]` отличается от workers `pid:[4026536945]` и `pid:[4026537447]`. Node PID получен из CRI inspection с проверкой running state и Pod UID, не выбран произвольно. Scorer peak RSS до probes 141 004 KiB при 512 MiB limit. Label bytes/key/token не выходили в report. SQL ledger и owned controller resource specifications сохранились, временные resources удалены с UID preconditions; чужой UID дал Conflict без удаления.

Source fingerprint `0a817b73f229acc7c601c01e0ab6cfd60003db896cb7c51a42c08d4048aa080a`, local image `sha256:31b52daacacb0f7bb564f749e6310cac0343ce13f7fd290d401cc9aa205c7294`, kind manifest `sha256:2b4e414731069bf1c47d9944999778d36f46192ac8bde7abd9d1b348b7c716f3`. Local revision label `3721775` относится к исходному commit, новый код связан fingerprint. Review добавил явную проверку optional host/shared PID flags и дополнительных containers, которые нельзя доказать только subset matching. Windows path fixture исправлен до финального прогона.

Developer regression прошла 74 checks, protocol suite - 164; isolated protocol coverage остался 100%. Отдельный local negative подтвердил замену stale component pass на inconclusive при missing prerequisites. Native controller regression на том же fingerprint прошла **136 checks** в 19:12:43 UTC: candidate `c53b0c760e194585c79e7aa4dfe17beec6d853b984e4d1d979c854e486b860e8`, evaluation `06e54a052310f6e899e0c00ed3e6e1aa4822cdaac7e951fce6ee8d0d37afab6f`, AUPRC 0.9323007296445032, parity error 2.086162567138672e-7. Publisher/scorer peak RSS 158 580/152 752 KiB.

Clean checkout подтверждён на commit `99632487c6166631310a1243a82322964d2d8b1c`: [Kubernetes run 37830459019](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37830459019) завершился success, включая новую live suite и cleanup disposable cluster. Прочитанный report содержит 137 уникальных успешных boundary checks, 29 ENOENT на каждую worker identity, SQL/API timeout при действительных before/after positive controls. CI witness `pid:[4026532837]`; оба последовательных workers получили `pid:[4026532904]` после удаления предыдущего. Повторное использование namespace inode между уже завершёнными Jobs не означает совместный namespace с одновременно живым scorer.

CI image `sha256:0c3967e382d0935181685cc135265efb931809dd5d7a83dcae47c1ba20bce46e`, source fingerprint совпал с локальным. В этом же job прошли 136 controller, 164 protocol, 52 isolation, 436 private-storage и 497 migration checks; golden verifier сравнил 1 000 scores с error 0.0. Controller candidate `a21f50003e145028e4fcd77ded323524d0c37349dcfb61287d91e4cc16f515ac`, evaluation `826421864040c100dc222ecd06f843576d77a77ed75a6048a9b2dcf3a9f0d930`, AUPRC/parity сохранились. Suites имеют пересечения, их counts не складываются в число независимых гарантий.

На том же commit [developer run 37830459002](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37830459002), [storage run 37830459016](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37830459016) и [documentation run 37830458978](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37830458978) завершились success. Прочитаны developer reports (43/164/74 checks), M03 (431) и recovery (430, 1 000 scores, error 0.0). M20 остаётся inconclusive до полного объединения subject-bound evidence и native malformed-output path; остальные открытые gates не изменены.

Параллельная ограниченная диагностика M01 не дала базы Grype: host-side запрос schema listing `https://grype.anchore.io/databases/v6/latest.json` завершился connect timeout. Один успешный TLS HEAD к базовому distribution URL с HTTP 404 не доказывает доступность schema listing или DB. Freshness/TLS/hash checks не отключались; image scan по-прежнему не выполнен, CVE count неизвестен. Это не причина блокировать выполненный независимый access test и не основание разрешить release.

## Исполняемый M20: локальная приёмка

2026-10-08 в **19:53:19 UTC** полный [M20 runner](docs/worker-authority-gate.md) завершился pass на текущем source. **722 уникальных успешных cases:** 52 isolation, 164 protocol, 136 controller, 152 native output, 137 live access, 60 contract и 21 integration. Компоненты пересекаются; это не 722 независимые гарантии безопасности. Повторно проверены uniqueness/status/expected/actual, source fingerprint и hashes всех component reports.

Qualification scorer выполнил **21 настоящий prediction Job**: 19 повреждённых responses получили точные отказы без вызова sign/SQL writer и без изменения evaluation history; два положительных контроля действительно подписаны и сохранены. Независимые reader Jobs перечитали обе подписи и subject binding. Model parser в scorer не загружен, peak RSS **204 036 KiB** при 512 MiB limit. Fault injection выполняется после реального transport внутри тестового executor, не выдаётся за exploit parser или доказательство честности любых scores.

Source fingerprint `718367566a39b8d4d4f81fb731d89a012f5bee09333277a2d4e37bbbf7391436`, local image `sha256:1d3097282d04d64be21329fc9c60690c6a64f3517a9df4d102335000a6e933e0`, kind manifest `sha256:b64c16435290fe31de1b879033defbfbf3e0550d208697df883229ec2d005a76`. Revision label `3f161fc` обозначает исходный commit; новый code связан fingerprint, не приписан старому commit. Dataset `05dc61fd25795c960ad1ae59689fdf33467b84cd99c33f2f9a0214e17b815b79`, candidate `89be2ec4a023f389969cbb98d69c01073ab226df2314f7f0558a8429fbf56774`, model `09c48030c2a98d78d74d0a31d4fe18b081e4906abadf5be8a246ec4faa416b8f`.

Три допустимых evaluations: controller positive `7b24f178934cab30904fab15eb0d1834e7ea41cd51b744c099278b71d8150d2e`, native before `49a557daf5d69a8b39ad7ecd2753c3ae0190b6088c047ed1f1e10692735f5c37`, native after `c2a28f4d888219c356301eb661ae3360a5fc5822a7eab7722226969bf2af8c96`. Protected data/release tables не изменены, временные resources очищены, постоянный controller profile сохранился. Private SQL history не сбрасывалась и не входит автоматически в старый host backup.

AUPRC **0.9323007296445032**, parity max error **2.086162567138672e-7**. На том же fingerprint developer regression прошла 74 cases и три fresh-process runs с difference 0.0; protocol suite прошла 164 cases со 100% coverage только своего module. Дополнительные CLI tests подтвердили инвалидацию stale pass при missing prerequisites, Rejected, I/O error и unexpected crash. Это не full M18 coverage.

Clean checkout подтверждён на commit `2831d6c273ca682f0ae9f648336fe27ccf0fa8c9`: [Kubernetes run 37835470267](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37835470267) завершился success. Прочитанный M20 report от **20:05:58 UTC** содержит все 722 уникальных успешных cases и тот же fingerprint. CI image `sha256:1d10550b2fc7e75c1e16a054269d47bc35c3bfb748e887457f2f4016a3ec9dcb`, candidate `172df3ccbeec6b0d340df35c945d3318961222bdfc1db523ecf4427972e2f7b9`. Native scorer peak RSS **205 720 KiB**, 19 rejects без sign/write, два настоящих positive reports. Controller AUPRC/parity сохранились. Перед M20 прошли 436 private-storage и 497 migration checks, 1 000 golden scores с error 0.0; после suite disposable cluster удалён.

CI evaluation references: controller `3c0667cfcd2e471a669a3a944b8c1bd7bcb3ca71ffee6d0943855e19f8b18880`, native before `a69d9103621f4efa79838b46a0af08563ce39e090689d708c0b84e73d739104f`, native after `dd85d24b9446f57b4b4dbf42daddb84b821c4894f03a3b2a07f3d3b51a42906d`. Fresh bootstrap создаёт свои trust roots и signed references; локальные и CI hashes не объявляются идентичными. Внутри каждого run subject binding проверен.

На том же commit [developer run 37835470370](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37835470370) подтвердил 43 boundary unit, 60 M20 contract, 164 protocol и 74 developer cases. [Storage run 37835470340](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37835470340) подтвердил M03 (431) и recovery (430, 1 000 scores, error 0.0). [Documentation run 37835470398](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37835470398) также success. Узкий protocol coverage - 100%, полный host developer measurement - 18%, не выполненный M18 >=95%. Эти suites частично пересекаются.

T26/M20 приняты для оговорённого synthetic local scope. Полный R1 остаётся active/incomplete, `release_ready=false`, остальные gates не становятся pass от успеха M20.

M01: официальный `grype db list` наконец вернул schema v6.1.10, metadata DB от 2026-10-08 и checksum archive. Но последующие `db update` и checksum-bound `db import` снова завершились TLS handshake timeout. Cache пуст, image scan не выполнен, vulnerability count неизвестен; freshness/hash/TLS validation не отключались. Получение metadata не приравнивается к сканированию.

## Что проверяется отдельно

Локальная команда `python scripts/check_docs.py` подтверждает структурную связность документов и ограниченные publication checks. CI повторяет её на опубликованном commit. Актуальный результат смотрите в [GitHub Actions](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions); наличие workflow-файла само по себе не доказывает успешный запуск.

В исходной платформе через GitHub API проверен успешный [run 37211112894](https://github.com/Abrakadabra124/enterprise-devsecops-platform/actions/runs/37211112894). Локальные инфраструктурные результаты от 2026-10-04 используются как историческое evidence, не как новые измерения 2026-10-06.

### Локальная проверка R0.2

2026-10-06 проверены 29 publication files, 24 Markdown-документа, 127 локальных ссылок, 44 source IDs, 23 gate IDs, 29 открытых задач и 8 decision records. Граф зависимостей всех 29 задач не содержит циклов. Это структурные результаты, не независимый научный review.

Дополнительно выполнены 35 отрицательных проверок валидатора через временную подмену чтения в памяти: неверные JSON/schema/date/scope, повтор ключа/ID, неизвестные sources/tasks, gate без связанной задачи, отсутствующий owner/limitation, выход artifact path за репозиторий, ложный runtime status, битые ссылки/якоря, закрытая research-only задача, marker конфликта, незакрытый code block и синтетический token marker. Все 35 отвергнуты. Harness выполнялся локально, не добавлен как постоянная test suite; обычный CI запускает структурный validator, не повторяет эти mutation cases и не вычисляет ML coverage.

## Ограничения исследования R0

Не измерялись актуальные ресурсы PC/кластера, не выбирался настоящий бизнес-dataset, не выполнялись новые security/ML эксперименты, не проверялось соответствие применимому законодательству. Веб-документация `latest` может измениться. Отдельные недоступные страницы обозначены в [реестре](docs/sources.md), выводы не основаны на их предполагаемом содержимом. Обзор не является исчерпывающей оценкой мирового рынка; публикации компаний не заменяют независимую проверку нашего решения.

## Следующий допустимый шаг

Продолжить активную цель R1: довести T01-T02 до полной приёмки, завершить serving части storage/API/network integration, затем MLflow и независимый evaluation budget по зависимостям. M20 повторять при изменениях worker/controller/protocol или добавлении metadata service. DVC не является обязательным инструментом после security ADR; требования воспроизводимости сохраняются. Не публиковать trusted release на основании зелёных M02/M03/M20 или component qualification.
