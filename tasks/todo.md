# Backlog реализации

T21, 26 декабря. [Проверки на d107501](../docs/evidence/r1-2026-12-25.md#проверки-m13-m23-cp2-и-m18-на-d107501)
пройдены автономно. При переходе на стенд соблюдайте границы попыток.

1. Зафиксировать разрешённую ревизию. Измерить [M13, M14 и M15](../docs/operations/ci-serving-native.md)
   на одной попытке с тем же предложением, проверить остановку SQL
   и очистку. Для проверки новых оптимизаций требуется ревизия,
   содержащая изменения d107501, и её собственный хеш критериев.
   Результат на более ранней ревизии не переносить.
2. Для [CP2](../docs/operations/r1-cilium-provenance.md) подтвердить
   состав Cilium и [узла kind](../docs/operations/r1-kind-provenance.md).
   Повторить полный аудит после устранения блокирующих причин.
   Сверка одного манифеста не меняет счётчики покрытия.
3. До сквозной попытки подтвердить права приватного хранилища,
   [перенос оригиналов](../docs/operations/ci-original-media.md)
   и независимые входы M22. Проверить восстановление и финальную
   M18 на одном кандидате. Не считать готовность к передаче выпуском.

T21, 26 декабря. [Автономный перенос оригиналов](../docs/evidence/r1-2026-12-25.md#закрытая-копия-исходных-материалов-m18-на-2aae9ec)
проверен на синтетических файлах. До приёмки нужны реальные доказательства.

1. Для проверки задержки перед M14 использовать только разрешённую
   ревизию и её полную опись. Не менять срок 1800 с и резерв 600 с.
   Подтвердить M13, M14 и M15 в одной попытке, включая проверку очистки.
2. Для рабочего запуска с сохранением оригиналов согласовать защищённый
   носитель до создания кандидата. Нужна одна ревизия с поддержкой описи.
   Выполнить [перенос и чтение](../docs/operations/ci-original-media.md)
   вне Actions. Подтвердить независимое восстановление после утраты
   исходного рабочего каталога. Не смешивать байты двух попыток.
3. Подтвердить CP2, приватную передачу между заданиями и два исхода
   независимого M22. Восстановить тот же черновик, сверить индекс,
   выполнить M18 и полный повтор из чистой копии. Отдельно получить
   решение владельца.

T21, 26 декабря. [Проверки перед M14](../docs/evidence/r1-2026-12-25.md#проверки-перед-m14-на-61bf07f)
на 61bf07f сохраняют все закреплённые идентификаторы и ожидаемые
отказы. Отдельный замер Windows не подтверждает запас на стенде.

1. На разрешённом одноразовом исполнителе проверить одну попытку
   61bf07f. Сверить SHA-256 критериев до начала испытаний.
   Сохранить фактическое время M19, отчёта M13, обоих переходов
   и остаток срока перед каждым этапом.
2. Проверить результаты M13, M14, M15 на одном кандидате, остановку
   SQL, очистку 4/4 и повторную проверку материалов после очистки.
   При отказе действовать [по инструкции](../docs/operations/ci-serving-native.md#действия-при-отказе).
   Не изменять резерв 600 с и окно 1800 с.
3. Закрыть пропуски описи CP2, обработать блокирующие результаты
   аудита, подтвердить раздельный доступ и сохранность оригиналов.
   Получить от независимого проверяющего два результата M22 и отдельное
   заключение по комплекту доказательств. Выполнить на этом же
   кандидате итоговую M18 и полное воспроизведение из чистой копии.

T21, 26 декабря. [Восстановление по исходным архивам](../docs/evidence/r1-2026-12-25.md#восстановление-m18-из-исходных-архивов-на-65af909)
проверено автономно на 65af909.

1. Измерить фактический остаток срока перед M14 и M15 на разрешённом
   стенде. Не переносить отчёты между попытками. Закрыть пробелы
   по описям kind и Cilium Agent, повторить полный аудит CP2.
2. До удаления исполнителя обеспечить разрешённое защищённое хранение
   исходных байтов. Проверить раздельный доступ и восстановление
   в новой доверенной копии. Само наличие подписанных хешей для
   восстановления недостаточно. Не передавать закрытые архивы в GitHub.
3. Получить оба независимых результата M22 и отдельное заключение
   по всем материалам. Сверить хеши плана, карты и черновика по
   независимому каналу. Выполнить [восстановление и проверку](../docs/operations/m18-owner-restore.md)
   и [подготовку индекса](../docs/operations/m18-owner-index.md).
4. Провести M18 и сквозное воспроизведение из чистой копии на одном
   кандидате. Квитанция восстановления не разрешает выпуск.

T21, 26 декабря. [Подготовка M14 и M15](../docs/evidence/r1-2026-12-25.md#подготовка-m14-и-m15-на-3051c52)
проверена на 3051c52 с имитацией инфраструктуры.

1. На разрешённом одноразовом стенде сверить ревизию и попытку.
   Зафиксировать `remaining_seconds` при входе в каждый этап и
   длительности обоих переходов. При отсутствии замера не вычислять
   остаток по времени запуска задания. Не продлевать предложение.
2. Проверить фактические отчёты M13, M14 и M15, остановку SQL,
   очистку 4/4 и повторное чтение после очистки. При отказе сохранить
   точку остановки по [ранбуку](../docs/operations/ci-serving-native.md#как-отличить-нехватку-времени-от-сбоя-подготовки).
3. Закрыть CP2, проверить раздельный доступ и сохранность исходных
   материалов, получить независимый M22 и завершить приёмку
   на одном кандидате по списку ниже.

T21, 26 декабря. [Сборка с M22](../docs/evidence/r1-2026-12-25.md#проверка-архива-m22-на-8ece159)
на 8ece159 проверена автономно на синтетических данных.
Подтверждение настоящего выпуска остаётся открытым.

1. Измерить на разрешённом одноразовом исполнителе время от выдачи
   предложения до проверок M14 и M15. Сохранить окно 1800 с,
   резерв 600 с и отдельный результат очистки. Не менять дату выдачи.
2. Закрыть CP2. Проверить полноту описей узла kind и Cilium Agent,
   обработать оставшиеся блокирующие идентификаторы и повторить аудит
   по образам и исходникам того же кандидата.
3. Подтвердить права закрытого хранилища и сохранность оригиналов
   после удаления исполнителя. Для исходных архивов требуется
   разрешённый закрытый носитель. Не загружать их в GitHub.
4. Заранее закрепить независимого проверяющего, его ключ и план.
   Получить два результата M22 и подтверждение владельца о связи
   кампании с попыткой. Применить [ранбук оператора](../docs/operations/ci-primary-recovery.md#сборка-22-отчётов-по-записи-v3-с-архивом-m22).
5. На одном кандидате пройти M18 и получить решение владельца.
   Подтвердить рабочий запуск, наблюдение, откат, восстановление
   и отрицательные проверки из чистой копии. Не переносить отчёты
   предыдущих попыток и не считать черновик допуском.

T21, 26 декабря. [Исходные материалы M19](../docs/evidence/r1-2026-12-25.md#опись-m19-на-65b5ce6)
добавлены к сборке черновика на 65b5ce6. Нужны следующие действия.

1. Проверить обе квитанции M19 после открытия отчёта и измерить
   покрытие по правилам защищённого задания. На 65b5ce6 у модуля
   нет ветвей, что не удовлетворяет требованиям задания.
2. Сопоставить независимый M22 с полными привязками M18 и той же
   попыткой. Проверить отказы при потере объекта или подмене владельца.
   Получить два независимых результата и подтвердить привязку
   `campaign_id` в закрытом журнале владельца.
3. На разрешённом стенде измерить время до M14 и M15 в пределах
   исходного окна и подтвердить очистку. Проверить права закрытого
   хранилища и повторное чтение всех исходных байтов после удаления
   исполнителя. Не переносить отчёты одной попытки в другую.
4. Завершить аудит CP2, приёмку 22 отчётов M18 и решение владельца.
   Воспроизвести рабочий путь целиком из чистой копии.

T21, 26 декабря. [Подготовка M06 и проверка M10](../docs/evidence/r1-2026-12-25.md#решения-m06-и-m10-на-beac1c2)
подключены к сборке 20 отчётов на beac1c2. Синтетическая проверка не
заменяет измерений на одном рабочем кандидате.

1. На разрешённом одноразовом исполнителе проверить остаток времени
   перед M14 и M15, сохранив окно 1800 с и необходимый резерв 600 с.
   Зафиксировать выполненные проверки, причину отказа и очистку.
2. Измерить M19 после проверки единственного предложения M05 и до M16
   и M17. Подтвердить остановку базы по исходной привязке, сохранить
   отчёт и измерения до удаления контейнера. При повторном чтении
   сверить архив с теми же M05, M17 и планом.
3. Подтвердить доступ к приватному хранилищу и сохранность исходных
   байтов на разрешённом закрытом носителе после удаления исполнителя.
   Проверить все квитанции и архивы. Не помещать в GitHub дампы или
   архивы исходных измерений.
4. Закрыть аудит CP2 и получить две независимые проверки M22.
   Сопоставить с критериями все 22 отчёта M18 для одного кандидата,
   получить решение владельца и воспроизвести весь путь из чистой копии.

T21, 26 декабря. [Подготовка M13 и 18 отчётов](../docs/evidence/r1-2026-12-25.md#подготовка-m13-и-18-отчётов-на-85500fa)
проверены на 85500fa в автономных тестах. Длительность на стенде неизвестна.

1. На разрешённом одноразовом исполнителе измерить путь от выдачи до
   M14 и M15. Сохранить порог 600 с, показать результат по каждому
   этапу и подтверждение очистки. Не переносить результаты другой попытки.
2. Подтвердить права приватного хранилища и передачу исходных байтов
   на разрешённом закрытом носителе. После удаления производителя
   повторно прочитать оба архива и обе квитанции вместе с остальными
   материалами. Не выгружать архивы и дамп в GitHub.
3. Присоединить M06, M10, M19 и независимый M22 того же кандидата.
   Закрыть CP2, подтвердить все 22 дочерних отчёта M18 и решение
   владельца, затем воспроизвести весь путь из чистой копии.

Порядок подключения оставшихся оригиналов на раздельном пути пока
проверен только по коду.

- В [подготовке](../scripts/ci_original_bootstrap.py) разместить M06
  после M21 до M08 и M09. При частичном запуске сервиса экспериментов
  выполнить адресную очистку и [независимую проверку остановки](../scripts/ci_decision_steps.py).
  До продолжения убедиться, что порт 15445 свободен для M10 и M16.
- После очистки кластеров M23 и M05 подтвердить исходную фиксацию,
  сохранить M06 и измерить M10 на ещё работающем хранилище. Передать
  привязку решения с [квитанцией M06 и M10](../scripts/ci_decision_campaign.py).
- В [публикации](../scripts/ci_campaign_publish.py) измерить M19 после
  `prepare_from_isolation` и до M16 и M17. Наблюдения за дополнительными
  развёртываниями не должны нарушить начальную проверку единственного
  предложения. После остановки исходной базы выполнить
  [архивирование M19](../scripts/ci_inventory_replay.py) до удаления
  контейнера. Подтвердить повторное чтение по исходным привязкам.
  Проверить сохранность копии вне одноразового исполнителя.

T21, 26 декабря. [Подписанные контрольные суммы на 03e1439](../docs/evidence/r1-2026-12-25.md#подписанные-контрольные-суммы-на-03e1439)
проверены на синтетических материалах. Формат записи поддерживает передачу
восьми контрольных сумм и четырёх привязок. Содержимое архивов не передаётся.

1. До рабочей попытки проверить доступ к приватному хранилищу в рамках
   отдельного допуска. Подтвердить, что у оператора есть независимые
   исходные привязки, проверяемый ключ издателя и разрешённый закрытый
   носитель для байтов архивов. Не переносить пакет или дамп в GitHub.
2. Для той же попытки сверить опись M05 и её ссылку на M21. Проверить
   наличие архивов M01, M04, M05, M20 и M21, затем соответствие их
   оригиналов замороженному кандидату. Один хеш M05 не даёт этих отчётов.
3. Подтвердить M13, M14 и M15 в исходном окне и повторное чтение
   материалов после удаления производителя. Сохранить требования к CP2,
   отдельным оригиналам M06, M10, M19, независимому M22 и решению
   владельца по всем 22 дочерним отчётам M18.

T21, 26 декабря. [Восстановление 13 отчётов](../docs/evidence/r1-2026-12-25.md#сборка-13-отчётов-на-2684527)
на 2684527 прошло проверку на синтетических материалах. В новом режиме
обязательны оригиналы обеих статистических кампаний вместе с M23 и
восстановлением. Выдача разрешения на выпуск не входит в эту операцию.

1. Подтвердить разделение доступа к приватному хранилищу по отдельному
   допуску. Согласовать и проверить независимое получение двух хешей
   квитанций и хеша зашифрованной копии вместе с пятью хешами M16 и M17.
   Удаление производителя до подтверждения сохранности оригиналов
   оставляет попытку без доказательств.
2. На одной попытке получить наблюдения M13, M14 и M15 в пределах
   исходного времени. Для отдельных получателей проверить журналы,
   очистку и [восстановление по исходным данным](../docs/operations/ci-primary-recovery.md#тринадцать-отчётов-с-исходными-m08-и-m09).
   Сохранить отказ, если не хватает резерва 600 с.
3. Присоединить остальные оригиналы к этому же предложению по полному
   плану M18. Закрыть аудит CP2, получить два независимых результата M22
   и решение владельца. Воспроизвести принятый кандидат из чистой копии.

T21, 26 декабря. [Отказ перед M14](../docs/evidence/r1-2026-12-25.md#фактический-отказ-перед-m14-на-0e2971a)
подтверждён на 0e2971a. Критический путь в одной попытке сократился
примерно на 247 с. На 25d0488 в изолированном сценарии M08 и M09
выполняются после M21 до M05, а M23 проверяется перед записью черновика.
[Режим проверки одиннадцати отчётов](../docs/operations/ci-primary-recovery.md#проверка-m23-вместе-с-восстановлением)
не включает M08 и M09.

1. Для раздельной проверки подтвердить доступ читателя и издателя без
   изменения полномочий задач. Предыдущие разовые разрешения использованы.
   Не запускать защищённый код по разрешению для другой ревизии.
2. Подтвердить доверенное сохранение и независимое получение оригиналов
   M08, M09, M16, M17 и M23 с привязкой к одной попытке. Сверить каждый
   архив и повторно прочитать его после очистки. Закрыть разрыв между
   локальным сохранением и доставкой эталонных хешей оператору.
3. Для одного исходного предложения измерить путь до начала M14 и M15.
   Требовать остаток 600 с у каждого входа. Оценка 1068 с до M14 не
   учитывает смену кластера. Измерять с момента выдачи предложения.
   Не продлевать окно и не считать пропуск шагов ускорением.
4. До выпуска закрыть CP2 по полным описям и находкам, получить два
   независимых результата M22, подтвердить план владельца и собрать
   полный M18. Воспроизвести принятую ревизию из чистой копии.

T21, 26 декабря. [Проверка 7c48377](../docs/evidence/r1-2026-12-25.md#проверка-7c48377-и-исходные-m16-и-m17-в-cp5)
добавила M16 и M17 между подготовкой и передачей пакетов. Нужны защищённое
сохранение двух исходных архивов после удаления исполнителя, сверка пяти
контрольных сумм независимым сборщиком и [проверка после восстановления](../docs/operations/ci-primary-recovery.md).
Срок предложения и обязательный резерв 600 с не менять. Для совместной
приёмки проверить M23 до отключения исходной базы.

T21, 26 декабря. [Проверка cb557df](../docs/evidence/r1-2026-12-25.md#проверка-cb557df-и-передача-критериев-cp5)
связала исходный M02 с M05 и проверила счётчики после восстановления.
Для совместного запуска требуется сохранить и перепроверить исходные
M16 и M17 до передачи кандидата получателям. В M23 требуется доступ
к исходной SQL при замене учебного кластера.
[Порядок отказа и проверки](../docs/operations/original-producer.md).
Прохождение M14 и M15 с M23 на одном кандидате не подтверждено.

T21, 26 декабря. [Проверка b5c7c74](../docs/evidence/r1-2026-12-25.md#проверка-b5c7c74-и-отказ-до-измерений-m14)
выполнила 515 проверок M13. Перед M14 остаток оказался меньше 600 с.
Следующий шаг по CP5 требует [проверки прав](../docs/operations/store-access-proof.md),
раздельного запуска получателей после остановки источника и независимой
сверки обеих квитанций на том же кандидате. Запуск v4 сам по себе не
даёт разрешения на кампанию. Оставить R1 закрытым до полного M18.

T21, 25 декабря. [Результаты проверки](../docs/evidence/r1-2026-12-25.md)
включают исходные M13-M17 в одной попытке, отдельный M23 с пересчитанными
контрольными суммами, проверку отсутствующего [плана M18](../docs/operations/final-evidence.md)
и тесты [архива M22](../docs/operations/m18-review-primary.md).
Для полного запуска требуется до измерений подтвердить область покрытия,
ключ независимого проверяющего и внешний хеш плана. Получить два результата
M22, завершить проверку образов, подтвердить сохранение приватных материалов
и собрать все 22 исходных отчёта одного кандидата. Сохранять запрет выпуска
при недостатке данных или отказе любого обязательного этапа.

14 ноября T29/M23 принят на одном кандидате в synthetic CPU профиле.
Следующие задачи недели 12 охватывают staged rollout, измеряемый откат и
независимое восстановление. [Результаты и границы M23](../docs/evidence/m23-acceptance-d0313d6.md).

CP4/T29 2026-11-12: [Kubernetes audit increment](../docs/evidence/kubernetes-audit-2026-11-12.md)
4aeece4 /43102906649 success: durable audit и refusal/recovery соединены с promoter.
Full T29 остаётся открытым, включая observer deadline regression, остальные actual
sources, mandatory serving profile и свежие M13/M14. M18/R1 не объявлены завершёнными.

CP4/T17 2026-11-07 МСК: **[M14 fresh load acceptance](../docs/evidence/m14-load-acceptance-bbff69e.md) pass**, `bbff69e` / 42297023903 success. 143 cases (137 contracts + 6 aggregate), 15672/15672 correct, 130.6 RPS, p95=103.052346 ms, p99=117.668110 ms, 0 normal errors/429; overload/recovery и cleanup подтверждены. Source/policy/methods/primary bindings сверены. T17 lab profile принят; далее T18/M15. Исторический shutdown failure остаётся reliability debt R1-B08, не объявлен исправленным. M10/M19, independent M22 0/2, image findings, оставшиеся CP4/CP5 и общий M18/R1 открыты. Записи ниже - история конкретных commits.

CP3/T16 2026-11-06: **[M13 synthetic serving acceptance](../docs/evidence/m13-privacy-acceptance-2026-11-06.md) pass**, `b03a5d9` / 42248499786 success. 438 cases (430 contracts + 8 aggregate criteria), 1116 Linux method executions с повторами / 0 skips; новая gate logic 144 statements / 22 branches 100%. Primary source/policy/methods и cleanup сверены; clean Windows subset85/0. T16 принят в этом профиле. Далее неделя10/T17/M14; M10/M19, independent M22 0/2, image findings, CP4/CP5 и весь R1 остаются открытыми. Более ранние записи ниже описывают состояние на соответствующих commits.

CP3/T16 2026-11-06: [закрытые service-log windows](../docs/evidence/kubernetes-service-privacy-2026-11-06.md) **component pass**, `0d5ad83` / 42240476139 success. Четыре окна storage/trust для actual и controlled CLI, четыре positive leak controls, private packets перечитаны после cleanup; 244 Linux methods / 0 skips, новые modules 100%. Чистый Windows checkout с новой venv: 244 methods / 18 POSIX skips. Source SQL/cluster cleanup verified. Далее fresh M13 composition/acceptance; полный M13/R1, independent M22 0/2 и image findings остаются открытыми.

CP3/T16 2026-11-06: [ordinary CLI privacy](../docs/evidence/kubernetes-cli-privacy-2026-11-06.md) **component pass**, `36cd71d` / 42225259346 success. 22 CLI checks + 28 actual-candidate checks, 222 Linux executions / 0 skips, 175 clean Windows tests. Три CLI modules проходят 95% statements/branches отдельно; closed audit, parent recheck и owned cleanup подтверждены. Full M13 остаётся inconclusive: service-output inventory/closed windows, controlled/actual composition и общий gate. M22 independent 0/2, image findings и M18/R1 открыты.

CP3/T14 2026-11-06: [M11 acceptance](../docs/evidence/m11-trust-acceptance-2026-11-06.md) pass на `21317fd` / 42202109996: 141 cases, 656 Linux method executions, source/primary reports/cleanup verified, clean checkout 26 methods. Механизм trust lifecycle принят в synthetic scope; T14 остаётся открыт по зависимости T13/M10 и общей candidate-bound delivery chain. Далее T16/M13: Kubernetes output channels, private audit correlation и public projection. Independent M22 0/2 и остальные R1 blockers сохраняются.

CP3/T14 2026-11-06: [live release signer component](../docs/evidence/release-signer-live-2026-11-06.md) проверен: `94f56a3` / 42198344418 success, 68 native cases, 56 tests, source/cleanup readback. T14 не закрыта: общая candidate-bound M11, независимый M22 0/2 и остальные R1 gates остаются обязательными.

T11/T12/CP2 2026-10-29: [native balanced candidate](../docs/noise-training-validation.md#подтверждённый-native-результат-2026-10-29-мск) прошёл **M08/M09 на одном candidate**, `e7d166e`: 35 poisoning scenarios / 0 violations, evasion drop 0.0318367, ONNX parity 2.5172e-07. Paired `2d3e43e` pass на всех трёх fixed probes. Это закрывает прежние measured M08/M09 failures для этого source/candidate, не весь CP2. FPR/Brier regression опубликованы. Далее full main regression, M22, T02 system findings и CP3-CP5; 12 dispatch placeholders сохраняются.

T02 node candidate 2026-10-29: [native build/audit f8a15c4](../docs/operations/node-candidate.md#native-результат-2026-10-29-мск), builder success, audit fail; Critical/High 67/394 -> 61/349. Обновление только Kubernetes недостаточно, candidate не принят. Полный T02 остаётся открытым. Следующая обязательная работа CP2 - T12/M09 actual-candidate binding, формат, parity и frozen evasion без ослабления исходных критериев.

T02 2026-10-29 МСК: [native diagnostic scan](../docs/evidence/cp2-system-images-2026-10-28.md#native-diagnostic-scan-завершён-2026-10-29-мск) завершён: 14/14 scanned, 4/14 application coverage, fail; Go controls и cleanup pass. [Node patch candidate 1.36.6](../docs/operations/node-candidate.md) реализован для отдельного hosted build/audit, без adoption, native ещё требуется. Остальные R1 blockers сохраняются. Предыдущие записи ниже являются историей этапа.

T02 update: Cilium 1.20.4 regression прошла M01/M04/M05/M21; optional-distro fix подтверждён 14/14 native observations при прежнем coverage 4/14. Оба Go controls прошли native на f12476c. Diagnostic scan unapproved system inventories реализован без возможности pass: **197 audit cases + 12 tests pass**, native ожидается. [Evidence](../docs/evidence/cp2-system-images-2026-10-28.md). System application coverage, реальные CVE и model failures остаются обязательными блокерами CP2.

T02 system coverage 2026-10-28: [фактические packages и main checkpoint](../docs/evidence/cp2-system-images-2026-10-28.md), observed 4/14 coverage / 13 package observations, main 7 success / 3 failure. Optional-distro diagnostics исправлена и проверена controlled tests; native verification ожидается. Cilium 1.20.4 закреплён, отдельные Kubernetes/audit runs выполняются. Следом application profiles и remediation реальных system findings, без waivers и без ослабления model gates.

T02 2026-10-28: [новый storage artifact опубликован и принят компонентными проверками](../docs/evidence/cp2-runtime-adoption-2026-10-28.md), immutable/anonymous readback pass, общий pin обновлён для fresh states. filelock/MLflow fixed locks проходят audit с неизменным source output. Developer/Storage/Kubernetes на `1dc1f05`, исправленный Tracking и полный component image audit на `37fe32b` success. Полное observed system/application coverage и model gates остаются обязательными; T02/CP2/R1 не закрыты.

**Активная очередь:** [R1-B01-R1-B08 и CP1-CP5](../docs/r1-delivery.md), следующий checkpoint CP2 после принятых M01/M04/M05. Общий entrypoint R1-B01 остаётся обязательным до финальной приёмки. Исторические Txx/gates ниже не удалены и не ослаблены. [FI backlog](../docs/future-improvements.md) не исполняется до R1 и явной команды владельца; новую работу привязывать к обязательному blocker/criterion.

T16 current: [ADR 0049 private primary audit evidence](../docs/decisions/0049-private-audit-evidence.md), **[native a7a09c8 verified](../docs/evidence/audit-evidence-a7a09c8-native.md)**: 85 cases, Linux 20 packet / 26 parent-output / 56 export-IO tests без skips, 10 terminal CI: 6 success / 4 failure. [Evidence](../docs/evidence/audit-evidence-2026-10-20.md) сохраняет replay/ledger/fsync RED и review; [RB-68/PB-42](../docs/operations/audit-evidence-troubleshooting.md). Не закрывать task по этому компоненту: production lifecycle/429/503 privacy, service logs, subject composition и public gate projection ещё обязательны.

T16 approved metrics: **native 93de1b6 verified**, 35 metrics tests / 0 skips, collector/probe 100%, 78 actual-candidate cases и 69 approved samples. [Evidence](../docs/evidence/serving-metrics-2026-10-19.md): 10 terminal CI, 6 success / 4 failure; source-lock correction подтверждена, исторический fail сохранён. [RB-62/PB-36](../docs/operations/serving-metrics-troubleshooting.md). Остались controller/all-output/export/correlation, полный M13 и image/ML blockers.

T16 worker increment: безопасная диагностика CLI/import и Linux core/dumpability guard реализованы; [native d2c48bf](../docs/evidence/worker-privacy-2026-10-19.md): 13 tests / 0 skips, guard 100%, 77 candidate cases pass. Intake test regression исправлена и проверена Linux CI: 36 Developer tests, Intake 66/66, M21 122 pass. Все 10 CI terminal: 6 success / 4 failure; Windows symlink error и image/ML blockers сохранены. Не закрывает весь worker/controller output scope или M13. [RB-61/PB-35](../docs/operations/worker-privacy-troubleshooting.md).

T16 update 2026-10-19: [existing output privacy](../docs/evidence/serving-privacy-2026-10-19.md) проверена на native 621d355: 17 privacy tests / 0 skips, 77 actual-candidate cases, 12 privacy requests / 36 durable events. Все 10 CI terminal: 6 success / 4 failure, M20 723/M21 122 pass; четыре image/ML failures сохраняются. T16 открыта: worker channels/metrics/cardinality/export/full correlation не закрыты; [RB-60/PB-34](../docs/operations/serving-privacy-troubleshooting.md).

T01, T03-T06 и T26 завершены для synthetic-only профиля; остальные **23 задачи открыты**, реализация начата 2026-10-07. Результаты и границы каждой приёмки в [STATUS](../STATUS.md). Каждый раздел - результат одной или нескольких коротких итераций. Номера gates ссылаются на [полную приёмку](../docs/acceptance.md). Runner `mlsecops.acceptance` выполняет M01-M08, M20 и M21, а неподключённые полные проверки возвращают inconclusive. Исполняемый M08 подтверждён отказом на фактическом candidate, а не passing robustness. Эти gates не закрывают автоматически более широкий T02/T07-T11/T27 lifecycle. T25-T29 добавлены исследованием R0.2; ID сохраняют историю, порядок задают зависимости и [календарный план](plan.md). Ранняя проверка компонента не заменяет позднюю интеграционную приёмку.

## T01
- [x] Scope, inventory и acceptance runner. Зависимости: нет. Gate: M01.
- CP1 `ab00a4e`: M01 pass / 10 cases из clean hosted checkout; [доказательства](../STATUS.md). T02 image/P0 remediation и общий продуктовый walkthrough ещё не приняты.
- Результат: требования к labels/данным, resources inventory, machine-readable report schema и CLI runner с явным fail для отсутствующих checks.
- Проверка: недоступный tool/несовместимый foundation блокирует bootstrap; повторная инвентаризация не меняет текущий runtime.

## T02

21 ноября 2026 года в полном аудите подтверждены 10/14 runtime-целей, 18 основных сканов и 28 дополнительных координат. Остались прикладное покрытие четырёх образов и устранение блокирующих находок. [Измерение и отказ выпуска](../docs/evidence/kubernetes-supplemental-scans-2026-11-20.md).
- [ ] Foundation P0 и совместимые зависимости. Зависимость: T01. Gate: M01.
- CP2 image scope: [наблюдаемый inventory](../docs/container-audit.md#фактические-образы-среды-cp2) проверен в native [40750705961](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40750705961): 14 images, полное coverage 4/14, before/after reconciliation пройдена, audit fail. Текущий collector: 18 methods / 66 branches pass; 185 audit cases pass. Application profiles и устранение findings ещё требуются; T02/R1-B02 открыты.
- История CP2 2026-10-28 до adoption: [tracking включён в обязательный audit](../docs/container-audit.md#расширение-cp2-на-tracking), native scan выявил 56 High matches. [Brotli remediation](../docs/operations/image-audit-troubleshooting.md#cp2-brotli-в-закреплённых-wolfi-images) на `edc6862` прошла 74 worker / 435 storage checks, 1 000 golden rows/error 0.0; worker и оба candidates имели 0 Critical/High/Unknown, baseline storage оставался уязвим. Последующие publication, immutable readback, fresh-state adoption и five-workflow regression подтверждены [новым evidence](../docs/evidence/cp2-runtime-adoption-2026-10-28.md). Исторический failure сохранён; T02/CP2 не закрыты из-за полного runtime scope и model gates.
- Новый component 2026-10-11: [candidate storage rehearsal](../docs/storage-candidate.md), 434 native checks, 1 000 golden predictions/error 0.0 и 47 controlled contracts локально и в [CI 3b4aaa0](../docs/evidence/storage-candidate-2026-10-11.md). Source/target свежие, working SQL не меняется. Подтверждена совместимость, не security adoption; отдельный pull failure сохранён как inconclusive. Baseline storage/developer/Kubernetes regression прошла, M20 722 checks; новый security scan fail, candidate storage 3 Critical/88 High, worker 55 High.
- Прогресс: [storage snapshot/restore](../docs/storage-recovery.md) сохраняет ledger; baseline [image audit](../docs/container-audit.md) дал fail: worker 56 High, storage 7 Critical/101 High matches. [69 triage groups](../docs/evidence/container-audit-2026-10-08.md) сохранены. [Candidate experiment локально и в CI](../docs/evidence/image-candidates-2026-10-09.md) повторил 74 worker и 123 audit/candidate checks. Same-DB comparison: worker 55 High, storage 1 Critical/79 High и четыре новых advisory IDs; оба candidates fail. Далее: supported runtime remediation и scoped storage restore-to-new-target, без смены working SQL. Полный inventory, P0 и adoption ещё не приняты.
- Результат: pinned version matrix, отдельное окружение, проверка registry maintenance path, storage decision, идемпотентный bootstrap и rollback migration plan.
- Проверка: два bootstrap, schema migration/restore smoke, отсутствие потери артефактов/ключей; lockfile и runtime соответствуют inventory.

## T03
- [x] Dataset generator, schema и passport. Зависимость: T02. Gate: M02.
- Evidence: 44 source/intake checks, schema/expiry/feedback/signature negatives и dataset card. Только синтетика; unresolved foundation P0 не объявляются закрытыми этим gate.
- Результат: deterministic synthetic generator, data dictionary, ranges, source approval, label/split policy; роли владельцев отмечены.
- Проверка: valid/invalid fixtures, отсутствие PII и train-test leakage, точное повторение generated inputs.

## T04
- [x] Quarantine, versioned source и signed manifests. Зависимость: T03. Gates: M02, M03.
- Evidence: [executable M03](../docs/integrity-gate.md), 36 файловых fixtures, 367 SQL/TLS checks, 26 pipeline checks и 2 сквозные проверки. Доверенные curator/host остаются допущением; M04/M20 не закрыты.
- Решение: DVC не принят после dependency security spike; [ADR 0005](../docs/decisions/0005-data-lineage.md) заменяет его фиксированным source lock без изменения acceptance. M02 и M03 работают, незакрытые foundation P0 не объявляются решёнными этим gate.
- Результат: state machine dataset, artifact hashes, split manifests, rejection report и storage permissions.
- Проверка: single-byte tamper, source expiry, traversal/symlink, duplicate rows, missing object; approved версия не перезаписывается.

## T05
- [x] Identity и изоляция. Зависимость: T04. Gate: M04.
- CP1 `61c6849`: M04 pass / 764 cases, полные native API/SQL/network matrices связаны с текущими resource/source/image identities. Основной review и проверка трёх fixes завершены; [run и доказательства](../STATUS.md), [runbook](../docs/kubernetes-lab.md#cp1-m04m05-и-отказ-training-при-настоящем-inference). M05 и общая R1-приёмка отдельно открыты.
- Прогресс до CP1: отдельные namespaces/ServiceAccounts, реальные API denials, Cilium probes и SQL storage ACL. [Private cluster storage](../docs/private-cluster-storage.md) прошёл 436 component checks; теперь включён в свежую полную M04 integration вместе с serving identities.
- [Signed migration](../docs/cluster-storage-migration.md) прошла 497 локальных checks. Следующий [controller component](../docs/scoped-controllers.md) прошёл 133: scoped RBAC/admission, API TLS и реальное обучение/оценка из отдельных Jobs. Это не закрывает полный M04.
- Результат: role/access matrix, namespace/storage/network policies и restricted service accounts.
- Проверка: фактические разрешённые/запрещённые операции trainer/evaluator/serving, не только RBAC simulation.

## T06
- [x] Sandboxed training Jobs. Зависимость: T05. Gate: M05.
- CP1 `ab00a4e`: M05 pass / 58 cases, 13 overlapping Running observations при deadline/OOM и неизменный actual-candidate HTTP/ONNX inference до/во время/после. Native `61c6849` fail на отсутствующем proposal report сохранён; исправление принято новым native запуском. [Доказательства и границы](../STATUS.md). Не control HTTP fixture, не release approval и не M14 load acceptance.
- Прогресс: настоящий Job backend, admission, deadline, PID/OOM/egress probes и cleanup проверены; влияние на будущий настоящий serving service ещё не измерено.
- Результат: Job runner без host privileges, лимиты, deadlines, pinned image и cleanup.
- Проверка: denied egress, timeout, memory exhaustion, отсутствие signing secrets и влияния на serving.

## T07
- [ ] CPU pipeline и export. Зависимость: T06. Gate: M06.
- Интеграция 2026-10-11: [общий M06 dispatcher и CI evidence](../docs/reproducibility-gate.md) заново запускает campaign и сверяет файлы/requests/digests/MLflow. Локально и в clean-checkout run `38136658929` на `c9e672f` прошли 18 cases и 47 controlled contracts. Это численная приёмка, не автоматическое завершение всего T07/T08 lifecycle.
- Новый component 2026-10-11: [native reproducibility campaign](../docs/reproducibility.md), три fresh-process повтора и по одному actual seed/data/environment изменению. Локально 6 training/6 prediction/6 MLflow records, 33 controlled comparator cases; baseline difference 0.0, mutations не приняты как повторы. Полный gate/dispatcher не закрыт. Добавлены [ранбуки и read-only плейбук](../docs/runbooks.md).
- Результат: preprocess/train DAG с seed/hyperparameters и machine-readable outputs; fit только на train.
- Проверка: три fresh-process runs, сравнение входов и predictions; mutation inputs не маскируется cache hit.

## T08
- [ ] MLflow tracking и lineage. Зависимость: T07. Gate: M06.
- Новый local component: [PostgreSQL/TLS service и CI](../docs/tracking-service.md), отдельные DB identities, host publisher, persistence обеих services. Локально и в clean-checkout run `38131527513` на `40d26dc` прошли 54 native + 16 controlled checks и 74 worker checks. T08 остаётся открытой: Kubernetes publisher, metadata-loss/recovery и полный M06 ещё нужны.
- Прогресс: [MLflow 3.17.0 spike и clean-checkout CI](../docs/tracking-spike.md): отдельный hashed lock, 91 package dependency audit без findings/skips локально; audit, три реальные training runs и 53 HTTP access/artifact/restart checks повторены в CI `a48a9dc`, run `38129646455` success. Это offline SQLite probe, не замена PostgreSQL/TLS или завершённая интеграция publisher; последующая native mutation campaign описана в T07.
- Результат: защищённый MLflow, отдельная metadata DB, run-to-material binding и artifact access tests. Только внешний publisher получает право записи; training worker не получает его credentials.
- Проверка: anonymous/чужая identity запрещены, потеря metadata не меняет runtime alias, повторное обучение сохраняет отдельные runs.

## T09
- [ ] Frozen evaluation policy. Зависимость: T08. Gate: M07.
- Increment 2026-10-11: [единый M07](../docs/evaluation-gate.md) заново исполняет controlled/native checks и сверяет source/policy/data/request/evaluation. Локально и в clean-checkout CI `38142949998` на `51ddfef` прошли 86 cases. Более широкая зависимость T08 сохраняется.
- Результат: model card, clean baseline, slice definitions, threshold/CI policy до final holdout, бизнес-dataset stop conditions.
- Проверка: dummy comparison, sample counts, disjoint entities и label maturity; недостаток данных = inconclusive.
- Предыдущий component increment 2026-10-11: [code-bound frozen lab policy](../docs/frozen-evaluation.md), explicit inconclusive, DummyClassifier AP equivalence, paired IID intervals и controlled train-only preprocessing. Позже включён в M07; зависимости T08 остаются открытыми.

## T10
- [ ] Independent evaluator. Зависимости: T09, T26. Gate: M07.
- Follow-up 2026-10-11: [RB-27](../docs/operations/qualification-environment-troubleshooting.md) сохраняет M07 concurrent-denial failure на первом CI attempt и success одного повторного запуска без изменения кода. Bounded receipt diagnostics реализована с 11 redaction/propagation tests и exact receipt binding, без ослабления budget/assertion. Причина старого отказа остаётся unknown, а не исправленной задним числом; новые CI outcomes в STATUS.
- Increment 2026-10-11: M07 dispatcher связывает signed report с первичными SQL materials, проверяет budget во второй owned БД, отвергает stale/partial evidence. 13 runner tests, 100% gate statements/branches локально. Это не завершение всего T10 и не разрешение release.
- Результат: trusted scorer вне prediction worker, holdout access budget, signed subject-bound evaluation reports. Labels и signing keys недоступны worker.
- Проверка: report swap, попытка trainer прочесть holdout, missing metric, signature mismatch; deny self-approval.
- Increment 2026-10-11: [read_evaluation](../mlsecops/storage_pipeline.py) сверяет expected candidate, signed metrics, execution/protocol и существующий reservation; native promoter read-back без labels. 24 native SQL/model checks, не общая M07-приёмка.
- Предыдущий component increment 2026-10-11: [постоянный holdout budget](../docs/operations/holdout-budget.md) в SQL/scoped-controller scorer, atomic reservation до labels/worker, signed receipt, concurrent processes/restart/new-run negatives. Позже включён в M07, но полный T10 остаётся открыт; восстановление старого snapshot не имеет внешнего anti-rollback witness.

## T11
- [ ] Poisoning benchmark. Зависимость: T10. Gate: M08.
- CP2 2026-10-28: [fresh candidate-bound M08](../docs/poisoning-benchmark.md#исполняемый-m08-для-существующего-кандидата) проверен в [40747492224](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40747492224), `518ada6`: 68 checks, 35 trainings/predictions, 251 primary files, actual model replay error 0.0. Gate fail: 10 violations при 5% poisoning; release_ready=false. Интеграция завершена, устойчивость и независимые M22 challenges остаются открыты. Подробнее в [STATUS](../STATUS.md).
- Сверка evidence 2026-10-11: [primary-material verifier](../docs/poisoning-benchmark.md) заново вычисляет все метрики и связывает 35 cases с 251 сохранённым файлом. Локально integrity pass при неизменном robustness fail; 17 verifier tests. Это компонент, не полный M08 и не устранение 10 measured violations.
- Increment 2026-10-11: [native 30+5 matrix](../docs/poisoning-benchmark.md), protocol frozen до запуска. Локально 35 trainings/35 predictions; 10 targeted-ASR violations при 5% poisoning. M08/T11 не закрыты: failure не waived, нужна общая gate/material integration и последующее обоснованное устранение риска. Independent M22 challenges не выполнены.
- Результат: clean controls + label-flip/backdoor matrix, ASR/CIs/utility deltas и полный отчёт failures/bypasses.
- Проверка: known-violation fixtures блокируются, challenge outcomes не скрываются, train-only attacker budget соблюдён.

## T12
- [ ] Safe format и robustness probes. Зависимость: T11. Gate: M09.
- 2026-10-29: [M09 actual-candidate integration](../docs/evidence/m09-candidate-2026-10-29.md) проверена native `0150f62`: 42 cases, 18 001 predictions, 3 000 golden rows/error 2.086162567138672e-07, 0 mismatches, 12 abstentions, 28 primary files. Evasion fail 0.07183673469387755 >0.05 сохранён, SQL cleanup pass. 20 gate/regression + 35 controlled methods pass; 146/146 statements, 34/34 branches. Полный T12/M09 и прежние T02/T11 blockers остаются открытыми.
- Mitigation 2026-10-13: [paired robust training](../docs/robust-training-protocol.md), [PB-19/RB-37](../docs/operations/robust-training-troubleshooting.md). 14 native workers/47 primary files; candidate сохраняет utility, но recall drop 0.052245/0.062241/0.061433 всё ещё >0.05. Кандидат не adopted, исходные thresholds не менялись. [Evidence](../docs/evidence/robust-training-2026-10-13.md); следующий design review должен учитывать clean/attacked TP и новые независимые проверки, не tuning на опубликованных probes. Полный M09 остаётся открыт.
- Increment 2026-10-13: [frozen evasion/domain support](../docs/robustness-protocol.md), [PB-18/RB-36](../docs/operations/robustness-troubleshooting.md). Исполняемый abstain core и реальные isolated train/intake/prediction probes; 17 controlled methods, два local replays, 12 outside-support abstentions. Измерено падение recall 0.07183673469387755 >0.05; failure не waived. Следом нужны заранее обоснованные mitigations с независимыми probes, release/serving integration и общий M09. Наличие OOD guard не устраняет атак внутри [0,1]^6.
- [Clean-checkout CI 5e3bb21](../docs/evidence/robustness-2026-10-13.md) подтвердил execution complete, primary readback и те же metrics, source_dirty=false; workflow failure не подавлен. M20/M21 и functional regression остались pass. Это evidence выявленного риска, не закрытие T12/M09.
- Компонент 2026-10-11: [linear-onnx-v2](../docs/model-contract.md), точный graph/parameter/output contract, 1000-row real CPU parity и отрицательные fixtures. Evasion, OOD/abstain и полный M09 остаются открытыми.
- Результат: ONNX allowlist, parity report, declared evasion suite, ограниченный OOD/abstain policy.
- Проверка: pickle/external tensor/custom operator/oversized graph отклоняются до load; golden cases соответствуют Python output.

## T13
- [ ] Release bundle и promotion verifier. Зависимости: T12, T25, T27. Gate: M10.
- CP3 2026-10-29: [изолированный promotion Job](../docs/kubernetes-promotion.md#native-результат-2026-10-29-мск), native `a5452ee`, [40797761104](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40797761104) success: 13 cases / 5 CLI Jobs, actual refusal/no-write, controlled positive/readback/retry и revoke refusal, cleanup verified. Linux 41 tests, driver 100% branches. Full M10 остаётся inconclusive; далее normal serving integration и остальные CP3 критерии.
- CP3 2026-10-29: [Kubernetes authority](../docs/kubernetes-trust.md#native-результат-2026-10-29-мск), native `eb1fc5c`, [40795449072](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40795449072) success: 79 cases, отдельные CA/PVC, SQL/TLS/network запреты, signed revocation и outage recovery, cleanup verified. Linux 39 tests pass. Подключение promotion CLI и serving deployment к этому сервису, полные M10/M11 остаются открытыми.
- Native 2026-10-29: [promotion CLI](../docs/promotion-entrypoint.md#native-результат-2026-10-29-мск), `d78e451`, [40792286657](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40792286657), 44 integration cases pass: actual-candidate refusal и controlled CLI exact retry -> Reader/HTTP/revocation. 33 adjacent/probe + 11 controller tests, core 100% ветвей. Команда не получает signing keys и не создаёт approval. Scoped deployed controller и полный M10 остаются открытыми.
- Проверенный increment 2026-10-14: [durable SQL journal + signed-chain admission](../docs/promotion-ledger.md), [PB-21/RB-40/RB-41](../docs/operations/promotion-ledger-troubleshooting.md). Current retry, sequence/expiry/concurrency и event readback; 108 native SQL checks и 106 local methods pass, [evidence](../docs/evidence/promotion-ledger-2026-10-14.md). Scoped controller/serving, trust lifecycle и полный backup/restore ledger ещё не приняты, T13 остаётся открыт.
- Increment 2026-10-14: [release descriptor, supplemental materials и отдельная авторизация](../docs/release-authorization.md); SQL proposal readback и fail-closed M01-M23 report contract. [PB-20/RB-38/RB-39](../docs/operations/release-authorization-troubleshooting.md), [evidence](../docs/evidence/release-authorization-2026-10-14.md). Durable state transition/concurrency/replay, scoped controller, полный общий evidence bundle и M10 ещё нужны. Не использовать controlled all-pass fixtures для native approval.
- Foundation 2026-10-11: [signed candidate materials](../docs/material-bundle.md), 9-object verification closure, offline signature/binding checks, SQL publication/serving readback, 12 native checks. [PB-11/RB-22/RB-23](../docs/operations/material-bundle-troubleshooting.md). Capsule unapproved; full release schema, ML-BOM/model card, approval, full gates и promotion state machine ещё нужны. Это не M10 pass и не закрытие T13.
- Результат: versioned format, signatures/envelopes, subject/environment/policy binding, approval и idempotent state transition.
- Проверка: весь negative promotion suite; данные, model, report и runtime image проверяются как один release.

## T14
- [ ] Trust lifecycle. Зависимость: T13. Gate: M11.
- **M11 mechanism pass 2026-11-06:** [свежий report](../docs/evidence/m11-trust-acceptance-2026-11-06.md), 141 cases на `21317fd`, CI 42202109996 success. Отзывы model/key/root, expiry, replay, clock/cache, controlled rollback и live signer rotations пройдены; source/cleanup проверены. Открытый checkbox относится к зависимости T13/M10 и общей delivery chain, а не к отсутствию исполняемого M11. Следующий обязательный runtime gate - T16/M13.
- CP3 2026-11-06: [release signer SQL/history/restore](../docs/evidence/release-signer-history-2026-11-06.md), `a501ac5` / 42194888914 success. 37 rotation + 36 recovery cases, 46 Linux methods, 152/48 полностью покрыты. История трёх переходов сохранена при независимом restore; 1 000 golden rows/error 0.0, 6.047658 s до golden, cleanup verified. Первый job failed из-за epoch/ISO bug, existing serving step success; ошибка воспроизведена и исправлена. Далее live signer serving с новым signed release и общий M11. Independent M22 0/2 и полный R1 остаются открытыми.
- CP3 2026-11-06: [live root rotation](../docs/evidence/candidate-root-rotation-2026-11-06.md), `45c6bf8` / 42183215170 success. HTTP отказ за 4.358405479 s, recovery с прежним signed permit и model, golden error 0.0. Primary 7 -> 8 / peer 1 -> 2, сохранённые history/revocations, unchanged model storage/retry. 586 Linux method executions, live-root 197/70 100%, 977 actual assertions с повторами; source/report/cleanup verified. Fresh Windows clone/new venv: 77 tests pass. Далее release-signing key rotation и общий M11; M22 independent 0/2 и полный R1 не закрыты.
- CP3 2026-10-30 МСК: [плановая online authority-root rotation](../docs/evidence/authority-root-rotation-2026-10-30.md), `d18c361` / 40959762631 success. Две подписи, exact 2 -> 3 transition, прежняя history/revocations, unchanged model storage/retry, четыре точных отказа, 14 cold и 22 new-config serving checks. 502 Linux method executions / 0 skips, 326/108 полностью покрыты; audit canary, rollback, 900 actual assertions с повторами и cleanup прошли. Fresh Windows clone: 43 tests pass. Далее live root-change trace и release-signing key rotation; controlled pass не закрывает M11/M18/R1, independent M22 остаётся 0/2.
- CP3 2026-10-30 МСК: [разрешённый whole-bundle rollback](../docs/evidence/bundle-rollback-2026-10-29.md), `f2f102c` / 40952320387 success. A -> B -> A с новыми selections 1 -> 2 -> 3 и exact прежним bundle; три history refusals, retry без записей и revoked target denial. 459 Linux method executions, пять модулей 381/134 полностью покрыты, 22/22/22 ordinary serving checks и 834 actual assertions с повторами; source/report/cleanup verified. Полные M11/M16/R1 открыты; следующий обязательный trust increment - root/key rotation, затем общая candidate-bound приёмка. M22 independent 0/2 и image blockers сохраняются.
- Audit U03 2026-10-29: [Linux filesystem boundaries verified](../docs/evidence/artifact-files-2026-10-29.md), `6c65a83` / 40945576220 success. 379 methods, 0 skips, contracts 146/50 полностью покрыты; actual serving, 849 typed assertions с повторами, independent revocations, source/snapshot/cleanup verified. Windows ACL/reparse и полный R1 остаются открытыми. Далее rotation/authorized rollback и обязательная общая приёмка; M22 independent 0/2.
- Audit integration 2026-10-29: [U01 POSIX / U02 fixes](../docs/evidence/unsafe-api-fixes-2026-10-29.md), `9362c04`, serving 40940461445 и tracking 40940542906 success. Key file canary 6/6, key/SQL coverage 100%; 357 serving Linux methods, 903 actual assertions с повторами, 16 native SQL checks и M06 pass. Source-lock mismatch исправлен без изменения данных. U03/Windows ACL и основной report остаются открытыми; independent M22 0/2. T14/M11 не закрыты: rotation/authorized rollback и полная приёмка обязательны.
- CP3 2026-10-29: [independent actual model/key revocations](../docs/evidence/independent-authorities-2026-10-29.md), `bfe295b` / 40936376995 success. Model/key first 503 4.686277214 / 5.688685663 s, отдельные CA/PVC/history, точные final cold causes и zero workers, peer history/journal unchanged. 328 Linux methods, 837 actual assertions с повторами; source/report/cleanup verified. Далее rotation/authorized rollback и audit fixes; полный M11 остаётся открыт, M22 independent 0/2.
- CP3 2026-10-29: [actual signed trust replay](../docs/evidence/candidate-trust-replay-2026-10-29.md), `dba0f75` / 40922974146 success. Still-valid v5 отказан после v7 именно по trust_version_replay; пять 503, cache invalidation, no-late-ML, свежий Reader и новый working Engine. 277 Linux methods; replay/harness 118 statements / 24 branches, 100%; policy Job 131 typed assertion, actual группа 757 с повторами. Source/report/full snapshot/cleanup проверены. Далее независимые actual model/key authority states, rotation/rollback; полный M11 остаётся открыт.
- CP3 2026-10-29: [actual-candidate clock/cache](../docs/evidence/candidate-clock-cache-2026-10-29.md), `2b11bf5` / 40916783930 success. Пять injected dependency faults, exact reasons, 25 denial observations, no-late-ML, cache invalidation и same-candidate recovery. 264 Linux methods; новая probe 81 statements / 10 branches, 100%; base 185 typed assertions, вся actual группа 653 с повторениями. Source/report/full journal/cleanup проверены. Далее actual signed trust-version replay; независимый model revoke, rotation/rollback и полный M11 остаются обязательными.
- CP3 2026-10-29: [actual-candidate outage/blackhole/policy](../docs/evidence/candidate-trust-lifecycle-2026-10-29.md), `0485996` / 40911041271 success. Точные cold причины, восстановление same-candidate Reader, no-auto-reactivation, полный journal unchanged и последующий необратимый key revoke. 615 typed assertions с повторениями, 251 Linux method execution; source/report/cleanup verified. Actual clock/cache, независимый model-revocation, rotation/rollback и полный M11 остаются обязательными.
- CP3 2026-10-29: [bootstrap + unexpired replay](../docs/evidence/runtime-bootstrap-replay-2026-10-29.md), `801a9ed` / 40905790753 success. 243 Linux method executions; pinned ORT initialized до model input, sequence 1 ещё valid и точно отказан, journal unchanged, retry sequence 2 и subsequent inference pass. Actual key revocation 70 typed cases, first 503 4.288907611 s; cleanup/source verified. Полный M11 остаётся открыт: actual-candidate остальные faults/clock, rotation и rollback authorization.
- CP3 2026-10-29: [полный journal snapshot](../docs/promotion-snapshot.md#проверенный-hosted-result-2026-10-29), `b191555` / [40898945667](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40898945667) success. 200 Linux methods, startup после ORT global logger настройки, unchanged authorities/events/heads при expired retry и key revocation, ordinary serving/recovery и cleanup. Следующий обязательный сценарий - ещё действующий старый sequence после нового; общий M11 остаётся открыт.
- CP3 2026-10-29: [actual-candidate key revocation](../docs/evidence/candidate-key-revocation-2026-10-29.md), `71a77b0` / [40826185111](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40826185111) success. 70 key cases pass, first HTTP 503 за 5.290494312 s, exact cold Reader `trust_key_revoked`, no-auto-reactivation и cleanup. 176 Linux methods; CAS inventory сверено, отдельный journal snapshot в этом run отсутствует. Root/key rotation, replay/rollback/negative clock и полный M11 остаются открытыми.
- CP3 2026-10-29: [approval expiry/recovery](../docs/evidence/approval-expiry-2026-10-29.md), `9485893` / [40824901925](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40824901925) success. Первый полный 503 за 0.994447708 s до expiry, 68 observations, cold refusal, expired retry/no writes и новый sequence 2 -> обычный CLI. 151 Linux tests, owned cleanup verified. Key/root rotation, остальные replay/clock/rollback и общий candidate-bound M11 ещё требуются; intermittent startup stderr остаётся открытым.
- CP3 2026-10-29: [native blackhole](../docs/evidence/trust-blackhole-2026-10-29.md), `b5a933e` / [40823156897](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40823156897) success. Первый полный 503 за 13.149598977 s, 41 denial, TCP timeout/recovery и no-auto-reactivation; outage/policy/revocation pass. 145 Linux tests, fault modules 100% branches, source/cleanup verified. Полный M11 остаётся открыт: candidate-bound expiry/key/replay/rollback/negative clock и общая приёмка; intermittent worker stderr не объяснён.
- Increment 2026-10-14: [ADR 0029](../docs/decisions/0029-online-trust.md), отдельная TLS SQL authority, root-signed policy/version, irreversible revoke и lease максимум 60 s с учётом задержки/expiry/clock rollback. На `214cc3c` 45 native checks pass, реальный outage denial 59.992019191 s; 156 local adjacent methods pass. Promotion SDK требует fresh read; [PB-23/RB-44/RB-45](../docs/operations/trust-troubleshooting.md) и [evidence](../docs/evidence/online-trust-2026-10-14.md). Serving endpoint, root rotation, rollback authorization и полный M11 не закрыты этим компонентом.
- Результат: revocation/expiry policy, trust lease, key rotation и контролируемый rollback authorization.
- Проверка: old policy/foreign environment/replay/revoked signer/clock skew; отказ после истечения lease без тихого fallback.

## T15
- [M12 native pass](../docs/evidence/m12-inference-2026-10-29.md): `5fd9d30`, [40819797749](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40819797749), 180 cases, 169 Linux preflight methods, golden error 0.0, правильные timestamps/bindings и cleanup. Task пока открыт: причина прежнего worker load exchange failure не установлена; зависимость T14/M11 также не закрыта. Следующий шаг - полный M11 и M13 без утраты отрицательных сценариев и без объявления общего R1 готовым.
- [Live trust на обычном CLI](../docs/kubernetes-serving.md#подтверждённый-live-trust-run): `df580e7`, [40811175913](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40811175913) success, 132 Linux tests. Outage first 503 59.801724223 s, policy change/revocation/no-auto-reactivation, owned cleanup. Предыдущий initial readiness failure сохраняется с неизвестной причиной. Далее полный candidate-bound M11/M12, expiry/clock/rollback/slow-trust, input/TOCTOU и M13; component pass не закрывает эти пункты.
- [Обычный CLI + постоянный Kubernetes worker](../docs/kubernetes-serving.md#native-результат-2026-10-29-мск): `e068328`, [40806590954](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40806590954) **success**, 48 probe checks, 96+24 Linux tests. Actual candidate отказан; controlled promotion -> один persistent worker -> HTTP/ONNX golden parity 7.5834e-08 -> stopped-worker 503 -> cold revocation refusal. Cleanup verified. Full M12 остаётся inconclusive; next: live trust lifecycle, полная input/TOCTOU матрица и M13 channel/retention evidence на обычном runtime.
- Slice после `cdea4236`: [HTTP outage trace](../docs/evidence/http-trust-outage-2026-10-15.md) и [RB-52](../docs/operations/candidate-serving-troubleshooting.md). Native `2905e70` выявил late 503 60.082361397 s; [ADR 0033](../docs/decisions/0033-serving-retirement.md) отделяет invalidation от cleanup. **На `e9120e0` 46 cases pass, первый 503 59.995078784 s**. Failure-first tests и оба traces сохранены. Далее bounded response при slow/blackholed trust reads и оставшаяся production Reader/privacy/audit acceptance; один stopped-authority run не закрывает полный M11/M12.
- Новый qualification path после `afdc05c`: [ADR 0032](../docs/decisions/0032-candidate-serving-qualification.md), неизменённый actual proposal, purpose-separated permit, same Engine/HTTP/worker. На `0a47b7b` 39 actual-candidate native cases pass, golden error 0.0; [PB-26/RB-50/RB-51](../docs/operations/candidate-serving-troubleshooting.md), [evidence](../docs/evidence/candidate-serving-2026-10-15.md). Qualification не закрывает M12 и не разрешает release. Следующий slice - timestamped HTTP trust outage <=60 s с online recovery.
- [ ] Inference API и loader. Зависимость: T14. Gate: M12.
- Increment после `a711ffa`: [ADR 0031/API](../docs/serving-api.md), persistent Docker ONNX session, named-input loopback HTTP, before/after trust checks, deadlines/cleanup и cancellation accounting. [PB-25/RB-48/RB-49](../docs/operations/serving-troubleshooting.md), [evidence](../docs/evidence/serving-api-2026-10-14.md). На `d0d4423` и отдельно после resource/startup corrections на `2942255` по 34 native HTTP/ONNX/TLS checks pass; test assurance не превращается в real approval. Исправления имеют 50 serving methods / 94% coverage, adjacent suite 137 pass. Полный candidate-bound M12 и HTTP outage trace остаются обязательными.
- Increment 2026-10-14: [ADR 0030](../docs/decisions/0030-current-release-reader.md), Reader проверяет current head/event, authorization, current trust и неизменяемые bytes. На `37397ce` 18 native TLS SQL checks pass, 86 local adjacent methods pass. [PB-24/RB-46/RB-47](../docs/operations/release-reader-troubleshooting.md), [evidence](../docs/evidence/release-reader-2026-10-14.md). Это pre-runtime component с controlled positive fixture, не verified ONNX load/readiness или HTTP API; задача остаётся открытой.
- Результат: API schema, verified readiness, atomic bundle load и явные ошибки/abstain.
- Проверка: request limit suite, malicious paths/URLs не поддерживаются, TOCTOU и missing signature не дают ready.

## T16
- **Текущий результат:** [M13 pass на b03a5d9](../docs/evidence/m13-privacy-acceptance-2026-11-06.md), 438 cases, source/primary/cleanup verified. История компонентов ниже не отменяет этот текущий scoped результат и не снимает остальные release blockers.
- [Ordinary CLI privacy 36cd71d](../docs/evidence/kubernetes-cli-privacy-2026-11-06.md): 42225259346 success, 22 CLI + 28 actual checks, 222 Linux tests / 0 skips, per-module coverage gate pass. `configured()/audit_path`, 429/503, shutdown и retained snapshot проверены. CLI не наблюдает независимый admission; общий M13 остаётся inconclusive до service windows и composition gate.
- [ADR 0048](../docs/decisions/0048-privacy-acceptance.md): **[native b0df48e verified](../docs/evidence/privacy-evidence-b0df48e-native.md)**, 83 cases, Linux 14 + 22 tests без skips, checker 100%; CI 6 success / 4 failure, attempt 1. [Local RED/review](../docs/evidence/privacy-evidence-2026-10-20.md), [RB-67/PB-41](../docs/operations/privacy-evidence-troubleshooting.md). До полного M13 обязательны private primary snapshots/HTTP linkage, production lifecycle/429/503, service-log observations, subject composition и strict public projection. M13 dispatch остаётся inconclusive.
- [ADR 0047](../docs/decisions/0047-serving-output-observation.md): **[native 2a70ffc verified](../docs/evidence/serving-output-2a70ffc-native.md)**, 82 cases, 19 output / 38 privacy Linux methods, probes 100%, 6 success / 4 failure CI. [Карта каналов](../docs/privacy-output-map.md), deferred snapshot publication, sealed nested captures, [RB-66/PB-40](../docs/operations/serving-output-troubleshooting.md). Следом full M13 aggregation; shared/local forced-stop recovery не доказан, T16 и release blockers открыты.
- Private correlation [ADR 0046](../docs/decisions/0046-private-audit-correlation.md): **native 54cbe50 verified**, 64 tests / 0 skips / 100%, 81 actual-candidate case; [полный report/CI](../docs/evidence/audit-correlation-54cbe50-native.md), [RB-65/PB-39](../docs/operations/audit-correlation-troubleshooting.md). Source/run/report/authority snapshot проверен против primary materials; controlled release отделён от actual qualification. 10 terminal CI, 6 success / 4 failure. Далее output-channel map, remaining end-to-end canaries и отдельная M13 aggregation; T16 пока открыта.
- Public audit export [ADR 0045](../docs/decisions/0045-public-audit-export.md): **native f0d0542 verified**, 46 tests / 0 skips, 80 candidate cases, 332 events / 83 completed / 0 unresolved; [evidence](../docs/evidence/audit-export-2026-10-19.md), [RB-64/PB-38](../docs/operations/audit-export-troubleshooting.md). 10 terminal CI, latest attempts 6 success / 4 failure; первый M07 failure сохранён, retry не устраняет неизвестную причину. Full all-output и private source-to-request correlation остаются обязательными зависимостями M13.
- Controller/transport privacy: [ADR 0044](../docs/decisions/0044-controller-process-privacy.md), [native fe1437e](../docs/evidence/controller-privacy-2026-10-19.md), [RB-63/PB-37](../docs/operations/controller-privacy-troubleshooting.md). Linux 18 guard + 70 lifecycle tests / 0 skips, actual controller snapshot, M20 725 / M21 122 и 78 candidate cases pass; CI 6 success / 4 failure. Не полная M13-приёмка.
- [x] Privacy, quotas и audit. Зависимость: T15. Gate: M13. Synthetic serving acceptance b03a5d9/42248499786; полный R1 не принят.
- HTTP increment, native verified 2026-10-19: [ADR 0040](../docs/decisions/0040-serving-http-audit.md), обязательный audit до body/executor, own durable intent до 200, actual send/cancel и slot lifetime. [281e902 evidence](../docs/evidence/serving-http-audit-2026-10-18.md): 48 HTTP tests / 0 skips, module 100%, 74 candidate cases, audit pair 8/8; CI 6 success / 4 failure. All-output canaries/cardinality/correlation остаются следующими. Windows concurrent real-fsync не квалифицирован. Исторические checkpoints ниже не описывают текущий HTTP code.
- Component 2026-10-18: [audit admission](../docs/decisions/0039-audit-admission.md), четыре reserved events, owned durable ack и event schema 2. [Native 01ec902](../docs/evidence/audit-admission-2026-10-18.md): 77 methods / 0 skips, schema 100%, core 94/98 branches, retention 102/102; 72 serving regression cases pass. CI 6 success / 4 failure. Следом обязательное HTTP подключение, actual send/cancellation, sink/deadline cases и all-output privacy/cardinality. M13 не закрыт.
- [Context handoff / ADR 0038](../docs/decisions/0038-serving-audit-context.md): implemented, local 169 adjacent tests pass / context 100%; [native 503b68b attempt 2](../docs/evidence/serving-context-2026-10-16.md) 72 cases pass. Release и qualification разделены, private refs не добавляются в HTTP JSON. CI 6 success / 4 failure; M07 first-attempt instability остаётся unexplained. ASGI event production/admission/canaries ещё не реализованы.
- [Branch quality slice](../docs/evidence/audit-branches-2026-10-16.md): native 42ce792, core 76/80 branches = 95%, retention 102/102 = 100%; Linux 61 audit + 10 checker tests без skips, serving regression 67 pass. Независимый per-module branch gate обязателен в CI; весь T16/M18 не закрыт.
- [Retention / ADR 0037](../docs/decisions/0037-audit-retention.md): opt-in bounded Linux spool, общий payload budget и clean restart; [native b2b3bf6](../docs/evidence/audit-retention-2026-10-16.md): исторические 51 tests pass / 0 skips, core/retention Cover 97%/93%, serving regression 67 pass. Отдельный branch критерий двух модулей закрыт следующим increment выше; crash/reboot reconciliation и HTTP correlation/canaries остаются открытыми.
- [Audit core / ADR 0036](../docs/decisions/0036-serving-audit-journal.md) добавляет bounded private spool и failure ownership, не HTTP integration. Следом нужны retention/rotation, ASGI correlation и all-output canaries; T16 остаётся открыт.
- Частичный increment 2026-10-15: [ADR 0035](../docs/decisions/0035-serving-client-quotas.md), bounded local client identity/rate/in-flight и [RB-54/PB-28](../docs/operations/serving-client-troubleshooting.md). [Native 687a7c7](../docs/evidence/serving-clients-2026-10-15.md): 67 actual-candidate cases pass, quota/refill/accounting и trust recovery подтверждены после исправления диагностического polling. Audit/retention/cardinality и полный M13 остаются открытыми.
- Результат: auth, per-client throttling, redaction, bounded-cardinality telemetry и trace-to-release correlation. Public evidence не содержит приватных identifiers/URLs или угадываемых hashes чувствительных значений; masking не объявляется differential privacy.
- Проверка: test canaries не появляются в logs/evidence, чужие identity отвергаются, raw features не сохраняются по умолчанию.

## T17
- [x] Нагрузочный профиль synthetic local-cpu. Зависимость: T16. Gate: M14, source `bbff69e`. Исторический shutdown debt остаётся в R1-B08 до M18.
- [Baseline 3861d8a](../docs/evidence/m14-load-baseline-2026-11-06.md), run42266248228: полный замер и cleanup выполнены; 2676 корректных ответов, 112383 ответа429, successful p95=442.319ms. Normal-load contract fail, overload/recovery pass; на этом историческом source T17 оставался открыт. Последующая fresh acceptance описана выше.
- Результат: benchmark runner, client-side distribution, resource measurements и overload decision.
- Проверка: воспроизводимый payload/compute profile, отдельные intentional negatives, отсутствие скрытого исключения timeouts.

## T18

- 2026-11-07: [Операторская панель и fresh M13/M15](../docs/evidence/monitoring-dashboard-2026-11-07.md) приняты на `6fa4d96`: M15 188criteria, M13 512criteria/9staticprivacyrequests, contracts350Linuxexecutions/0skips, clean checkout37/0. Cleanup и primary replay подтверждены. T18 lab scope завершён; T29/M23 и весь R1 остаются обязательными.

- 2026-11-07: [общий M15](../docs/evidence/m15-monitoring-acceptance-2026-11-07.md) pass, `bd90286` /42339902029:167criteria,12000observations,3signedreceipts(max0.437768848s),200delayedpositive labels,quarantine10claims/1row,15SQLdenials,source+cleanup+offline replay verified. Contracts329Linux executions/0skips, native310с повторами/0skips, новая gate logic183/24 100%, clean Windows8/0. M15 принят, T18 ещё не закрыт: operator JSON endpoint есть, визуальная dashboard не поставлена; M23 security-event delivery остаётся отдельной обязательной задачей.

- 2026-11-07: [fresh M13 с monitoring и feedback](../docs/evidence/m13-monitoring-feedback-2026-11-07.md) pass, `582b34c` /42337722963 success: 491 criteria, 1014 observations, 11 feedback CLI commands, 5 closed service windows, source bindings и cleanup/offline replay verified. Clean checkout 41 tests / 0 skips. M15 regression success, но общая M15 acceptance и T18/R1 ещё открыты. Следующий шаг - агрегатор M15 без ослабления критериев.

- 2026-11-07: [monitoring privacy matrix](../docs/evidence/monitoring-privacy-2026-11-07.md) controlled component pass, `d8cb286` /42334890962 success,49Linux tests/0skips и49/0clean Windows checkout;1000HTTP observations,подписанные labels/retry,auth/quota,canary capture,audit40events. Actual-candidate M13 с monitoring и feedback CLI privacy остаётся следующим обязательным шагом, не принят по fixture tests.

- 2026-11-07: [M14 с работающим monitoring](../docs/evidence/m14-monitored-load-cab2cad.md) pass, `cab2cad` /42331530833:153cases,12958correct,p95=128.355589ms,p99=139.386008ms,14082observations/14windows/26receipts,shutdown+cleanup+offline primary verification. M15 regression42331530755+42331530771 success. Далее fresh M13 с monitoring и общая M15 acceptance; T18/R1 не закрыты, independent M22 0/2.

- Component 2026-11-07: [epoch registry и cold restart](../docs/evidence/monitoring-restart-2026-11-07.md), `361b7dd` /42327687983+42327687810 success. Reuse запрещён после process crash, новый epoch явно сообщает history loss; full history restore не заявлен. 142+77+52Linux tests/0skips, native12000observations/3receipts,quarantine+cleanup+offline replay. [Плейбук](../docs/operations/monitoring-restart.md). Далее M13/M14 с включённым monitoring и полная M15 acceptance.

- Component 2026-11-07: [feedback quarantine](../docs/evidence/feedback-quarantine-2026-11-07.md), `9162a2f` /42325145874 success. Actual HTTP IDs -> SQL quarantine10claims/1row, retry/curator readback,15 direct permission denials, защищённые tables/promotion unchanged. Cleanup и offline primary replay success. Contracts129+77+52Linux tests/0skips. [Ранбук](../docs/operations/feedback-quarantine.md). Full M15 ещё требует restart/recovery, fresh M13/M14 и общей acceptance.
- [x] Model/data/security monitoring в границах M15 lab профиля. Зависимость: T17. Gate: M15. Семь security-event contracts и fail-closed audit sink остаются отдельной T29/M23.
- Native component `acb5b18` /42322768934 success: [evidence](../docs/evidence/monitoring-native-2026-11-07.md).12000 actual ONNX/HTTP observations,10 clean+2 shift windows,3 signed receipts(max0.368848423s),200 delayed positives/retry. Worker/SQL/cluster cleanup и post-cleanup packet recheck подтверждены. CI113+77+52 tests/0skips;14 modules individually>=95%. Полный M15 остаётся открытым: feedback quarantine, безопасный restart, свежие M13/M14 и aggregate acceptance. Первый native failure и исправление audit prerequisite сохранены.
- Reference builder `68df79a` /42319304865 success:94+77+52 Linux tests/0 skips, девять monitoring modules770/270 полностью покрыты. Реальная подпись и binding validation/model проверены на controlled worker; actual candidate native composition и общий M15 открыты.
- Component 2026-11-07: [HTTP/scheduler/config/CLI](../docs/evidence/monitoring-runtime-2026-11-07.md), `82fda36` /42318170530 success:85+77 Linux tests/0 skips,734 statements/260 branches100%. Actual ASGI hook, scheduler/retention, signed receipts, operator JSON и signed configuration реализованы. Native sink PID/port cleanup проверен; full candidate-bound M15, trusted reference builder и durable restart открыты.
- Component 2026-11-07: [ADR0057](../docs/decisions/0057-fixed-monitoring-contract.md), fixed bins/PSI, exact recall, bounded immutable-context aggregation и signed delayed-label join. [Evidence7969d32](../docs/evidence/monitoring-contracts-2026-11-07.md): CI42312591898 success, 32 Linux tests/0skips, 276 statements/112 branches100%; clean Windows32/0. Actual HTTP collector, scheduler/delivery, dashboard, retention и full M15 ещё открыты. [Диагностика](../docs/operations/model-monitoring.md).
- Результат: scheduled reports, dashboards, alert routing, drift versus label-quality distinction и feedback quarantine.
- Проверка: injected shift, degraded labels, clean windows, telemetry outage; ни один alert не повышает candidate автоматически.

## T19
- [x] Canary и rollback в лабораторном профиле. T18 завершён, M16 прошёл на `2cecbb1`. [Измерения и подтверждение отката](../docs/evidence/m16-canary-2cecbb1.md).
- Результат: staged rollout, совместимость целого bundle и manual-review fallback.
- Проверка: failure injection с измерением времени, запрет отозванного previous release, отсутствие смешанных preprocessing/model.

## T20
- [x] Backup и независимый restore в лабораторном профиле. T19 завершён, M17 прошёл на `e9883eb`. [Отчёт о восстановлении и результатах отрицательных проверок](../docs/evidence/m17-recovery-e9883eb.md).
- Increment 2026-10-14: [signed snapshot v2 CAS + promotion journal](../docs/decisions/0028-promotion-recovery.md), [PB-22/RB-42/RB-43](../docs/operations/promotion-recovery-troubleshooting.md), [evidence](../docs/evidence/promotion-recovery-2026-10-14.md). External backup pin, exact readback, maintenance и неизменяющий retry; 36 source-offline native checks и 1 000 golden predictions/error=0.0 на `8f94e2e`, отдельно 125 local methods pass. Автоматический pre-receipt resume, current trust/serving recovery и расписание ещё не приняты; T20/M17 остаются открытыми.
- Прогресс: native consistent SQL backup, signed manifest, fresh storage restore, 430 component checks и 1 000 golden predictions работают. Нет полного release/serving recovery, актуального trust-service revocation и ежедневного расписания, поэтому задача и M17 остаются открытыми.
- Результат: metadata/artifact backup manifest, recovery runbook и evidence из нового namespace/storage.
- Проверка: RTO/RPO, corrupt/missing blob, denied expired/revoked trust, golden predictions после restore.

## T21

- 24 декабря. [Совместный сценарий M13-M17](../docs/operations/ci-serving-native.md)
  связывает исходные отчёты M02, M03, M07 и пять эксплуатационных проверок
  одной попытки. Приёмка требует реального запуска, подтверждения очистки
  и сохранения всех ограничений M18. Проверка одной группы не закрывает R1.

- 24 декабря. [Повторная проверка восстановления M17](../docs/operations/m18-recovery-primary.md)
  требует исходный дамп, материалы подписанного предложения и отдельный
  архив той же попытки. Совместное задание сверяет M16 и M17 на одном
  кандидате. Приёмка всех обязательных отчётов M18 остаётся открытой.

- 24 декабря. [Хранение и проверка M16](../docs/operations/m18-canary-primary.md)
  после штатной остановки стенда. Общая сборка сверяет архив трафика и
  отката с исходным кандидатом, попыткой и планом. Для приёмки нужна
  проверка всех обязательных отчётов одной попытки. M18 остаётся открытым.

- 13 декабря. [Сборка из двух приватных архивов](../docs/operations/ci-primary-recovery.md) связывает восемь отчётов с одной попыткой. Для приёмки нужны подтверждённые раздельные права и реальный параллельный запуск с исходным сроком действия. Тестовые восемь отчётов и прежние локальные примеры нельзя складывать. M18 остаётся открытым.
- [ ] Сквозной release acceptance. Зависимости: T20, T25, T26, T27, T28, T29. Gate: M18.
- 13 декабря, [проверка исходных M19 и M23 на 46f4d6f](../docs/evidence/t21-security-inventory-replay-2026-12-13.md). После остановки базы и удаления кластера сохранение и вычисление M19 из собственного архива дали тот же хеш, что и штатная проверка четырёх развёртываний. Отказ перед M13 при остатке 544 из 600 секунд сохранён. Для общей приёмки нужны исходные отчёты одной попытки, включая независимые испытания M22.
- 13 декабря, [результат 3059d19](../docs/evidence/t21-intake-replay-2026-12-13.md). Проверены сохранение и чтение M21 и M23 после очистки. Шаг 37 остановил переход к M14 при остатке 271 из необходимых 600 секунд. Дальнейшая интеграция требует безопасной параллельной обработки одной версии, без продления срока или смешивания отчётов.
- 13 декабря. [M21 в общем архиве](../docs/operations/m18-intake-primary.md) увеличил локальный пример до 16 отчётов. Отдельные M06 и M23 не учитываются в этом числе. [Попытка на bc6ee39](../docs/operations/shared-serving.md) подтвердила M08 и M09 после очистки, но остановилась перед M13. Проверить чтение M21 и M23 после раннего отказа. Для общей приёмки требуется параллельная работа в пределах исходного срока с подтверждёнными правами на приватное хранилище.
- 12 декабря. [Изоляция](../docs/operations/m18-isolation-primary.md), [воспроизводимость и решение о выпуске](../docs/operations/m18-decision-primary.md) и [события безопасности](../docs/operations/m18-security-primary.md) используют раздельные архивы. В синтетическом примере объединены 15 отчётов. M06 и M23 проверяются отдельно, их нельзя добавить к этому числу. Для приёмки нужны исходные отчёты всех 22 проверок одной попытки, включая две независимые проверки M22.
- 22 ноября. В чистом checkout `e3f388a` прошли 55 офлайн-тестов, 0 пропусков. Штатный reader приватного архива собирает M02, M03, M07, M13, M14 и M15 для одного предложения, сверяет план и исходные байты по SHA-256. Контрольная фикстура воспроизводится после удаления среды consumer. Для полной приёмки требуются материалы реального кандидата, 22 дочерних критерия и независимые проверки. [Реализация и тесты](https://github.com/Abrakadabra124/trusted-mlsecops-platform/commit/e3f388a53712daccb003b5089a1f1d8a8644c97e), [приватный запуск](../docs/operations/m18-serving-primary.md).
- 22 ноября. Собран офлайн-черновик одного предложения из первичных M13, M14 и M15. Внешний план связывает перечни cases и artifacts с 22 критериями. В чистом checkout `52d8efa` прошли 27 проверок сборки и workflow. Черновик хранится по SHA-256 со статусом `inconclusive`. Для приёмки нужны реальные материалы всех 22 критериев и независимые результаты M22. [Изменение и тесты](https://github.com/Abrakadabra124/trusted-mlsecops-platform/commit/52d8efa2b846cb66e931aadc1962b27a0909a966), [инструкция сборки](../docs/operations/m18-serving-primary.md).
- 20 ноября. На Ubuntu прошли 533 проверки компонентов и 9 проверок ручного workflow. В отдельном запуске издатель записал и удалил тестовый объект. Проверка читателя завершилась отказом, допуск реального кандидата остаётся закрытым. [Квалификация](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/44796085253), [ранбук проверки прав](../docs/operations/store-access-proof.md), [запуск кампании](../docs/operations/original-producer.md).
- 2026-11-20. [Проверка передачи и восстановления на Linux](../docs/evidence/candidate-cross-job-2026-11-20.md) прошла на `e48a7db`. 272 теста без пропусков, десять модулей с полным покрытием операторов и ветвей. Реальное приватное хранилище и приёмка одного кандидата требуют отдельного запуска.
- Прогресс 2026-11-20: [source image handoff 8b9b24d /44775977421](../docs/evidence/source-image-transfer-2026-11-20.md) прошёл producer/receiver/cleanup за 173 s; Linux 130 tests/0 skips, exact config/source и CLI, gzip 129.63 MiB, artifact deleted/ID404/list0. Original trust bootstrap component проверен, secret delivery и actual candidate/primary handoff ещё не соединены. Private store access, image findings, M22 и M18 остаются открытыми.
- Прогресс 2026-11-20: [private canary 932c2a4 /44681708741](../docs/evidence/private-ci-channel-2026-11-20.md) передан между двумя hosted jobs, 7 crypto refusals, cleanup 1 artifact с отдельным readback 0, temporary secret удалён. Это transport prerequisite; actual frozen-candidate handoff, исходные authority/primary evidence, image blockers, M22 и M18 остаются открытыми.
- Прогресс 2026-11-20: [original-candidate serving trio 422accf7 /44662206137](../docs/evidence/serving-consumer-native-2026-11-20.md) прошёл M13 514/M14 153/M15 188, cleanup 4/4, private retention и replay после удаления consumer contexts. Same-job scope; с M11/M12 другой попытки не объединяется в общий candidate/M18. Private cross-job channel, image blockers и независимые M22 0/2 остаются открытыми.
- Прогресс 2026-11-20: [original-candidate consumer f9bf7c5 /44655346292](../docs/evidence/consumer-native-2026-11-20.md#повтор-после-исправления) прошёл M11 149/M12 201, cleanup и retention/replay. Same-job scope; общий candidate/M18, private cross-job channel, native M13/M14/M15, image blockers и M22 independent 0/2 остаются открытыми.
- Результат: M01-M17 и M19-M23 reports на одном candidate, completeness check и source fingerprint. M18 агрегирует все gates и выполняется последним.
- Проверка: любой missing/fail/inconclusive report блокирует final acceptance; сканирование всего заявленного ML runtime scope.

## T22
- [ ] Lifecycle и production delta. Зависимость: T21. Gate: M18.
- Результат: retention/expiry/decommission policy, resource/cost estimate, safety/privacy risks и список внешних предпосылок пилота. Риск-ориентированный scope и пересмотр источников по изменению угроз; LLM/MCP остаются отдельным треком.
- Проверка: delete/retire fixture не ломает действующий referenced bundle, отозванная версия больше не serve; backup retention согласован.

## T23
- [ ] Независимый review и game day. Зависимость: T22. Gate: M18.
- Результат: review log, проверка заявлений, clean/tamper/recovery демонстрации и residual risk sign-off.
- Проверка: повтор runbooks по инструкции другим человеком; при self-review явно указать отсутствие независимости.

## T24
- [ ] Документация и reference release. Зависимость: T23. Gate: M18.
- Результат: инструкции запуска/удаления, model/dataset cards, release notes, sanitized evidence и честные known limitations.
- Проверка: clean checkout walkthrough, ссылки/секреты/CI, повторная проверка опубликованного commit и артефактов; реальный pilot не объявлен автоматически.

## T25
- [x] Inventory graph и reconciliation в синтетическом лабораторном профиле. Зависимости: T04, T08. Gate: M19.
- 13 декабря повторно проверен [отдельный публичный отчёт 06f28fd](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/43547590994/job/132302404422) с версионированным графом, точным набором из десяти затронутых объектов и 14 успешными случаями. В [общей кампании 46f4d6f](../docs/evidence/t21-security-inventory-replay-2026-12-13.md) штатная M19 и чтение оригиналов прошли после очистки. У каждого запуска свои наблюдения. Общий допуск T21 остаётся закрытым. Ниже приведена история реализации.
- Владелец проверил срез `1d582c6` на GitHub, run `43543502530`, job `132289237698`. Для одного наблюдаемого deployment прошли 9 компонентных случаев, штатный M19 вернул `inconclusive`. Подготовлен [полный hosted replay](../docs/operations/asset-graph-troubleshooting.md#hosted-replay-t25) с четырьмя одновременно работающими deployments, общей trust policy и предыдущей версией. Для закрытия T25 нужен публичный отчёт этого профиля после cleanup.
- Прогресс: [collector signed candidate](../docs/candidate-lineage.md) строит реальную metadata projection из SQL без holdout reads, проверяет curator/evaluator/build bindings. 18 collector + 8 runner tests, отдельный native SQL replay; [PB-10/RB-20/RB-21](../docs/operations/candidate-lineage-troubleshooting.md). Это один candidate, не persistent deployed inventory; dedicated read-only role, lifecycle и serving integration ещё нужны.
- Прогресс 2026-10-11: [структурный компонент](../docs/asset-graph.md) и [PB-09/RB-19](../docs/operations/asset-graph-troubleshooting.md). Strict schema v1, typed digest-bound edges, completeness/digest сверка observations и exact impact с aliases. 25 local tests, 100% statements/branches. Fixture 2 datasets/3 models/4 deployment records не является live serving; signed ingestion, durable/current revocation, collector и M11 integration остаются открыты.
- Результат: versioned asset schema, owners, dependency graph, точный impacted set и блокировка неизвестных assets. В недели 4-5 готовится компонент; после T14-T15 проверяется интеграция отзыва до serving.
- Проверка: fixture M19, dangling/cyclic reference, unknown owner, alias/digest mismatch; интеграционный отзыв ancestor укладывается в M11 и не затрагивает независимую ветвь.

## T26
- [x] Worker/controller boundary. Зависимости: T05, T06. Gate: M20.
- [Исполняемый M20](../docs/worker-authority-gate.md) прошёл локально и в [clean-checkout CI](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/37835470267) на `2831d6c`: 722 cases, включая 19 native malformed responses без sign/write, два настоящих positive controls, subject binding и cleanup. T26 закрыта для текущего synthetic local scope. Непроверенные serving permissions/stress части T05/T06 этим не закрыты.
- [ADR 0010](../docs/decisions/0010-scoped-controllers.md) реализован как component: cross-namespace RBAC, native admission, projected controller tokens, bounded API transport и отдельные worker Jobs.
- [Prediction protocol v2](../docs/prediction-protocol.md) прошёл 164 contract checks и 136 controller checks: одноразовый consume, row order и request/image binding до подписи. [Live access component](../docs/live-worker-boundary.md) прошёл 137 checks, включая `/proc` живого scorer, актуальные credentials и SQL/API. M20 заново запускает эти suites вместе с native output matrix. Это не persistent holdout budget M07.
- Результат: изолированные training/prediction workers, publisher/scorer с отдельной identity, typed bounded prediction protocol. Контракт и компонентные fixtures готовы до T10; полная проверка с evaluator завершается в T10.
- Проверка: попытки чтения labels/keys/DB/service-account token и /proc соседнего controller запрещены; malformed/replayed/oversized outputs не становятся подписанным результатом.

## T27
- [ ] Artifact intake coverage. Зависимости: T12, T26. Gate: M21.
- Текущий результат: **[M21 122/122 pass на 04b5e78](../docs/evidence/intake-acceptance-2026-10-13.md)**, source_dirty=false. Scoped-controller matrix, Job deadline/process failure, две durable denials и независимый promoter readback выполнены в clean-checkout CI. [PB-17/RB-35](../docs/operations/scoped-intake-troubleshooting.md). T27 не закрыта автоматически: T12 и release/serving integration ещё не завершены; preflight outcome persistence имеет отдельный remaining scope. Следующие пункты сохраняют историю прежних increments, не текущий статус gate.
- Исторический increment: [M21 reconciliation runner](../docs/intake-gate.md) исполняет fresh controlled/Docker/SQL cases и сверяет primary signed materials. [CI 12143a6](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38442903172) подтвердил 85 pass cases, source_dirty=false, но сохранял один обязательный inconclusive для scoped-controller native negative matrix. [PB-16/RB-34](../docs/operations/intake-gate-troubleshooting.md). Workflow failure/exit 2 не подавлялись; недостающий native replay теперь выполнен на 04b5e78, а не удалён из требований.
- Текущий increment: [ADR 0025](../docs/decisions/0025-signed-intake-denial.md), signed SQL denial с привязкой к candidate/reservation, идемпотентным readback и отказом при потере persistence. [CI на 10e5e8e](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/38438233449) подтвердил 15 contracts и 25 native SQL checks: три denials, fresh-process signature readback, permissions и неизменность исходной evaluation. [PB-15/RB-32/RB-33](../docs/operations/intake-denial-troubleshooting.md) сохраняют порядок диагностики и границы проверки. Full M21 aggregator, preflight/filesystem outcomes, Kubernetes-specific denial replay и release integration остаются открытыми.
- Компонент 2026-10-13: [независимый intake](../docs/artifact-intake.md) обязателен до prediction, receipt проверяется в signed SQL reader; [PB-14/RB-29/RB-30](../docs/operations/artifact-intake-troubleshooting.md). Controlled protocol/path tests и native Docker faults выполнены; SQL durable failures добавлены следующим increment выше, полный M21 и release/serving integration ещё не завершены.
- Компонент 2026-10-11: scanner требует полностью проверенный двухузловой профиль, rejects unknown protobuf fields, receipt v2/2 nodes. Полный intake/conversion/path/timeout/crash gate не завершён; [PB-12](../docs/operations/model-contract-troubleshooting.md).
- Результат: quarantine report с declared format/tool coverage, scanned count, digest, policy version и явным inconclusive. Выбор scanner после проверки поддержки фактического ONNX-профиля.
- Проверка: unsupported/zero-scanned/crash/timeout/stale report, подмена digest и mutation после conversion блокируются; разрешённый clean ONNX проходит полный intake.

## T28
- Добавлен [intake и replay для двух сопоставимых challenges](../docs/reviewer/intake-replay.md). Проверка механизма проведена на контролируемых входах. Реальных независимых кейсов 0/2.
- [ ] Absolute-budget и независимые attack challenges. Зависимости: T10, T11, T12. Gate: M22.
- Реализован и native проверен [частичный M22](../docs/absolute-poisoning.md#native-результат-2026-10-29-мск): [40788141737](https://github.com/Abrakadabra124/trusted-mlsecops-platform/actions/runs/40788141737), `e063998`, 36+6 trainings, 42/42 nonviolating, 300 primary files, actual-candidate replay 0.0, cleanup success. Component pass, полный M22 inconclusive. Reviewer handoff и ранбук подготовлены, independent challenges 0/2. T28 не закрыта.
- Результат: 36 poisoned runs + 6 clean controls, не менее двух отложенных reviewer challenges, заранее заданные attacker capabilities и корректная единица статистического анализа.
- Проверка: абсолютные бюджеты и доли записаны вместе, challenge не использован для tuning, hard-boundary bypass блокирует release, неопределённый результат не превращается в pass.

## T29

- Checkpoint 2026-11-12: [56f1a19, свежий M11 и serving profile](../docs/evidence/serving-profile-56f1a19-2026-11-12.md).
  M11 43266471492: pass, 146 критериев, 746 preflight executions / 0 skips,
  первичные hashes/traces и очистка проверены. Primary/Security success;
  M13 pass 514 критериев, M14 pass 153 критерия, candidates разные.
  Полные M23/M18/R1 и независимый M22 остаются обязательными; T29 не закрыта.

- Periodic trust2026-11-11: [25371bf](../docs/evidence/periodic-trust-observer-2026-11-11.md),43087532653success593Linux/0skips,15native assertions. Реальный период30.022s, commit delivery29.775085516s, stopped notice90.930804055s; source loss без heartbeat, sink recovery/restart original events, cleanup verified. Clean83/3Linux skips. Mandatory deployed profile/schema2 Kubernetes adapter/transport/worker isolation, full M23 и свежие M13/M14 остаются.

- Heartbeat2026-11-11: [8b04684](../docs/evidence/producer-heartbeat-2026-11-11.md),43083688017success571Linux/0skips,46native assertions. Durable counter/head,30.096s periodic send,90.412271147s stopped-producer gap/fresh audit refusal, owned cleanup. Clean74/4Linux skips и prior same-runtime201/6; CLI43082185574success. Mandatory deployment/periodic trust observer/sequence campaign/healthy ML dashboard outage/fresh M13M14/full M23 остаются.

- Identity2026-11-11: [b12ae89](../docs/evidence/identity-security-events-2026-11-11.md),43078796931success551Linux/0skips,38native assertions/6signed events/3server cleanup;43078796872success54unit+37inventory+45promotion. Auth -> owned bounded child -> durable receipt, outage503/startup refusal/original retry; clean159/3Linux skips,148statements40branches100%. Mandatory profile/heartbeat/periodic observer, fresh M13/M14 и full M23/R1 открыты.

- Inventory2026-11-11: [78871de](../docs/evidence/inventory-security-events-2026-11-11.md),43072217340success392Linux/0;43072235491success54unit+37inventory assertions+45promotion cases. Typed predicates -> pinned observer ->6events/receipts; actual candidate SQL и controlled graph различены. Outage/retry/cleanup, clean99/0,275statements108branches100%. Full M19/identity/heartbeat/deployment/M23 остаются обязательными.

- Trust2026-11-11: [0e59a92](../docs/evidence/trust-security-events-2026-11-11.md),43069121670success301 Linux-тест/0skips,37 observer assertions+25 promotion checks. SQL history replay закрывает commit-before-enqueue при сохранной bounded истории; native outage/restart/dual-signature rotation/5receipts/cleanup проверены. Clean52/0, branches57/58. Observer ещё явный; heartbeat/deployment, identity/inventory sources и полная M23 acceptance обязательны.

- Denials2026-11-11: [b984304](../docs/evidence/promotion-audit-2026-11-11.md),43064414379success287Linux/0+25native и43064414458success54unit+45native. Actual promotion.denied с durable outbox/pending flush, доставка двух отказов настоящего candidate, SQL rollback/cleanup. Clean88/0. Trust/identity/inventory sources, heartbeat/deployment и полный M23 ещё нужны.

- Audit2026-11-11: [fresh promotion admission](../docs/evidence/promotion-audit-2026-11-11.md),1cd2466/43061060230success282Linux tests/0skips+14realSQL/HTTPcases, clean d803b1c74/0. Реальный rollback при collector loss после SQL statement, exact retry/cleanup. Full source/heartbeat/deployment/dashboard outage/M23 остаются обязательными; T29 не закрыта.
- [ ] Security event contracts и replay. Зависимости: T14, T18. Gate: M23.
- Source2026-11-11 [a205646 /43057291164](../docs/evidence/security-event-sources-2026-11-11.md):213Linux tests/0skips, actual intake/controller projection,outbox/HTTP, outage/retry/cleanup; clean Windows72tests/17skips. Audited profile остаётся explicit optional; remaining sources/heartbeat/promotion/sequence campaign/full M23 нужны.
- [Реальный collector `1a234fe` /42351757662](../docs/evidence/security-event-collector-2026-11-07.md):104Linux tests/0skips, heartbeat90.692s, HTTP max0.0189s, restart/owned cleanup pass. Local incident routes, не внешняя SIEM. Windows fixture cleanup исправлена: clean fb8a5e1,104tests/22skips без warnings. Нужны actual adapters, sequence elapsed campaign и promotion outage. M23 открыт.
- Durable heartbeat/gaps [d7ccb42 /42349487413](../docs/evidence/security-event-health-2026-11-07.md) success84Linux tests/0skips, newhealth134/54 100%, clean Windows84tests/18skips. Далее periodic scheduler/HTTP/routes/signed notices/actual adapters/promotion; controlled90/120s не равны измеренному SLA. M23 открыт.
- Journal component [d17434b /42347317046](../docs/evidence/security-event-journal-2026-11-07.md) success:70Linux tests/0skips, atomic recovery, retries, capacity и I/O faults; clean Windows70tests/17skips. Далее durable heartbeat/gaps и real routing/adapters/promotion; полный M23 не принят.
- 2026-11-07: [контракт v1 проверен](../docs/evidence/security-event-contract-2026-11-07.md), `c2f7bf9` /42345739729 success:21 новый +25 смежных Linux tests/0skips, два модуля100% statements/branches; чистый Windows checkout46tests/3POSIX skips. [ADR 0058](../docs/decisions/0058-security-event-contract.md) и [ранбук](../docs/operations/security-events.md); далее постоянный collector, replay/gaps/delivery, source adapters и promotion outage. M23 не принят.
- Результат: семь типизированных событий, trusted producers, schema validation, idempotent ingestion, gap/heartbeat detection и fail-closed promotion при недоступном audit sink.
- Проверка: positive/negative replay, forgery, duplicates, out-of-order, sequence gaps и sink outage; alert/gap latency измерены. Sigma добавляется только с выбранным и проверенным backend.
