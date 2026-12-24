# CP2. Происхождение пяти программ Cilium Agent 1.20.5

На коммите `8380e6aac55e7246f0009350ebfcc855c16c5df2` [реестр агента](../../scripts/image_cilium_agent_inventory.py)
сохраняет `application_coverage_complete=false`. В [опубликованной сверке слоёв](image-audit-troubleshooting.md#проверка-встроенного-envoy)
у каждого файла совпал SHA-256 в агенте и доноре. Ни у одного нет метаданных сборки Go или владельца среди пакетов dpkg.

## Что сверять для linux/amd64

```text
Агент     quay.io/cilium/cilium@sha256:aa72499f075ad729947ea91b026218aceba24f1a8e4534bf36b8368c7c561526
Манифест  sha256:a54ced05354670afb7fecd075e91130dff5cca16518da7ff3d1ef093c5c2d0ae
Config    sha256:33f1b95a921dd4ed3acfb9a7fbaa003f51bd221295e6715c7904682d11525264

Манифесты доноров
quay.io/cilium/cilium-envoy@sha256:32d2f9dd9981d92b11c8a37abac32f1c9397b3601af17b45b9403ad2bccc7dab
quay.io/cilium/cilium-bpftool@sha256:427a210be922aecbb5162810ef04296b399bb981cca954bbece60b5057e60641
quay.io/cilium/cilium-llvm@sha256:db0f2fb57ec816d65a3fa34d69507c6df69595217361377ff854714ecab851d5
```

В [нормализованной описи Syft](../../scripts/image_cilium_agent_fixture.py) из запуска `44959047516`, компонент `runtime-005`,
совпали с реестром хеши строк и всей записи (`_ROWS`, `_ENVELOPE`). Среди 947 строк (124 dpkg и 823 Go в 13 файлах)
нет ни одного из пяти точных путей. Исходные слои и полная опись компонентов (SBOM) в эту копию не входят.

| Путь в агенте и SHA-256 файла | Что подтверждено | Чего не хватает для этого файла |
| --- | --- | --- |
| `/usr/bin/cilium-envoy`<br>`2d738902309dc2dd28753ee28a2c80d9dbdb99e2448ad0407bbdcff77cf885f2` | Скопирован из cilium-envoy v1.39.6. В описи SPDX донора 220 пакетов и 0 файлов. | Фактические входы линковки цели Bazel для Envoy, версии и хеши встроенных компонентов с привязкой к этому файлу. |
| `/usr/bin/cilium-envoy-starter`<br>`ebf97e60a561d2355c2b6c60e58711d9d879941ad934bdcd11c3a1a59c1f2244` | Тот же донор. В SPDX агента для обоих путей нулевые SHA-1, нет связей с пакетами. BuildKit отмечает неполноту зависимостей. | Отдельный набор входов линковки цели Bazel для starter. Переносить состав Envoy на starter нельзя. |
| `/usr/local/bin/bpftool`<br>`023276e781975b6e4ca5ab3ac39855f831f6132eb57e6e0b141018e92c2aabed` | cilium-bpftool 7.8.1 через cilium-runtime. [В четырёх статических архивах](../evidence/cilium-bpftool-2026-11-22.md) найдены совпадающие с файлом участки кода glibc, elfutils, zlib и libzstd. | Привязка исходной ревизии самой утилиты и полного состава линковки к этому файлу. В частности, версия установленного в агенте `libbpf1` не доказывает, какой код libbpf вошёл в сборку. |
| `/usr/local/bin/clang`<br>`020ef1d00ee2acdc2921b6437f48af6893dd955348d84a20b71a1416f565e3da` | cilium-llvm 19.1.7 через cilium-runtime. | Опись цели clang с ревизиями и хешами фактически включённых компонентов Clang, LLVM и сторонних библиотек. |
| `/usr/local/bin/llc`<br>`c632411ccb7c1b561da2c8238f6a9c7e6bbcead1aa31c1b745385bbf249a40c3` | cilium-llvm 19.1.7 через cilium-runtime. | Собственная опись цели llc и связь её входов линковки с этим SHA-256. Общая версия LLVM не устанавливает состав llc. |

## Порядок проверки без запуска программ

1. Сверить `git rev-parse HEAD`, платформу, индекс, манифест и config с реестром. Сопоставить каждую тройку из `_NATIVE_FILES` по пути, полному SHA-256 и манифесту донора. При расхождении остановить сопоставление и сообщить владельцу CP2, какие поля разошлись.
2. Для bpftool сверить `BINARY_SHA256`, `_MANIFEST`, `PACKAGES` и `_MATERIALS` в [описании материалов](../../scripts/image_bpftool_materials.py) с таблицами доказательств. Проверить версии Ubuntu 24.04 amd64, хеши пакетов и архивов, имена объектов, оба смещения, длины и хеши диапазонов. В [отчёте агента](../../scripts/image_audit.py) эти четыре записи относятся к `cilium_agent_go_supplemental.bpftool_ubuntu_materials`, отдельно от dpkg агента Ubuntu 26.04.
3. Для каждого пробела передать владельцу CP2 путь и хеш из таблицы. Запросить опись или запись линковки с проверяемой связью каждого компонента с конечным файлом. До получения доказательств сохранить `inconclusive` и причину `image_audit_cilium_agent_application_provenance_incomplete`. [Опубликованный результат CP2](../evidence/r1-2026-12-24.md#cp2-состав-работающей-платформы) на `6dcbdcc` остаётся `fail`, покрытие 12/14.
