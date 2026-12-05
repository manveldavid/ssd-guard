# SSD Guard — план реализации (для оркестратора и воркеров)

> Цель одной фразой: **пошагово реализовать спроектированную в `docs\*.md` утилиту
> SSD Guard до работоспособной v1 на Windows (+ каркас Linux), шаг за шагом силами
> субагентов-воркеров под управлением оркестратора.**
>
> Пара к этому файлу: `STATUS.md` (прогресс, «Следующий шаг») и корневой `AGENTS.md`
> (инструкции сессии). Архитектурные доки: `docs\OVERVIEW.md` … `docs\RESEARCH.md`.

## Принципы

1. **Docs-first:** вся логика решений уже записана (D1–D8, машинный контракт,
   спецификация REFRESH, таблица VERDICT). Воркер реализует, а не пере-проектирует.
2. **Один шаг = один артефакт = одна сессия.** Артефакт проверяем глазами:
   `cargo build/test` зелёные + указанная команда работает.
3. **Тесты — часть шага.** Шаг без тестов не закрыт (перечень в каждом шаге).
4. **Явные зависимости.** Шаг идёт только после зелёных артефактов шагов-предков
   (граф ниже). Параллелить нечего: все шаги пишут в общие крейты.
5. **Контракт стабилен.** Exit-коды и JSON-схемы из `UX.md` фиксируются шагом 2
   и не меняются до v1 (snapshot-тесты).

## Роли и регламент

- **Оркестратор** (главный агент): читает `STATUS.md` → берёт «Следующий шаг» →
  формирует задание воркеру по шаблону из `AGENTS.md` → запускает воркера →
  проверяет артефакт (сборка, тесты, файлы, отчёт) → обновляет `STATUS.md`
  (✅ + дата + строка журнала + новый «Следующий шаг») → повторяет.
- **Воркер**: делает ровно один шаг, возвращает отчёт 5–10 строк, STATUS.md не трогает.
- Проверка артефакта перед ✅: (1) сборка/тесты зелёные; (2) файлы из «Выход»
  существуют; (3) критерии «Готово-когда» выполнены; (4) нет расхождений с D1–D8;
  (5) коммит сделан (после шага 1).
- Сбой воркера → перезапуск один раз с уточнённым заданием; повторный сбой →
  шаг помечается ⚠️ в `STATUS.md`, проблема — пользователю.

## Граф зависимостей

```
1 → 2 → 3 → 4 → 5 → 6 → 7 → 8 → 9 → 10 → 11 → 12 → 13 → 14 → 15 → 16 → 17
```
Строго линейно: все шаги пишут в общие крейты (`sg-core` и др.). Единственные
допустимые исключения — нет (специально зафиксировано, чтобы не ловить гонки).

## Фазы и шаги

### Фаза A. Каркас и контракт (шаги 1–2)

**Шаг 1. Workspace-каркас.**
Вход: `ARCHITECTURE.md` (дерево проекта, зависимости), `ROADMAP.md` Этап 0.
Сделать: root `Cargo.toml` (workspace, resolver="2"), крейты-заглушки
`crates/sg-core`, `crates/sg-win`, `crates/sg-linux` (lib.rs), bin `src/main.rs`
(clap: `--version`, `--help`), `.gitignore`, `git init` + коммит 1 (если папка
ещё не репозиторий).
Выход: собирающийся workspace.
Готово-когда: `cargo build && cargo clippy && cargo fmt --check` зелёные;
`cargo run -- --version` печатает версию.

**Шаг 2. Машинный контракт.**
Вход: `UX.md` («Машинный контракт»), `ARCHITECTURE.md` (report/traits — обзор).
Сделать: `sg-core/src/error.rs` (SgError, thiserror), `sg-core/src/contract.rs`
(`ExitCode` 0–7 по таблице UX, `JsonEnvelope {schema:1, command, ok, result,
warnings}`, запись в stdout/stderr), глобальные флаги clap (`--json`,
`--no-color`, `-v`, `--smartctl`, `--manifest`), авто-детект no-TTY.
Выход: `contract.rs`, `error.rs`, `main.rs` каркас, юнит-тесты конверта и
exit-маппинга, первый golden-JSON.
Готово-когда: тесты зелёные; неизвестная/нереализованная команда отвечает
конвертом с корректным exit-кодом, не паникой.

### Фаза B. Диагностика дисков (шаги 3–4)

**Шаг 3. `disks`: probe + volume (sg-win).**
Вход: `ARCHITECTURE.md` (traits.rs, sg-win), `RESEARCH.md` §2 (идентификация),
`UX.md` (disks).
Сделать: `traits.rs` (`DeviceProbe`, `DeviceInfo`, `DiskIdentity`), `sg-win/src/
probe.rs` (`IOCTL_STORAGE_QUERY_PROPERTY`: BusType, SeekPenalty → SSD/HDD/unknown),
`sg-win/src/volume.rs` (letter → PhysicalDrive через
`IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`), команда `disks` (+`--json`).
Выход: команды `disks`; трейты в sg-core.
Готово-когда: `ssd-guard disks --json` на реальной машине выводит диски
(тип/шина/размер/label); ручная проверка задокументирована в отчёте.

**Шаг 4. `smart`: smartctl-интеграция.**
Вход: `DECISIONS.md` D6, `RESEARCH.md` §3, `UX.md` (smart), `ARCHITECTURE.md` smart.rs.
Сделать: поиск smartctl (`--smartctl` → PATH → Program Files), `smartctl -j -Y
--scan-open`, парсер (`SmartReport`: passed, wear, media errors, temperature,
POH), человеко-сводка, `SmartUnavailable` → exit 5; mock-smartctl для тестов
(скрипт, печатающий фиксированный JSON из fixtures).
Выход: `smart.rs`, команда `smart <path>`.
Готово-когда: golden-тесты на mock-JSON зелёные (включая случай «no smartctl»
→ exit 5); ручной прогон с реальным smartctl, если установлен.

### Фаза C. Verify + манифест (шаги 5–9)

**Шаг 5. `manifest.rs`.**
Вход: `ARCHITECTURE.md` (manifest.rs), `DECISIONS.md` D7.
Сделать: JSONL v1 (header: v, algorithm, identity, created, last_verified,
last_refreshed; записи: rel-path, size, mtime-nanos, hash), атомарная запись
(temp+rename), валидация identity и версии, blake3|sha256.
Выход: `manifest.rs` + тесты.
Готово-когда: roundtrip (unicode-пути), чужой identity не применяется молча,
`v:2` → понятная ошибка, атомарность при mock-фейле.

**Шаг 6. sg-win `fileio.rs`: DirectFile + BasicInfo + classify.**
Вход: `DECISIONS.md` D2 D3 D4, `REFRESH.md` §2–§5.
Сделать: выровненные буферы, `open_direct(read/write)` с
NO_BUFFERING|WRITE_THROUGH, размер сектора тома, snapshot/restore
`FILE_BASIC_INFO`, `classify_entry` (reparse-теги dwReserved0, RECALL_*,
sparse, compressed, EFS, hidden/system).
Выход: `sg-win/src/fileio.rs` + тесты.
Готово-когда: classify покрывает таблицу D4 (fixture-атрибуты), direct-чтение
файла работает, snapshot/restore roundtrip.

**Шаг 7. `scanner.rs`.**
Вход: `DECISIONS.md` D4, `ARCHITECTURE.md` scanner, `TESTING.md` §1.
Сделать: jwalk+rayon обход, системные пути, стыковка с classify, поток
FileTask+Skipped.
Выход: `scanner.rs` + fixture-тесты.
Готово-когда: каждая категория skip из TESTING §1 даёт правильную причину;
compressed НЕ в skip.

**Шаг 8. `verify.rs` + команда verify.**
Вход: `ARCHITECTURE.md` verify, `REFRESH.md` §7, `UX.md` (verify), `TESTING.md`.
Сделать: стриминговый BLAKE3 по direct-чтению, категории
Matched/New/Changed/Corrupted/Locked/Skipped, diff манифеста, throughput/ETA,
прогресс indicatif, exit 2, создание/обновление манифеста (last_verified).
Выход: `verify.rs`, команда `verify`.
Готово-когда: интеграционный тест: fixture-дерево → verify создаёт манифест →
испорченный байт → Corrupted + exit 2 → повторный verify после «правки» — Matched.

**Шаг 9. `report.rs`.**
Вход: `UX.md` («Отчёты», JSON-структуры), `VERDICT.md` (машиночитаемая форма).
Сделать: txt+json генерация, имя `ssd-guard-report-<vol>-<YYYYMMDD-HHMM>`,
`--out`, wear-учёт прохода.
Выход: `report.rs` + snapshot-тесты.
Готово-когда: golden txt/json стабильны; JSON из отчёта валиден.

### Фаза D. Verdict (шаг 10)

**Шаг 10. `verdict.rs`.**
Вход: `VERDICT.md` (вся спецификация).
Сделать: правила 1–6, приоритет 1→2→3→4→5→6, пороги (wear/temp/age/свежесть),
`VerdictInput`/`Verdict`/`Fact`/`Recommendation` (форма из VERDICT.md), pure-функция без IO.
Выход: `verdict.rs` + тесты.
Готово-когда: каждая строка таблицы правил — тест; тест приоритетов; тест
«базовая линия» (первый запуск).

### Фаза E. Refresh — фаза 2 (шаги 11–12)

**Шаг 11. `refresh.rs` — ядро (один воркер, один файл).**
Вход: **`REFRESH.md` полностью**, `DECISIONS.md` D1 D2 D5, `TESTING.md` §2.
Сделать: пайплайн файла по §2 (bulk-чанки через unbuffered handle, хвост через
второй буферизованный WRITE_THROUGH handle, порядок flush), recheck size+mtime,
re-verify на лету (§7), restore_basic до FlushFileBuffers, wear-счётчик,
`--dry-run`.
Выход: `refresh.rs` (ядро) + интеграционные тесты real_fs.
Готово-когда: инварианты TESTING §2 №1–7 зелёные (hash-идентичность, nlink,
ADS, mtime до тика, sparse не тронут, compressed остался, dry-run = 0 записи).

**Шаг 12. `refresh.rs` — параллелизм, journal, политики.**
Вход: `REFRESH.md` §3 §6 §8 §9, `ARCHITECTURE.md` journal.
Сделать: воркеры `--parallel`/`--buffer-mib`, `--order`, `journal.rs`
(resume/fresh, удаление по успеху), политики §9 (Locked/ReadOnlyAttr/Empty/
Recheck/ConcurrentChange), `--force`, `--max-writes` → exit 7, last_refreshed.
Выход: `journal.rs`, доработанный `refresh.rs`, тесты.
Готово-когда: инварианты №8–11 зелёные; тест RAM-константности (файл 100 МБ и
1 КБ — одинаковое потребление буфера); resume после искусственного kill.

### Фаза F. Wizard и run (шаги 13, 15; между ними — шаг 14 из фазы G)

**Шаг 13. `wizard.rs`.**
Вход: `UX.md` («Wizard: сценарий по шагам», тон-голос), `VERDICT.md`, `REFRESH.md` §8.
Сделать: dialoguer (выбор диска, Y/n старт, y/N фаза 2), indicatif прогресс,
оценка длительности до старта, фаза 1 (smart+verify) → verdict → предложение
фазы 2 с отдельной командой → refresh → отчёт; no-TTY → отказ мастера.
Выход: `wizard.rs`.
Готово-когда: ручной прогон на USB-носителе по TESTING §4 п.1–5; отказ в фазе 2
печатает команду; системный диск не предлагается.

**Шаг 14a. `smart` — нативный NVMe + встроенный smartctl (пересмотр D6-2).**
Вход: `DECISIONS.md` D6 (пересмотр 2: NVMe native, vendor/smartctl.exe
встраивается, SAT-натив — последний fallback).
Сделать: `sg-win/src/nvme.rs` (IOCTL_STORAGE_QUERY_PROPERTY + protocol-specific
→ SMART/Health log → SmartReport); инфраструктура встраивания: build.rs
(include_bytes vendor/smartctl.exe при наличии), распаковка **рядом с бинарем**
(current_exe-каталог, `smartctl-<pid>.ssd-guard.tmp.exe`, fallback `%TEMP%`),
удаление сразу после работы (RAII-гард, error-пути), .gitignore vendor/;
выбор источника в `smart.rs` по цепочке D6-2: NVMe native → встроенный smartctl
→ `--smartctl` → PATH → ProgramFiles → нативный SAT/ATA pass-through (best
effort) → деградация exit 5.
Выход: `nvme.rs`, build.rs + vendor-механика, `tools/fetch-smartctl.ps1`,
`vendor/smartctl-contract.md` (коммитится: пин версии/URL/SHA256/CLI-контракт),
доработанный `smart.rs`, тесты.
Готово-когда: `smart C:\ --json` без установленных smartmontools на системной
NVMe даёт реальный SmartReport exit 0 (native); с vendor/smartctl.exe бинарь
содержит smartctl и использует его для non-NVMe (тест извлечения/очистки —
tempdir рядом с бинарем + fallback %TEMP%); фиксация версии smartctl (`-V`) в
отчёте + warning при несовпадении с пином; парсер NVMe-health-буфера —
юнит-тесты на fixture; SATA/USB — manual e2e.

**Шаг 15. `run` + полный контракт.**
Вход: `UX.md` (субкоманды, контракт), `TESTING.md` §3.
Сделать: `run --refresh --yes --json` (probe→smart→verify→verdict→refresh→report),
отчёты в verify/refresh через `--out` (report.rs, решение владельца от
2026-12-01), `<path>` = том|каталог|один файл (точечный прогон), golden-snapshot
JSON для всех субкоманд, интеграционные exit-коды.
Выход: `run` в main.rs, `tests/golden/*`, --out в verify/refresh.
Готово-когда: e2e `run --yes --json` на fixture-томе зелёный; все golden —
зелёные; `refresh <файл>` обновляет ровно один файл.

### Фаза G. Raw и selftest (шаг 14)

**Шаг 14. `raw-read` + `selftest`.**
Вход: `DECISIONS.md` D1 (только чтение), `RESEARCH.md` §2 §3, `ARCHITECTURE.md` raw.
Сделать: `sg-win/src/raw.rs` (sequential read PhysicalDrive, выровненные буферы,
дельта SMART до/после), smart.rs `-t short|long` + поллинг selftest-лога,
команды с exit 3/4.
Выход: `raw.rs`, расширение `smart.rs`, команды `raw-read`, `selftest`.
Готово-когда: raw-read read-only проходит реальный диск вручную (данные и SMART
не изменены); selftest short — ручной прогон; mock-тесты парсинга.

### Фаза H. Linux, CI, релиз-полировка (шаги 16–17)

**Шаг 16. sg-linux.**
Вход: `ARCHITECTURE.md` sg-linux, D2, `TESTING.md`.
Сделать: `probe.rs` (/sys, UUID через /dev/disk/by-uuid), `volume.rs`
(/proc/self/mountinfo), `fileio.rs` (O_DIRECT, futimens, aligned buffers),
`raw.rs` (/dev/sdX read); verify+refresh работают на ext4-фикстуре.
Выход: крейт sg-linux.
Готово-когда: `cargo test` в Linux-окружении (WSL допустимо) зелёный;
контрактные тесты OS-нейтральны; известные ограничения (ctime) задокументированы.

**Шаг 17. Релизная сборка (пересмотрен владельцем 2026-12-03 — CI отменён).**
Вход: —.
Сделать: `cargo build --release`; смоук бинаря (version/disks/run-фикстура);
положить `ssd-guard.exe` владельцу в `C:\Users\10kwe\Downloads`. Никаких
пайплайнов/CI: распространение — бинарь, владелец кладёт его в releases вручную.
Выход: release-бинарь у владельца.
Готово-когда: бинарь собран, смоук зелёный, лежит в Downloads. README — по
отдельному решению владельца.

**Шаг 18. Wizard: пауза при отсутствии выбираемых дисков (решение владельца
2026-12-03).**
Вход: `UX.md` («Правила мастера» — строка о паузе).
Сделать: в ветке «нет выбираемых дисков» sg-core wizard после сообщения ждать
Enter — только в интерактивном режиме (метод в `WizardUi`, InteractiveUi читает
stdin; код выхода 0). Мок-тесты: пауза вызывается в пустой ветке и не мешает
остальным сценариям.
Выход: `crates/sg-core/src/wizard.rs` + тесты.
Готово-когда: полный набор зелёный; live: wizard при единственном системном
диске печатает список + сообщение и не завершается до Enter.

**Шаг 19. smartctl-вызовы без `-Y` (баг, найден live на USB-SSD 2026-12-03).**
Вход: `vendor/smartctl-contract.md` (CLI-контракт исправлен), `RESEARCH.md` §3
(исправлен), живой репро оркестратора.
Сделать: убрать `-Y` из `REPORT_ARGS` (smart.rs:35), selftest-start (:948) и
selftest-poll (:988); обновить doc-комментарии (JSON печатается smartctl и при
ненулевом exit — семантика «non-zero exit терпим, если JSON разобрался»
сохраняется) и тест-ассерт вызова. Доки RESEARCH/contract правит оркестратор.
Выход: `crates/sg-core/src/smart.rs`.
Готово-когда: полный набор зелёный; реальный smartctl 7.5 больше не отвечает
`UNRECOGNIZED OPTION: Y`; живой смоук smart на USB-SSD — оркестратор (elevation).

**Шаг 20. D6-пересмотр 3: единый нативный SMART-модуль, smartctl исключён**
(решение владельца 2026-12-03).
Вход: `DECISIONS.md` D6 (пересмотр 3), живой эталон: smartctl-прогон того же
диска (SAMSUNG MZNLH512HALU-00000, passed=true — сверка полей), sg-win
ata.rs/nvme.rs (уже написаны в 14a).
Сделать: ГЕЙТ 1 — live-тест нативного SAT на USB-мосте владельца (тест с
env-параметром устройства, --ignored; оркестратор гоняет elevated; провал →
стоп, доклад владельцу). ГЕЙТ 2 — рефакторинг: SmartSources → {nvme_native,
sat_native} (по bus — ровно один ридер; нет данных → warning + exit 5);
удалить SmartRunner, embedded-механику (build.rs vendor, extract_embedded,
TempSmartctl), поиск по PATH/ProgramFiles, `--smartctl`, парсер smartctl-JSON
с фиксстурами и mock-тестами (семантические тесты SmartReport — перенацелить
на нативные провайдеры); selftest-команда остаётся, деградирует до exit 5
с подсказкой «native self-test not implemented (backlog)». UX.md (--smartctl)
и удаление vendor/tools — оркестратор.
Выход: sg-core smart.rs, sg-win (ata.rs до-комплектация: IDENTIFY для
model/serial, если пусто), main.rs, build.rs.
Готово-когда: полный набор зелёный; live elevated `smart D:\ --json` даёт
реальные поля, сходящиеся с smartctl-эталоном (модель/passed/wear/температура);
`smart C:\` (NVMe) — без регрессии; бинарь без embedded payload.

**Шаг 21. Нативный selftest через SAT (решение владельца 2026-12-03: «эту часть
доделаем нативно»).**
Вход: `DECISIONS.md` D6-3 (selftest — заявленный backlog этого шага), `UX.md`
(субкоманда `selftest <dev> [--level short|long]`, exit-таблица), sg-win
`ata.rs` (готовый pass-through транспорт: матрица `Variant::TRY_ORDER`
SPTD/SPT × CDB16/CDB12 на read-write handle, `describe_sense`, парсеры),
sg-core `smart.rs` (заглушка `SELFTEST_NOT_IMPLEMENTED_WARNING`, resolve_device),
sg-core `raw.rs` (паттерн платформонезависимой оркестрации над трейтом),
sg-win/tests/smart_live.rs (паттерн live-тестов с `SG_LIVE_DEVICE`).

ATA-специфика (ATA-8-ACS/SAT-5, вся нужная — здесь, интернет не нужен):

- **SMART EXECUTE OFF-LINE IMMEDIATE** (non-data): ATA-команда 0xB0,
  FEATURE = 0xD8, LBA MID = 0x4C, LBA HIGH = 0x4E, SECTOR_COUNT = подкоманда:
  0x01 = short off-line, 0x02 = extended off-line (captive-формы 0x81/0x82 НЕ
  использовать — диск недоступен во время captive-теста). Через выбранный
  матрицей транспорт; SCSI status != 0 → ошибка с `describe_sense`-дампом.
- **SMART READ LOG SECTOR** (PIO Data-In, 512 Б): ATA-команда 0xB0, FEATURE =
  0xD5, LBA LOW = адрес лога, LBA MID/HIGH = 0x4F/0xC2 (сигнатура),
  SECTOR_COUNT = 1 (число секторов); self-test лог = адрес 0x06.
  (Исправлено оркестратором 2026-12-04: изначальный текст ошибочно помещал
  адрес лога в SECTOR_COUNT; воркер поймал противоречие со стандартом,
  владелец подтвердил верную регистровую форму — как в smartmontools
  `smart_read_log`: `lba_low = logaddr`, `sector_count = 1`.)
- **Формат self-test лога** (512 Б, ATA-8/ACS; **исправлено 2026-12-04**
  после реального 512-Б дампа с моста — прежний текст с 16-байтными
  дескрипторами был неверен): bytes 0-1 = revision (u16 LE, 1); 21 дескриптор
  по 24 Б с offset 2 (slot n = 2 + n*24); bytes 506-507 = vendor;
  byte 508 = mostrecenttest (0 = лог пуст; newest slot =
  (mostrecenttest-1) % 21, порядок newest-first по кругу); 509-510 reserved;
  511 checksum. Дескриптор: byte 0 = self-test type (0x00 offline, 0x01
  short, 0x02 extended, 0x03 conveyance, 0x04 selective, 0x7F abort,
  0x81-0x84 captive; маска 0x7F); byte 1: биты 7:4 = статус (0x0 completed,
  0x1 aborted by host, 0x2 interrupted by host reset, 0x3 fatal/unknown,
  0x4 completed unknown failure, 0x5 electrical, 0x6 servo, 0x7 read,
  0x8 handling damage, 0xF in progress), биты 3:0 = remaining percent
  (НЕ причина отказа); bytes 2-3 = timestamp (POH, u16 LE); byte 4 = failure
  checkpoint; bytes 5-8 = LBA первого отказа (u32 LE, 0xFFFFFFFF = нет);
  bytes 9-23 vendor-specific.

Сделать:

1. `sg-win/ata.rs`: минимальный рефакторинг — вынести выбор варианта матрицы
   (READ DATA probe) в общий helper, который используют и `sat_read_smart`, и
   новые `sat_execute_selftest(device, subcommand) -> Result<Vec<String>,
   SgError>` и `sat_read_self_test_log(device) -> Result<(Vec<u8>,
   Vec<String>), SgError>` (каждая сама открывает handle по матрице — handle
   не держится часами поллинга). Новые CDB-билдеры 16- и 12-байтовой форм для
   обеих команд (EXTEND=0, DEVICE=0xA0, как существующие). ERROR_ACCESS_DENIED
   на CreateFileW → `SgError::ElevationRequired` (exit 4; только в этих двух
   новых функциях, поведение `sat_read_smart` не менять).
2. `sg-core`: НОВЫЙ модуль `selftest.rs` (платформонезависимая оркестрация,
   паттерн raw.rs):
   - `SelftestLevel {Short, Extended}`; CLI `long` → Extended; подкоманды
     short→0x01, extended→0x02.
   - Парсер `parse_self_test_log` + `SelfTestLogEntry {index, status, failure,
     power_on_hours: Option<u16>, first_error_lba: Option<u64>}` + статусный
     enum (Completed/Failed/Aborted/Interrupted/InProgress/Empty) с хелпером
     in-progress-детекции (биты 7:4 == 0xF); `failure` выводится из
     статусного нибла (0x5/0x6/0x7), нижний ниббл — remaining percent.
   - Трейт `NativeSelftest { execute_offline(device, subcommand);
     read_self_test_log(device) }` — реализует sg-win (поверх ata.rs);
     Linux-ветка selftest НЕ реализуется в этом шаге (деградация как сейчас).
   - `run_selftest(device, level, impl, poll_interval, timeout)`:
     (а) лог до старта: свежая запись in-progress → ошибка «already in
     progress» (exit 1); (б) execute off-line; CHECK CONDITION → Err (exit 5);
     (в) поллинг READ LOG 0x06 каждые `poll_interval` (дефолт 15 с), таймаут
     short 10 мин / extended 6 ч (injectable-параметры для тестов); лог
     изменился относительно снапшота до старта → свежая запись: in-progress →
     продолжать, финальный статус → outcome; лог не меняется до таймаута →
     `Unconfirmed`.
   - `SelftestOutcome {status, power_on_hours, first_error_lba, failure_detail,
     elapsed}` + JSON-схема (serde, пиннут golden-ом): `{"device", "level":
     "short"|"long", "status": "completed"|"failed"|"aborted"|"unconfirmed",
     "power_on_hours", "first_error_lba", "failure_detail":
     "electrical"|"servo"|"read"|"verification"|"unknown"|null,
     "elapsed_secs"}`.
3. `main.rs` `cmd_selftest`: resolve `<dev>` (device-путь или буква тома через
   `resolve_device` — как у `smart`); по bus из probe: Nvme → честная
   деградация exit 5 с обновлённым warning «native self-test is not
   implemented for NVMe devices yet (backlog)» (константу в sg-core::smart
   переписать под это; platform-деградация Linux — тот же exit 5 с
   platform-текстом); иначе → `run_selftest` поверх sg-win. Human-режим —
   спиннер поллинга (indicatif, TTY-only, с прошедшим временем) + финальная
   сводка по стилю render_summary; JSON — детерминированный. Обновить golden
   `tests/golden/selftest.json` (NVMe-деградация — bare-конверт с новым
   warning) и инлайн-golden result-схемы. Fatal-пути (already in progress,
   транспорт, невалидный вход) — bare-конверт result:null (устоявшаяся
   конвенция), unconfirmed — result со status:"unconfirmed".

Выход: `crates/sg-core/src/selftest.rs` (+ lib.rs), sg-win `ata.rs`
(CDB-билдеры, helper, 2 pub-функции, реализация трейта), sg-win `lib.rs`
(экспорт), `src/main.rs` (cmd_selftest, golden-тесты), `tests/golden/
selftest.json` (обновлён), sg-win/tests/smart_live.rs (+2 live-теста:
read-only чтение self-test лога; полный short selftest — запускать только
после явного «да» владельца).

Exit-семантика selftest (UX-таблица не расширяется):
- 0 — completed without error;
- 3 — self-test failed (статус 0x8 или причина отказа 1–4);
- 1 — aborted (0x1/0x2: тест не завершился — ошибка выполнения) или «already
  in progress» при старте;
- 4 — открытие handle без прав (ACCESS_DENIED);
- 5 — транспорт недоступен (все варианты матрицы упали) / таймаут
  (unconfirmed: результат не подтверждён, тест возможно ещё идёт — warning
  «проверьте лог позже повторным selftest-вызовом»);
- NVMe-устройство / нет нативной реализации → 5 (деградация с подсказкой,
  как сейчас).

Готово-когда: полный набор зелёный (юнит + real_fs + clippy + fmt, Windows);
WSL `cargo test --workspace` зелёный (sg-core платформонезависим, Linux-ветки
собираются); sg-core без `#[cfg(target_os)]`; live read-only чтение self-test
лога на `SG_LIVE_DEVICE` (оркестратор, elevated) возвращает валидный сектор
или понятную ошибку; полный live selftest — отдельный ручной прогон владельца.

## Правила качества (чек-лист закрытия шага)

1. `cargo build && cargo test && cargo clippy && cargo fmt --check` — зелёные.
2. Команда шага отвечает по машинному контракту (`--json`, exit-код, no-color).
3. Нет отклонений от D1–D8 без записи в отчёте воркера и согласия пользователя.
4. Тесты шага покрывают указанные в шаге кейсы (включая негативные).
5. `STATUS.md` обновлён оркестратором: ✅/⚠️ + дата + журнал + «Следующий шаг».
