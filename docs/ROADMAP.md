# SSD Guard — план реализации (этапы 1–7)

> Для новой сессии: начинать отсюда. Предварительно прочитать `OVERVIEW.md` →
> `ARCHITECTURE.md`. Каждое решение ссылается на `DECISIONS.md` (D1–D8).

## Этап 0 — каркас проекта

- `cargo init` workspace по дереву из `ARCHITECTURE.md` (sg-core, sg-win, sg-linux, bin).
- Зависимости по таблице в `ARCHITECTURE.md`; clippy + fmt + запрет `#[cfg]` в sg-core
  (проверка в CI).
- **Готово, когда:** `cargo build` собирает workspace; пустые `--version`-CLI отвечают.

## Этап 1 — `disks` + `smart` (первая ценность)

- sg-win: `probe.rs` (BusType, SeekPenalty → тип носителя), `volume.rs`
  (letter → PhysicalDrive через `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`).
- smart.rs: поиск smartctl, `--scan-open -j`, `-j -Y -a`, парсер, человеческая сводка.
- Машинный контракт: `--json`, exit-коды 3/4/5 (таблица `UX.md`).
- **Готово, когда:** `ssd-guard disks --json` и `ssd-guard smart E:\ --json` работают
  на реальном диске; smartctl отсутствует → exit 5 с внятным JSON; snapshot-тесты JSON.

## Этап 2 — verify + манифест (ядро read-only)

- scanner.rs: jwalk + skip-лист (D4) — юнит-тесты на fixture-дереве.
- manifest.rs: JSONL v1, identity тома, атомарная запись, `--manifest`.
- verify.rs: open_direct (D2), стриминговый BLAKE3, категории
  Matched/New/Changed/Corrupted/Locked/Skipped.
- **Готово, когда:** verify на fixture-дереве даёт все категории; испорченный байт →
  `Corrupted` + exit 2; манифест roundtrip; повторный verify после первого —
  все Matched; throughput/ETA в прогрессе.

## Этап 3 — verdict + отчёты

- verdict.rs по `VERDICT.md` (таблица правил = таблица тестов).
- report.rs: txt + json, имя файла из `UX.md`; заголовок манифеста
  (`last_verified`).
- **Готово, когда:** каждое правило проверено тестом «вход → статус/рекомендация»;
  приоритеты правил (1→2→3→4→5→6) — тестом; отчёты пишутся, JSON идентичен `--json`.

## Этап 4 — refresh (фаза записи)

- refresh.rs по D1–D5: in-place той же длины, snapshot/restore FILE_BASIC_INFO,
  NO_BUFFERING|WRITE_THROUGH + FlushFileBuffers, wear-guard `--max-writes`,
  `--dry-run`, исключения Corrupted/sparse/EFS/reparse/locked.
- journal.rs: append JSONL, resume (`--resume`/`--fresh`), удаление по успеху;
  заголовок манифеста `last_refreshed`.
- **Готово, когда:** все интеграционные инварианты из `TESTING.md` зелёные
  (hash-идентичность, nlink, ADS, mtime до наносекунд, sparse не тронут,
  resume после kill, dry-run = 0 записи). Спецификация алгоритма — `REFRESH.md`;
  RAM-потребление константно (тест: файл 100 МБ и 1 КБ — одинаковое потребление).

## Этап 5 — wizard (штатный пользовательский сценарий)

- wizard.rs: выбор диска → оценка длительности → подтверждение → фаза 1 →
  verdict → предложение фазы 2 (`y/N`) → refresh → отчёт; dialoguer + indicatif.
- **Готово, когда:** полный сценарий вручную на USB-носителе по чеклисту
  `TESTING.md`; отказ в фазе 2 печатает отдельную команду; системный диск не предлагается.

## Этап 6 — raw-read + selftest

- raw.rs (sg-win): `\\.\PhysicalDriveN` read-only (D1: только чтение), выровненные
  буферы; дельта SMART до/после.
- selftest: обёртка `smartctl -t short|long` + поллинг selftest-лога.
- **Готово, когда:** raw-read проходит весь диск read-only без влияния на данные;
  selftest short возвращает результат; exit-коды 3/4 работают.

## Этап 7 — `run`, Linux, CI

- `run`: non-interactive мастер (`--refresh --yes --json`), те же этапы.
- sg-linux: verify по `O_DIRECT` на ext4 (контрольный: xfs), probe через /sys,
  restore mtime (futimens); raw-read на `/dev/sdX`.
- CI: GitHub Actions matrix (windows-latest, ubuntu-latest): fmt, clippy `-D warnings`,
  тесты, build. Snapshot-тесты JSON-контракта — на обеих ОС (без smartctl: mock-процесс).
- **Готово, когда:** e2e `run --yes --json` на Windows и Linux fixture-томах;
  CI зелёный.

## Backlog после v1 (без изменения ядра)

VSS-снапшоты; par2-восстановление; export манифеста `.sha256`; накопительная
wear-статистика; sparse-точечный refresh (`FSCTL_QUERY_ALLOCATED_RANGES`);
GUI/трей; планировщик; openSeaChest как дополнительный CLI.

## Порядок работы новой сессии

1. Прочитать `OVERVIEW.md`, `ARCHITECTURE.md`, `DECISIONS.md` (кратко), этот файл.
2. Этап 0 → 1 → 2 — после них утилита уже полезна (диск можно «просвечивать»).
3. Не отступать от D1–D8 без явного обсуждения с пользователем.
