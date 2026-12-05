# SSD Guard — архитектура

> См. также: `OVERVIEW.md` (цели), `DECISIONS.md` (почему так), `ROADMAP.md` (порядок реализации).

## Общий принцип

Cargo workspace, три крейта. **`sg-core` не содержит платформенного кода**
(`#[cfg(target_os)]` в ядре запрещён — закрепить lint'ом/ревью). Все платформенные
детали — за трейтами в `traits.rs`; конкретные реализации подключаются в `main.rs`
по целевой ОС. Это делает ~85% кода кроссплатформенным с первого дня.

## Дерево проекта

```
ssd-guard/
├── Cargo.toml                  # [workspace], resolver = "2"
├── crates/
│   ├── sg-core/                # платформонезависимое ядро
│   │   └── src/
│   │       ├── lib.rs          # реэкспорт, сборка конфигурации
│   │       ├── traits.rs       # DeviceProbe / BlockDevice / FileExtMeta + типы
│   │       ├── disks.rs        # чистая логика команды disks (schema + таблица)
│   │       ├── manifest.rs     # манифест чексумм JSONL v1 + DiskIdentity
│   │       ├── scanner.rs      # обход дерева + skip-лист (до открытия файла)
│   │       ├── verify.rs       # verify-проход, категории результатов
│   │       ├── refresh.rs      # движок in-place перезаписи
│   │       ├── journal.rs      # resume-журнал refresh
│   │       ├── raw.rs          # raw-read: BlockDevice-проход + ΔSMART до/после
│   │       ├── smart.rs        # smartctl subprocess + парсер JSON + сводка
│   │       ├── verdict.rs      # движок заключений (правила) → см. VERDICT.md
│   │       ├── report.rs       # отчёты txt + json, wear-учёт
│   │       └── wizard.rs       # интерактивный оркестратор (только человеко-режим)
│   ├── sg-win/                 # Windows-реализации трейтов (windows-rs)
│   │   └── src/
│   │       ├── probe.rs        # IOCTL_STORAGE_QUERY_PROPERTY: BusType, SeekPenalty
│   │       ├── volume.rs       # letter → PhysicalDrive (IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS)
│   │       ├── fileio.rs       # FILE_BASIC_INFO snapshot/restore, aligned-буферы,
│   │       │                   #   CreateFile с NO_BUFFERING|WRITE_THROUGH
│   │       └── raw.rs          # \\.\PhysicalDriveN read-only проход
│   └── sg-linux/               # Linux-реализации (каркас в v1)
│       └── src/
│           ├── probe.rs        # /sys/block/*/queue/rotational, /dev/disk/by-uuid
│           ├── volume.rs       # /proc/self/mountinfo, lsblk -j (UUID, TYPE)
│           ├── fileio.rs       # O_DIRECT, futimens, aligned-буферы
│           └── raw.rs          # /dev/sdX read
├── src/
│   └── main.rs                 # clap: без аргументов → wizard; субкоманды → операции
└── tests/                      # интеграционные (см. TESTING.md)
```

## Трейты платформенной прослойки

```rust
/// Обнаружение устройств и идентификация томов.
pub trait DeviceProbe {
    fn list_devices(&self) -> Result<Vec<DeviceInfo>>;
    /// Идентичность тома для привязки манифеста:
    /// Windows — volume serial (GetVolumeInformationByHandleW),
    /// Linux — UUID ФС. Плюс размер и метка.
    fn volume_identity(&self, volume: &VolumePath) -> Result<DiskIdentity>;
}

/// Raw-доступ к блочному устройству. В v1 — ТОЛЬКО чтение
/// (raw-запись запрещена решением D1, см. DECISIONS.md).
pub trait BlockDevice {
    fn sequential_read(&self, dev: &DeviceId, on_chunk: &mut dyn FnMut(&[u8], u64))
        -> Result<ReadStats>; // байт/с, ошибки, тайминги
}

/// Расширенные метаданные файлов, которых нет в std::fs.
pub trait FileExtMeta {
    /// Windows: FILE_BASIC_INFO (Creation/Access/Write/Change + атрибуты).
    fn snapshot_basic(&self, h: &RawFileHandle) -> Result<BasicInfo>;
    fn restore_basic(&self, h: &RawFileHandle, b: &BasicInfo) -> Result<()>;
    /// Решение «пропустить» до открытия: reparse-теги, OneDrive-placeholder,
    /// sparse, EFS (Windows); symlink, /proc, /sys (Linux).
    fn classify_entry(&self, e: &DirEntry) -> Option<SkipReason>;
    /// Открытие файла с O_DIRECT / FILE_FLAG_NO_BUFFERING + секторно-выровненным буфером.
    fn open_direct(&self, path: &Path, write: bool) -> Result<DirectFile>;
}
```

`BasicInfo` — платформонезависимая структура из 4 времён (created, accessed, modified,
changed) + атрибуты; на Linux поле `changed` заполняется, но восстановить его нельзя
(futimens не управляет ctime) — документируется как ограничение.

## Ответственность модулей sg-core

### manifest.rs
- Формат **JSONL v1**: первая строка — заголовок:
  `{"v":1,"algorithm":"blake3","identity":{...},"created":"...","generator":"ssd-guard/0.1"}`;
  далее по строке на файл: относительный путь (UTF-8, `/`-разделитель), size,
  mtime (unix nanos), hash (hex).
- Расположение: **корень тома, `<volume>/.ssd-guard/manifest.jsonl`** (hidden-атрибут
  на Windows). Манифест travels with disk; флаг `--manifest <path>` позволяет держать
  копию вне диска.
- Запись атомарно: temp-файл + rename. Идентичность тома проверяется при чтении:
  не совпала → манифест считается чужим, используется только для отчёта
  («данные совпали, но это другая ФС/диск» — verdict предупреждает).
- `algorithm`: `blake3` (дефолт) или `sha256` (interop-режим).

### scanner.rs
- jwalk (параллельный обход) + rayon-пул хеширования downstream.
- Skip-лист применяется **до открытия файла** (по атрибутам перечисления):
  - системные каталоги: `$RECYCLE.BIN`, `System Volume Information`, `Windows`,
    `Program Files*`, `Recycler`, `.ssd-guard`;
  - системные файлы в корне: `pagefile.sys`, `hiberfil.sys`, `swapfile.sys`,
    `dumpstack.log`;
  - платформенные skip-причины из `FileExtMeta::classify_entry` (reparse, OneDrive,
    sparse, EFS, symlink…). Полная таблица: `DECISIONS.md`, решение D4.
- Выход: поток `FileTask { path, size, mtime, attrs }` + поток `Skipped { path, reason }`.

### verify.rs
- На каждый `FileTask`: `open_direct(read)` → стриминговый BLAKE3 (буфер 1–4 МБ) →
  сверка с манифестом.
- Категории результата:
  - `Matched` — хеш совпал;
  - `New` — нет в манифесте (добавляется, если хеш посчитан);
  - `Changed` — отличается size/mtime; пересчитан, хеш совпал → обновление записи;
    хеш не совпал и size тот же → это `Corrupted`-случай;
  - **`Corrupted`** — size и mtime совпадают с манифестом, хеш НЕ совпал (bit rot);
  - `Locked` — sharing violation при открытии (в отчёт);
  - `Skipped(reason)` — из scanner.
- Манифест обновляется только `New`/`Changed`-целыми. `Corrupted` **никогда**
  не перезаписывается (D5).
- Записи об **удалённых** файлах (есть в манифесте, нет на диске) удаляются
  при verify — манифест остаётся снимком текущего состояния; число попадает
  в статистику как `deleted` (решение владельца 2026-12-03, категория Deleted
  не вводится).
- Отдаёт `VerifyResult { per_file: [...], stats { bytes, throughput, eta } }`.
- Прогресс — события двух фаз (решение владельца 2026-12-04: скан дерева
  был «немым» несколько минут): `VerifyPhase::Scan` — по событию на
  найденный файл (счётчик найденных; totals = 0 — обход ещё не кончился,
  скорость не заявляется), `VerifyPhase::Hash` — события хеширования с
  totals из скана. `VerifyProgress` — внутренний тип (не сериализуется),
  машинный контракт не затронут.

### refresh.rs
- Вход: свежий `VerifyResult` (той же сессии; при отдельном вызове — требует
  актуального verify или запускает его сам).
- Целевые файлы: `Matched` И (mtime старше `--age`, дефолт 6 мес) ИЛИ `--all`;
  исключения: `Corrupted`, `Locked`, sparse, EFS, reparse, placeholder.
- Пайплайн на файл:
  1. `snapshot_basic` → 2. цикл по чанкам: `read` (O_DIRECT) → `write` тех же байтов
  на тот же offset (`NO_BUFFERING|WRITE_THROUGH`) → 3. `FlushFileBuffers` →
  4. `restore_basic` → 5. `journal.mark_done`.
- Crash-safe по содержимому: пишутся те же байты, обрыв не портит файл;
  journal нужен только для resume списка (см. journal.rs).
- **Полная спецификация алгоритма — `REFRESH.md`** (гарантии памяти/места,
  хвост сектора через второй handle, re-verify на лету, политики исключений).
- Wear-guard: счётчик записанных байт против `--max-writes <bytes>`; превышение →
  остановка с exit-кодом 7.
- `--dry-run`: полный проход решения, ноль записи.

### journal.rs
- `<volume>/.ssd-guard/refresh-journal.jsonl`, append-only: `{path, bytes_written, ts}`.
- При старте refresh: если журнал есть → предложение resume (wizard) / `--resume`
  (CLI) / `--fresh`. После успешного завершения — удаление журнала.

### smart.rs
- Поиск smartctl: `--smartctl <path>` → PATH → `%ProgramFiles%\smartmontools\bin`.
  Не найден → `SmartUnavailable` (деградация, exit 5 в субкомандах; в wizard —
  предупреждение, проверки продолжаются).
- Вызовы: `smartctl -j -Y --scan-open` (инвентарь), `smartctl -j -a <dev>` (отчёт),
  `smartctl -j -t short|long <dev>` + поллинг `-j -l selftest` (selftest).
  Флаг `-Y` даёт JSON даже при ошибке выхода.
- Парсинг: `smart_status.passed`, `ata_smart_attributes.table` (reallocated,
  wear-leveling, UDMA CRC), `nvme_smart_health_information_log` (percentage_used,
  media_errors, available_spare, temperature), `power_on_time`, `user_capacity`.
- Дельта-режим: снимок до и после raw-read/verify → рост media errors в отчёт.

### verdict.rs
Чистые правила над `{SmartReport?, VerifyResult?, возраст данных}` → `Verdict`.
Никакого IO. Полная таблица правил: `VERDICT.md`.

### report.rs
- `ssd-guard-report-<volume>-<YYYYMMDD-HHMM>.txt` + `.json`; флаг `--out <path>`.
- JSON — машинный документ: секции те же, что в `--json`-выводе субкоманд;
  секция `verify` — без per-file списков, с указателем `details_file`
  (решение владельца, 2026-12-04: отчёт остаётся читаемым на архивном масштабе).
- Файл hashes: `ssd-guard-hashes-<volume>-<YYYYMMDD-HHMM>.txt` (или
  `<base>.hashes.txt` при `--out <base>`) — полная per-file таблица
  (path, категория, размер, хеш), Tab-разделитель; пишется рядом с отчётом
  теми же функциями write_reports/write_reports_out.
- Wear-учёт: сколько байт записано refresh'ем за всё время (сумма из истории отчётов
  не ведётся в v1 — только за текущий проход; backlog: накопительная статистика).

### wizard.rs
- Оркестрация сценария из `UX.md`: выбор диска → оценка длительности → подтверждение
  → фаза 1 (smart + verify, read-only) → verdict → предложение фазы 2 (`y/N`, дефолт N)
  → refresh → финальный отчёт.
- Промпты — dialoguer (тема с ASCII-префиксами), прогресс — **одна
  перерисовываемая строка** на stdout (`\r` + текст + добивка пробелами,
  без ANSI-escape; перерисовка ≤ ~0.5 с, первая мгновенно; перед
  не-прогрессным выводом строка закрывается переводом строки; скан-фаза и
  хеширование — в одной и той же строке) (решения владельца 2026-12-04:
  без indicatif-баров, человеческий вывод мастера — весь на stdout,
  консоль без декоративного Unicode; накопившиеся строки раз в ~5 с —
  заменены перезаписью). Оценка называет базу честно: «занято на томе N»
  (GetDiskFreeSpaceEx) или «ёмкость N» (fallback), прогресс — «данных:
  X/Y» (сумма размеров файлов). Wizard вызывает **те же** функции ядра,
  что и субкоманды (не shell-out) — см. `UX.md`, «Два равноправных входа».

## Потоки данных операций

```
verify:    scanner → (rayon) hasher → manifest diff → VerifyResult → report/verdict
refresh:   VerifyResult → policy-фильтр → per-file (snapshot → rw → flush → restore)
                                     → journal → WearStats
run:       probe → smart → verify → verdict → [refresh по согласию] → report
raw-read:  volume→disk mapping → BlockDevice::sequential_read → ΔSMART → report
selftest:  smart.rs `-t` → поллинг selftest-лога → результат → report
wizard:    probe → [выбор] → smart → [подтверждение] → verify → verdict
                                  → [согласие] → refresh → report
```

## Зависимости (крейты)

| Крейт | Роль |
|---|---|
| `windows` (official windows-rs) | sg-win: CreateFileW, IOCTL, FILE_BASIC_INFO |
| `blake3` | хеширование по умолчанию (SIMD, multithread) |
| `sha2` | interop-режим манифеста |
| `serde`, `serde_json` | манифест, отчёты, `--json` |
| `clap` (derive) | CLI |
| `jwalk` | параллельный обход дерева |
| `rayon` | пул хеширования |
| `indicatif` | прогресс-бары (bin: спиннер selftest, TTY-бары verify/refresh) |
| `dialoguer` | промпты wizard (y/N, выбор диска) |
| `console` | ASCII-тема промптов wizard (базовый крейт dialoguer) |
| `jiff` | возраст данных, `--age`, даты отчётов |
| `thiserror`, `anyhow` | ошибки (lib vs bin) |
| `libc` | только sg-linux: O_DIRECT |
| — std `File::set_times` | только sg-linux: восстановление mtime (обёртка futimens; крейт `filetime` не подключён — его handle-API deprecated, шаг 16) |

Точные версии зафиксировать при старте реализации (этап 1, `ROADMAP.md`).

## Требования окружения

- Windows: для raw-read/selftest/smartctl — права администратора; без них
  субкоманды деградируют до file-level (verify/refresh работают без elevation),
  exit 4 там, где elevation обязателен.
- smartmontools ≥ 7.5 рекомендуется (авто-детект USB-NVMe/SAT улучшен в 7.5);
  не бандлим (GPL) — см. `DECISIONS.md` D6.
- ФС томов: NTFS полноценно; exFAT/FAT32 — упрощённый режим (нет hardlinks/ADS/
  sparse — skip-лист вырождается; restore mtime через SetFileTime); Linux: ext4/xfs
  полноценно, остальное — каркас.
