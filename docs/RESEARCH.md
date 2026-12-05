# SSD Guard — выжимка ресёрча (для сессии реализации)

> Всё, что нужно знать из исследований до чтения внешних источников.
> Полный список ссылок — в конце. Контекст: `OVERVIEW.md`.

## 1. Предметная область

- JEDEC JESD218: изношенный потребительский SSD обязан удерживать данные
  **1 год без питания при 30 °C** (enterprise — 3 мес). Реально: свежие диски
  ~3–5 лет, изношенные — меньше. Старая 90nm NAND — ~10 лет; современные плотные
  TLC — ближе к нижней границе.
- Dell официально рекомендует периодически включать и перезаписывать данные
  на дисках длительного хранения — это и есть семантика нашего refresh.
- Чтение частично лечит: ECC на грани → контроллер сам перезаписывает блок.
  Полный read-pass ≈ 80% эффекта; гарантия — запись.
- Wear-цена: полный refresh раз в 6–12 мес ≈ 1 полный проход записи в год;
  диск с 600 TBW — ~600 полных проходов за ресурс → <0.2% в год. Не проблема.

## 2. Windows API — факты для реализации

### Перезапись
- `CreateFile(OPEN_EXISTING)` + `WriteFile` той же длины → те же кластеры NTFS;
  hardlinks/ADS/ACL/атрибуты сохраняются автоматически. Resident-файлы (<~700 Б)
  живут в MFT — запись обновляет MFT-запись.
- Temp+rename / `File.Replace` — запрещены (D1): рвёт hardlinks (`nlink→1`),
  удаляет ADS, меняет File ID, теряет CreationTime (tunneling ~15 c ненадёжен).
- Метаданные: `GetFileInformationByHandleEx(FileBasicInfo)` → снапшот;
  `SetFileInformationByHandle(FileBasicInfo)` → restore (умеет ChangeTime,
  в отличие от классического `SetFileTime`). Все 4 времени: Creation, Access,
  Write, Change.
- `FILE_FLAG_NO_BUFFERING|WRITE_THROUGH` + `FlushFileBuffers`; буфер/длина/offset —
  кратно сектору (512/4096), иначе ERROR_INVALID_PARAMETER (87).
- Sharing: файлы, открытые без `FILE_SHARE_WRITE`, не откроются на запись
  (`ERROR_SHARING_VIOLATION`) → категория `Locked`; чтению чаще всего ничего
  не мешает.

### Raw-доступ (только чтение в v1)
- `CreateFile("\\\\.\\PhysicalDriveN", GENERIC_READ, FILE_SHARE_READ|FILE_SHARE_WRITE,
  OPEN_EXISTING)` — требует elevation; чтение кратно сектору, offset через
  `SetFilePointerEx`.
- Read-only проход при смонтированном томе безопасен (данные могут быть чуть
  несогласованы — приемлемо для verify-статистики).
- Запись в raw при смонтированной ФС = порча ФС; **Windows 11 24H2+ блокирует
  raw-запись за ФС даже с админом** — ещё одно обоснование D1.
- `FSCTL_LOCK_VOLUME`/`FSCTL_DISMOUNT_VOLUME` на живом томе практически неполучимы.

### Идентификация устройств
- Letter → PhysicalDisk: `CreateFile("\\\\.\\C:")` (без backslash!) →
  `DeviceIoControl(IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS)` → `DiskNumber`.
  Spanned-тома → несколько extents → особый случай «том на нескольких дисках».
- Шина: `IOCTL_STORAGE_QUERY_PROPERTY` (`StorageDeviceProperty`) →
  `BusType`: Sata=11, Nvme=17, Usb=7, Unknown=0 (по SDK, уточнено при
  реализации шага 3; мосты иногда врут).
- SSD vs HDD: `StorageDeviceSeekPenaltyProperty` (нет seek penalty = SSD);
  `BusTypeNvme` — однозначно SSD. Через USB media type часто «unknown» —
  не ошибка (RISKS #2).
- Volume serial: `GetVolumeInformationByHandleW` — identity манифеста (Windows).

### VSS (v2)
- AlphaVSS 2.0.3 (Apache-2.0, netcoreapp3.1+net45 → совместим с современным .NET,
  но это C#; из Rust — ручной COM, трудоёмко). Снапшот **read-only** — refresh
  через него невозможен в принципе; полезен только для verify живого системного
  тома. Для архивного диска — не нужен (RISKS #8).

## 3. smartmontools (D6)

- **7.5 (2025-05)** — актуальная; инсталлятор Windows 64-бит по умолчанию.
  Нативно: и `smartctl`, и `smartd` (сервис: `smartd install` — нам не нужен в v1).
- JSON: `-j` (с 7.0) — JSON печатается **и при ненулевом exit** (статус внутри
  JSON, `smartctl.exit_status`); YAML с 7.2. **Флага `-Y` НЕ существует**
  (проверено живьём бинарем 7.5, 2026-12-03: `UNRECOGNIZED OPTION: Y`, exit 1);
  ранние версии этой доки ошибочно рекомендовали его — исправлено после первой
  реальной прогонки smartctl на USB-SSD.
- Устройства: `smartctl -j --scan-open` (на Windows /dev/sdX ↔ `\\.\PhysicalDriveN`
  маппится сам); NVMe `/dev/nvme[0-9]`; Intel RST через `-d csmi`.
- USB: `-d sat` (ASMedia, Initio, Oxford, новые JMicron); NVMe-мосты:
  `-d sntjmicron` (JMS583), `-d sntrealtek` (RTL9210/1), `-d sntasmedia`
  (ASM2362); 7.5 улучшил авто-детект. Legacy: `-d usbcypress/usbjmicron/...`.
- Ключевые поля JSON: `smart_status.passed`, `ata_smart_attributes.table[]`,
  `nvme_smart_health_information_log` (percentage_used, media_errors,
  available_spare, temperature), `power_on_time`, `user_capacity`,
  `temperature.current`. В 7.5 добавлены `endurance_used`, `spare_available`.
- Лицензия GPL-2+: отдельный процесс — чисто; не бандлить, не линковать.

## 4. Сторонние инструменты — что переиспользовано, что отклонено

| Инструмент | Вердикт | Причина |
|---|---|---|
| smartmontools 7.5 | **используем** (subprocess) | D6 |
| Puran DiskFresh | конкурент-референс, закрытый | его функцию реализуем честнее (verify-first) |
| openSeaChest v26.03.2 (MPL-2.0, Win x64/ARM64) | отклонён для v1 | refresh-команды нет (только repair-сектора/erase); возможен как доп. CLI в backlog |
| rclone check / hasher | отклонён | нет наших категорий/интеграции с refresh; свой JSONL-манифест (D7) |
| hashdeep (2014, заброшен) | отклонён; audit-формат как export-идея | мёртвый проект |
| AlphaVSS | v2 | COM из Rust трудоёмок; снапшот read-only |
| LibreHardwareMonitorLib | референс IOCTL-слоя (C#/MPL) | не зависимость — только читать код как образец |
| WSL `wsl --mount --bare` + dd/badblocks | отклонён как основной путь | USB-диски часто не аттачатся; generic `-o ro` не поддержан; слой отказов WSL2. Отмечено: `dd iflag=direct oflag=direct`, `badblocks -n` (восстанавливает содержимое) — концептуальные референсы Linux-мира |
| f3 | отклонён | деструктивные тесты ёмкости, не verify данных |
| SpinRite | закрытый платный | — |
| SSDColdRefresh (github) | не копировать | **без лицензии**; есть идеи crash-recovery |
| ssd-refresher (MIT) | референс | микроскопический, 0 звёзд |

## 5. Тайминги (для оценки длительности в wizard)

| Канал | Чтение | 2 TB verify | 1 TB verify | 2 TB refresh |
|---|---|---|---|---|
| SATA III (внутр.) | 500–550 МБ/с | ~1.0–1.1 ч | ~30–35 мин | ~2–3.5 ч |
| USB 3.0 + UASP | 400–450 МБ/с | ~1.2–1.4 ч | ~37–42 мин | ~2.5–4 ч |
| USB 3.0 BOT (без UASP) | 250–350 МБ/с | ~1.6–2.2 ч | ~48–70 мин | дольше |

Refresh ≈ вдвое медленнее чтения (чтение+запись делят канал). Мелкие файлы
(открытие/закрытие 0.1–5 мс/файл) снижают эффективную скорость до 100–300 МБ/с
эквивалента; параллелизм 2–4 файлов сглаживает. ETA считать по замеру на ходу
(первые N ГБ), отдельный коэффициент для файлов < 64 МБ.

## 6. Ловушки (top-5 из ресёрча, уже отражены в DECISIONS.md)

1. Temp+swap — разрушитель метаданных → только in-place (D1).
2. Timestamps обновляются каждой записью → FILE_BASIC_INFO restore (D3).
3. Без NO_BUFFERING refresh может не дойти до NAND (D2).
4. Спецфайлы меняют семантику записи → skip-лист до открытия (D4).
5. Elevation и USB-мосты: raw/smartctl требуют админа; SMART через USB зависит
   от моста; media type через USB = unknown — не ошибка.

## 7. Источники

- CreateFileW (Physical Disks, caching flags): https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew
- File Attribute Constants: https://learn.microsoft.com/en-us/windows/win32/fileio/file-attribute-constants
- IOCTL_STORAGE_QUERY_PROPERTY: https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-ioctl_storage_query_property
- Working with NVMe Devices: https://learn.microsoft.com/en-us/windows/win32/fileio/working-with-nvme-devices
- Hard links (backup/restore): https://learn.microsoft.com/en-us/windows/win32/backup/backing-up-and-restoring-hard-links
- VSS: https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service
- Raw-запись заблокирована в Win11: https://stackoverflow.com/questions/79756249/
- smartmontools releases: https://github.com/smartmontools/smartmontools/releases
- smartmontools USB-мосты: https://www.smartmontools.org/wiki/USB
- smartctl JSON (ticket #766): https://www.smartmontools.org/ticket/766
- smartctl man: https://manpages.debian.org/unstable/smartmontools/smartctl.8.en.html
- openSeaChest: https://github.com/Seagate/openSeaChest
- AlphaVSS: https://github.com/alphaleonis/AlphaVSS
- LibreHardwareMonitor: https://github.com/LibreHardwareMonitor/LibreHardwareMonitor
- rclone check: https://rclone.org/commands/rclone_check ; hasher: https://rclone.org/hasher
- hashdeep/bit-rot workflow: https://0x5.uk/2022/03/02/detecting-bit-rot-with-md5deep
- WSL mount: https://learn.microsoft.com/en-us/windows/wsl/wsl2-mount-disk ; USB issues: https://github.com/microsoft/WSL/issues/6011
- f3: https://github.com/AltraMayor/f3
- Data refresh guide (badblocks -n, dd): https://io.bikegremlin.com/13914/disk-data-refresh
- Puran DiskFresh: https://www.puransoftware.com/DiskFresh.html
- SSDColdRefresh: https://github.com/Zhehao-w/SSDColdRefresh ; ssd-refresher: https://github.com/titusvh/ssd-refresher
- r/DataHoarder (refresh-инструменты): https://www.reddit.com/r/DataHoarder/comments/1j2tglp/
- JEDEC retention (Alvin Cox): https://www.jedec.org/sites/default/files/Alvin_Cox%20%5BCompatibility%20Mode%5D_0.pdf
- Dell KB (уход за SSD при хранении): https://www.dell.com/support/kbdoc/en-hr/000198930/
- SSD-детект через SeekPenalty: https://stackoverflow.com/questions/23363115/
- Volume → PhysicalDrive: https://stackoverflow.com/questions/5501749/
