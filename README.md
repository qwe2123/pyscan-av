# PyScan-AV

Антивирусный сканер с поддержкой VirusTotal API и YARA-правил.

## Возможности

- **Сканирование файлов и директорий** — рекурсивный обход с фильтрацией по размеру
- **VirusTotal API** — онлайн-проверка хешей файлов через 70+ антивирусных движков
- **YARA-правила** — локальное сканирование по паттернам (работает офлайн)
- **Карантин** — изоляция обнаруженных угроз с возможностью восстановления
- **Удаление** — безвозвратное удаление вредоносных файлов
- **Отчёты** — цветные таблицы результатов в терминале
- **GUI** — графический интерфейс на PyQt6 с таблицей результатов, управлением карантином и настройками

## Установка

```bash
pip install -e .
```

Для разработки:
```bash
pip install -e ".[dev]"
```

## Использование

### GUI (графический интерфейс)

```bash
pyscan-gui
```

Откроется окно с кнопками сканирования, таблицей результатов, вкладкой карантина и настройками.

### Сканирование (CLI)

```bash
# Сканировать директорию (только отчёт)
pyscan scan /path/to/directory

# Сканировать с VirusTotal
pyscan scan /path/to/file --vt-key YOUR_API_KEY

# Или через переменную окружения
export VIRUSTOTAL_API_KEY=your_key
pyscan scan /path/to/directory

# Сканировать с пользовательскими YARA-правилами
pyscan scan /path --yara-rules /path/to/rules/

# Сканировать и отправить угрозы в карантин
pyscan scan /path --action quarantine

# Сканировать и удалить угрозы
pyscan scan /path --action delete
```

### Карантин

```bash
# Список файлов в карантине
pyscan quarantine-list

# Восстановить файл из карантина
pyscan quarantine-restore <имя_файла>

# Очистить карантин (удалить все)
pyscan quarantine-clear
```

### Опции

| Опция | Описание |
|-------|----------|
| `--vt-key` | API-ключ VirusTotal (или `VIRUSTOTAL_API_KEY`) |
| `--yara-rules` | Путь к файлу/директории с YARA-правилами |
| `--recursive / --no-recursive` | Рекурсивный обход (по умолчанию: да) |
| `--max-size` | Максимальный размер файла в МБ (по умолчанию: 100) |
| `--action` | Действие при обнаружении: `report`, `quarantine`, `delete` |

## Получение API-ключа VirusTotal

1. Зарегистрируйтесь на [virustotal.com](https://www.virustotal.com/)
2. Перейдите в профиль → API Key
3. Бесплатный ключ: 4 запроса/минуту, 500 запросов/день

## Написание YARA-правил

Создайте `.yar` файлы в директории правил:

```yara
rule My_Custom_Rule
{
    meta:
        description = "Описание правила"

    strings:
        $pattern = "suspicious_string"

    condition:
        $pattern
}
```

## Структура проекта

```
pyscan-av/
├── src/pyscan_av/
│   ├── __init__.py
│   ├── cli.py           # CLI интерфейс (Click)
│   ├── scanner.py       # Ядро: хеши, обход файлов
│   ├── virustotal.py    # Интеграция с VirusTotal API
│   ├── yara_scanner.py  # Сканирование YARA-правилами
│   ├── quarantine.py    # Карантин и удаление
│   ├── gui/             # Графический интерфейс (PyQt6)
│   │   ├── app.py           # Точка входа GUI
│   │   ├── main_window.py   # Главное окно
│   │   ├── results_table.py # Таблица результатов
│   │   ├── quarantine_tab.py# Управление карантином
│   │   ├── settings_dialog.py# Настройки
│   │   └── worker.py        # Фоновое сканирование
│   └── rules/           # Встроенные YARA-правила
│       └── example.yar
├── tests/
├── pyproject.toml
└── README.md
```

## Лицензия

MIT
