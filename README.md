# Firmware Tools

Набор браузерных утилит для работы с прошивками. Всё выполняется локально, файлы никуда не отправляются.

Сайт: https://igataullin181.github.io/

## Утилиты

**Hex Compare** (`hex-compare/`): побайтовое сравнение двух бинарных файлов (дампы BIOS, прошивки) с подсветкой различий.

**UEFI Tool** (`uefi-tool/`): разбор и просмотр структуры UEFI-образов. Движок UEFITool NE (LongSoft, BSD-2-Clause), собранный в WebAssembly (`assets/uefitool/`). Пересборка образа в UEFITool NE не реализована, здесь её тоже нет.

**ME Analyzer** (`me-analyzer/`): порт на чистый JavaScript логики [ME Analyzer от Plato Mavropoulos (TND)](https://github.com/platomav/MEAnalyzer), BSD-2-Clause-Patent.
- База прошивок `assets/mea/mea-dat.js` сформирована из MEA.dat r378 ветки открытого PR #70 (Nabing954/MEAnalyzer), которая добавляет CSME 18-21 (MTL/ARL/LNL/PTL). В оригинале это не влито, поэтому поддержку CSME 18+ считайте экспериментальной.
- Разбор файловой системы CSE (MFS, MFS Backup, EFS, состояние File System State, таблица инициализации чипсета): `assets/mea/mea-mfs.js`, компактная выжимка FileTable.dat в `assets/mea/mea-ftbl.js`.
- Пока не портировано: IFWI/BPDT, извлечение файлов из MFS, распаковка Huffman, GSC/OROM, проверка хэшей разделов, проверка хэша Intel Configuration.
- Сверяйте результаты с оригинальным инструментом, прежде чем на них полагаться.

## Структура

- `index.html`: главная страница со ссылками на утилиты
- `assets/theme.css`, `assets/theme.js`: общая тема (чёрная и белая), выбор хранится в localStorage
- `assets/mea/`, `assets/uefitool/`, `assets/uefi/`: движки и данные утилит
- `licenses.txt`: лицензии сторонних компонентов

Предоставляется как есть, без гарантий.
