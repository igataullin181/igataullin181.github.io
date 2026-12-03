Исходники сборки ядра UEFI Tool (WebAssembly)

Движок: UEFITool NE, https://github.com/LongSoft/UEFITool, коммит 178e860 (2026-12-01), лицензия BSD-2-Clause (UEFITool-LICENSE.md).
uefitool_wasm.cpp : тонкая C-обёртка (экспорт дерева, сообщений, FIT, Security и данных элементов в JSON). Не входит в UEFITool.
build.sh          : сборка Emscripten 3.1.58 (em++ -fexceptions), результат положен в ../../assets/uefitool/uefitool.js.
Порядок: клонировать UEFITool, положить uefitool_wasm.cpp и build.sh в папку wasm/ рядом с common/, затем ./wasm/build.sh
