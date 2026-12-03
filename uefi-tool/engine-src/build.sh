#!/bin/bash
# Build the UEFITool engine to WebAssembly (Emscripten >= 3.1.58)
set -e
cd "$(dirname "$0")/.."
C=common
SRC="wasm/uefitool_wasm.cpp
 $C/guiddatabase.cpp $C/types.cpp $C/filesystem.cpp $C/descriptor.cpp $C/ffs.cpp $C/nvram.cpp $C/nvramparser.cpp
 $C/meparser.cpp $C/ffsparser.cpp $C/parserinvariants.cpp $C/amd_microcode.cpp $C/fitparser.cpp $C/peimage.cpp
 $C/treeitem.cpp $C/treemodel.cpp $C/utility.cpp $C/ustring.cpp $C/bstrlib/bstrwrap.cpp
 $C/generated/ami_nvar.cpp $C/generated/apple_sysf.cpp $C/generated/dell_dvar.cpp $C/generated/edk2_vss.cpp
 $C/generated/edk2_vss2.cpp $C/generated/edk2_ftw.cpp $C/generated/insyde_fdc.cpp $C/generated/insyde_fdm.cpp
 $C/generated/ms_slic_marker.cpp $C/generated/ms_slic_pubkey.cpp $C/generated/phoenix_flm.cpp
 $C/generated/phoenix_evsa.cpp $C/generated/intel_acbp_v1.cpp $C/generated/intel_acbp_v2.cpp
 $C/generated/intel_keym_v1.cpp $C/generated/intel_keym_v2.cpp $C/generated/intel_acm.cpp $C/kaitai/kaitaistream.cpp"
CSRC="$C/bstrlib/bstrlib.c $C/brotli/common/constants.c $C/brotli/common/context.c $C/brotli/common/dictionary.c
 $C/brotli/common/platform.c $C/brotli/common/shared_dictionary.c $C/brotli/common/transform.c
 $C/brotli/dec/bit_reader.c $C/brotli/dec/decode.c $C/brotli/dec/huffman.c $C/brotli/dec/prefix.c
 $C/brotli/dec/state.c $C/brotli/dec/static_init.c
 $C/LZMA/LzmaDecompress.c $C/LZMA/SDK/C/Bra.c $C/LZMA/SDK/C/Bra86.c $C/LZMA/SDK/C/CpuArch.c $C/LZMA/SDK/C/LzmaDec.c
 $C/Tiano/EfiTianoDecompress.c $C/digest/sha1.c $C/digest/sha256.c $C/digest/sha512.c $C/digest/sm3.c
 $C/zlib/adler32.c $C/zlib/compress.c $C/zlib/crc32.c $C/zlib/deflate.c $C/zlib/gzclose.c $C/zlib/gzlib.c
 $C/zlib/gzread.c $C/zlib/gzwrite.c $C/zlib/inflate.c $C/zlib/infback.c $C/zlib/inftrees.c $C/zlib/inffast.c
 $C/zlib/trees.c $C/zlib/uncompr.c $C/zlib/zutil.c"
DEFS="-DU_ENABLE_NVRAM_PARSING_SUPPORT -DU_ENABLE_ME_PARSING_SUPPORT -DU_ENABLE_FIT_PARSING_SUPPORT -DU_ENABLE_GUID_DATABASE_SUPPORT"
mkdir -p wasm/build/obj; OBJS=""
for f in $CSRC; do o=wasm/build/obj/$(echo $f | tr '/' '_').o; emcc -O2 $DEFS -c $f -o $o; OBJS="$OBJS $o"; done
for f in $SRC; do o=wasm/build/obj/$(echo $f | tr '/' '_').o; em++ -std=c++11 -O2 -fexceptions $DEFS -c $f -o $o; OBJS="$OBJS $o"; done
em++ -O2 -fexceptions $OBJS -o wasm/build/uefitool.js \
  -sMODULARIZE=1 -sEXPORT_NAME=UEFIToolModule -sALLOW_MEMORY_GROWTH=1 -sINITIAL_MEMORY=67108864 -sMAXIMUM_MEMORY=2147483648 \
  -sEXPORTED_FUNCTIONS=_malloc,_free,_ut_alloc,_ut_free,_ut_parse,_ut_node_count,_ut_tree_json,_ut_info,_ut_messages_json,_ut_fit_json,_ut_security,_ut_data,_ut_data_ptr,_ut_close \
  -sEXPORTED_RUNTIME_METHODS=UTF8ToString,HEAPU8 -sENVIRONMENT=web,node -sFILESYSTEM=0 -sSINGLE_FILE=1 --no-entry
ls -la wasm/build/uefitool.*
