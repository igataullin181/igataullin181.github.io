/* uefitool_wasm.cpp

   WebAssembly front for the UEFITool engine (common/). Not part of upstream UEFITool.
   Exposes a tiny C API that returns the parsed tree, parser messages, FIT table and security
   info as JSON, and raw item bytes by node id. Licensed under the same BSD-2-Clause terms.
*/

#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#include <emscripten.h>

#include "../common/basetypes.h"
#include "../common/ffsparser.h"
#include "../common/treemodel.h"
#include "../common/ustring.h"
#include "../common/ubytearray.h"

namespace {

TreeModel* gModel = nullptr;
FfsParser* gParser = nullptr;
std::vector<UModelIndex> gNodes;                // node id -> index
std::vector<int> gParent;                       // node id -> parent node id (-1 for root level)
std::map<uint64_t, int> gIdOf;                  // internal id of index -> node id
std::string gJson;                              // last JSON result (kept alive for JS to read)
UByteArray gData;                               // last item data (kept alive for JS to read)

void jsonStr(std::string& out, const char* s, size_t n) {
    out += '"';
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) { char b[8]; snprintf(b, sizeof(b), "\\u%04x", c); out += b; }
            else out += (char)c;
        }
    }
    out += '"';
}

void jsonU(std::string& out, const UString& s) {
    const char* p = (const char*)s;
    jsonStr(out, p ? p : "", p ? strlen(p) : 0);
}

void collect(const UModelIndex& parent, int parentId) {
    int rows = gModel->rowCount(parent);
    for (int r = 0; r < rows; r++) {
        UModelIndex idx = gModel->index(r, 0, parent);
        if (!idx.isValid()) continue;
        int id = (int)gNodes.size();
        gNodes.push_back(idx);
        gParent.push_back(parentId);
        gIdOf[idx.internalId()] = id;
        collect(idx, id);
    }
}

int idOf(const UModelIndex& idx) {
    if (!idx.isValid()) return -1;
    auto it = gIdOf.find(idx.internalId());
    return it == gIdOf.end() ? -1 : it->second;
}

void reset() {
    delete gParser; gParser = nullptr;
    delete gModel; gModel = nullptr;
    gNodes.clear(); gParent.clear(); gIdOf.clear();
    gJson.clear(); gData.clear();
}

} // namespace

extern "C" {

// Allocate an input buffer inside the module so JS can copy the image into it
EMSCRIPTEN_KEEPALIVE uint8_t* ut_alloc(uint32_t size) { return (uint8_t*)malloc(size ? size : 1); }
EMSCRIPTEN_KEEPALIVE void ut_free(uint8_t* p) { free(p); }

// Parse an image, returns the UEFITool status code (0 = success)
EMSCRIPTEN_KEEPALIVE int ut_parse(const uint8_t* data, uint32_t size) {
    reset();
    gModel = new TreeModel();
    gParser = new FfsParser(gModel);
    UByteArray buffer((const char*)data, (int32_t)size);
    USTATUS status = U_SUCCESS;
    try {
        status = gParser->parse(buffer);
    }
    catch (...) {
        status = U_NOT_IMPLEMENTED;
    }
    if (status == U_SUCCESS)
        collect(UModelIndex(), -1);
    return (int)status;
}

EMSCRIPTEN_KEEPALIVE int ut_node_count() { return (int)gNodes.size(); }

// Whole tree as a JSON array in pre-order: [{i,p,n,a,t,s,x,ty,sty,off,base,hs,bs,ts,m,c,f}]
EMSCRIPTEN_KEEPALIVE const char* ut_tree_json() {
    gJson.clear();
    gJson.reserve(gNodes.size() * 200 + 16);
    gJson += '[';
    for (size_t i = 0; i < gNodes.size(); i++) {
        const UModelIndex& idx = gNodes[i];
        UModelIndex c1 = gModel->index(idx.row(), 1, idx.parent());
        UModelIndex c2 = gModel->index(idx.row(), 2, idx.parent());
        UModelIndex c3 = gModel->index(idx.row(), 3, idx.parent());
        UModelIndex c4 = gModel->index(idx.row(), 4, idx.parent());
        if (i) gJson += ',';
        char b[256];
        snprintf(b, sizeof(b), "{\"i\":%zu,\"p\":%d,\"ty\":%u,\"sty\":%u,\"off\":%u,\"base\":%u,\"hs\":%u,\"bs\":%u,\"ts\":%u,\"m\":%u,\"c\":%d,\"f\":%d,\"fs\":%u,\"n\":",
            i, gParent[i], (unsigned)gModel->type(idx), (unsigned)gModel->subtype(idx), (unsigned)gModel->offset(idx),
            (unsigned)gModel->base(idx), (unsigned)gModel->headerSize(idx), (unsigned)gModel->bodySize(idx),
            (unsigned)gModel->tailSize(idx), (unsigned)gModel->marking(idx), gModel->compressed(idx) ? 1 : 0,
            gModel->fixed(idx) ? 1 : 0, (unsigned)gModel->fullSize(idx));
        gJson += b;
        jsonU(gJson, gModel->data(idx, 0));
        gJson += ",\"a\":"; jsonU(gJson, gModel->data(c1, 0));
        gJson += ",\"t\":"; jsonU(gJson, gModel->data(c2, 0));
        gJson += ",\"s\":"; jsonU(gJson, gModel->data(c3, 0));
        gJson += ",\"x\":"; jsonU(gJson, gModel->data(c4, 0));
        gJson += '}';
    }
    gJson += ']';
    return gJson.c_str();
}

// Information text of one node (the "Information" tab)
EMSCRIPTEN_KEEPALIVE const char* ut_info(int id) {
    gJson.clear();
    if (id >= 0 && id < (int)gNodes.size()) {
        UString s = gModel->info(gNodes[id]);
        const char* p = (const char*)s;
        gJson.assign(p ? p : "");
    }
    return gJson.c_str();
}

// Parser messages: [{t,n}] where n is the node id or -1
EMSCRIPTEN_KEEPALIVE const char* ut_messages_json() {
    gJson.clear();
    gJson += '[';
    if (gParser) {
        auto msgs = gParser->getMessages();
        for (size_t i = 0; i < msgs.size(); i++) {
            if (i) gJson += ',';
            gJson += "{\"t\":"; jsonU(gJson, msgs[i].first);
            char b[32]; snprintf(b, sizeof(b), ",\"n\":%d}", idOf(msgs[i].second));
            gJson += b;
        }
    }
    gJson += ']';
    return gJson.c_str();
}

// FIT table: [{r:[col,...],n}]
EMSCRIPTEN_KEEPALIVE const char* ut_fit_json() {
    gJson.clear();
    gJson += '[';
    if (gParser) {
        auto fit = gParser->getFitTable();
        for (size_t i = 0; i < fit.size(); i++) {
            if (i) gJson += ',';
            gJson += "{\"r\":[";
            for (size_t k = 0; k < fit[i].first.size(); k++) {
                if (k) gJson += ',';
                jsonU(gJson, fit[i].first[k]);
            }
            char b[32]; snprintf(b, sizeof(b), "],\"n\":%d}", idOf(fit[i].second));
            gJson += b;
        }
    }
    gJson += ']';
    return gJson.c_str();
}

EMSCRIPTEN_KEEPALIVE const char* ut_security() {
    gJson.clear();
    if (gParser) {
        UString s = gParser->getSecurityInfo();
        const char* p = (const char*)s;
        gJson.assign(p ? p : "");
    }
    return gJson.c_str();
}

// Item bytes. kind: 0 header, 1 body, 2 tail, 3 full, 4 uncompressed body (if any)
// Returns the length, the pointer is read with ut_data_ptr()
EMSCRIPTEN_KEEPALIVE int ut_data(int id, int kind) {
    gData.clear();
    if (id < 0 || id >= (int)gNodes.size()) return -1;
    const UModelIndex& idx = gNodes[id];
    switch (kind) {
    case 0: gData = gModel->header(idx); break;
    case 1: gData = gModel->body(idx); break;
    case 2: gData = gModel->tail(idx); break;
    case 3: gData = gModel->full(idx); break;
    case 4: gData = gModel->uncompressedData(idx); break;
    default: return -1;
    }
    return (int)gData.size();
}
EMSCRIPTEN_KEEPALIVE const uint8_t* ut_data_ptr() { return (const uint8_t*)gData.constData(); }

EMSCRIPTEN_KEEPALIVE void ut_close() { reset(); }

} // extern "C"
