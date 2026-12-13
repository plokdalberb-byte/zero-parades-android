#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <malloc.h>
#ifdef _MSC_VER
#define malloc_usable_size _msize
#endif
#include "vendor/crn_decomp.h"

extern "C" int zp_unpack(const void* src, uint32_t len, void* dst, uint32_t size) {
    crnd::crn_file_info info;
    if (!crnd::crnd_validate_file(src, len, &info)) return 0;
    auto ctx = crnd::crnd_unpack_begin(src, len);
    if (!ctx) return 0;
    bool ok = crnd::crnd_unpack_level(ctx, &dst, size, size / 34, 0);
    crnd::crnd_unpack_end(ctx);
    return ok ? 1 : 0;
}
