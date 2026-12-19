#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
const char *inspectBytes(const uint8_t *, size_t);
#ifdef __cplusplus
}
#endif
#ifdef __cplusplus
extern "C"
#endif
int unpackEntry(const uint8_t *, unsigned, uint8_t *, unsigned, unsigned, unsigned);
#include "../native/include/dylib_studio_core.h"
#ifdef __cplusplus
extern "C" {
#endif
unsigned studioCRC(const uint8_t *,unsigned);
int studioDeflate(const uint8_t *,unsigned,uint8_t *,unsigned);
#ifdef __cplusplus
}
#endif
#ifdef __cplusplus
extern "C"
#endif
int studioExpand(const uint8_t *,unsigned,uint8_t *,unsigned,unsigned *);
#ifdef __cplusplus
extern "C"
#endif
unsigned studioLiefLogOpens(void);

#ifdef __cplusplus
extern "C"
#endif
unsigned studioLoopText(const uint8_t *code, size_t size, uint64_t codeVA,
                        size_t *cursor, const uint8_t *pool, size_t count,
                        uint64_t poolVA, size_t *offset, uint8_t *out, unsigned capacity, uint32_t *recipe);
#ifdef __cplusplus
extern "C"
#endif
int studioEncodeLabel(uint32_t recipe, const uint8_t *text, size_t size, uint8_t *dst, size_t capacity);
#ifdef __cplusplus
extern "C"
#endif
int studioAboutLayout(uint8_t *code, size_t size, int hide);
