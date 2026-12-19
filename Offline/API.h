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
