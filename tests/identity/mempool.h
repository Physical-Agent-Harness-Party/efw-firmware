/* Host equivalent of OP-TEE's NULL-pool allocator. */
#include <stdlib.h>
static inline void *mempool_alloc(void *pool, size_t n) { return malloc(n); }
static inline void *mempool_calloc(void *pool, size_t n, size_t s) { return calloc(n, s); }
static inline void mempool_free(void *pool, void *ptr) { free(ptr); }
