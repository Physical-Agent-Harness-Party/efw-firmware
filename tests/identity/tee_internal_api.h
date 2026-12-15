/* Host-only test double for entry.c. */
#include <stdint.h>
#include <stdlib.h>
#define TEE_SUCCESS 0
#define TEE_ERROR_ACCESS_DENIED 0xffff0001U
#define TEE_ERROR_BAD_PARAMETERS 0xffff0006U
#define TEE_ERROR_NOT_SUPPORTED 0xffff000aU
#define TEE_ERROR_OUT_OF_MEMORY 0xffff000cU
#define TEE_ERROR_SHORT_BUFFER 0xffff0010U
#define TEE_PARAM_TYPE_NONE 0
#define TEE_PARAM_TYPE_VALUE_INPUT 1
#define TEE_PARAM_TYPE_MEMREF_INPUT 5
#define TEE_PARAM_TYPE_MEMREF_OUTPUT 6
#define TEE_PARAM_TYPES(a,b,c,d) ((a) | ((b)<<4) | ((c)<<8) | ((d)<<12))
typedef uint32_t TEE_Result;
typedef union {
    struct {uint32_t a, b;} value;
    struct {void *buffer; size_t size;} memref;
} TEE_Param;
#define TEE_Malloc(n, hint) malloc(n)
#define TEE_Free(p) free(p)
#define TEE_GenerateRandom(p,n) abort()
