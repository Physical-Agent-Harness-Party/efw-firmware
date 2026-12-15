#include "identity.h"
#define TA_UUID EFW_IDENTITY_UUID
#define TA_FLAGS (TA_FLAG_USER_MODE | TA_FLAG_EXEC_DDR)
#define TA_STACK_SIZE (64 * 1024)
#define TA_DATA_SIZE (512 * 1024)
