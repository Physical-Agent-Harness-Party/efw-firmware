global-incdirs-y += .
srcs-y += entry.c anchor.c boot.c authorize.c uds.c core.c dice.c mbedtls_ops.c utils.c clear_memory.c
cflags-core.c-y += -DMBEDTLS_ALLOW_PRIVATE_ACCESS
cflags-mbedtls_ops.c-y += -DMBEDTLS_ALLOW_PRIVATE_ACCESS
