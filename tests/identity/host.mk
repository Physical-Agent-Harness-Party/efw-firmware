mbed := os/lib/libmbedtls
sm := host
include $(mbed)/sub.mk
sources := $(SRCS_CRYPTO) $(SRCS_X509)
objects := $(sources:.c=.o)
CFLAGS := -std=c11 -O2 -fPIC -fvisibility=hidden -I$(mbed)/include -I$(mbed)/mbedtls/include -DMBEDTLS_CONFIG_FILE='"host_config.h"' -Iidentity -I/src/tests/identity -I/src/dice/pkcs11
identity/%.o: CFLAGS += -DMBEDTLS_ALLOW_PRIVATE_ACCESS
all: mbed.a upstream.a identity/core.o
%.o: $(mbed)/mbedtls/library/%.c
	$(CC) $(CFLAGS) -c $< -o $@
mbed.a: $(objects)
	$(AR) rcs $@ $^
upstream.a: identity/dice.o identity/mbedtls_ops.o identity/clear_memory.o identity/utils.o
	$(AR) rcs $@ $^
test := /src/tests/identity
p11 := /src/dice/pkcs11
common := identity/anchor.o identity/boot.o identity/uds.o pta.o identity/core.o upstream.a mbed.a
lab.o: identity/authorize.c
	$(CC) $(CFLAGS) -DEFW_LAB_IDENTITY -c $< -o $@
host := host.o lab.o $(common)
all: vectors deny evidence core.so core-certs
pta.o: $(test)/pta.c
	$(CC) $(CFLAGS) -c $< -o $@
host.o: $(test)/host.c
	$(CC) $(CFLAGS) -c $< -o $@
vectors: $(test)/vectors.cc $(host)
	$(CXX) $(filter-out -std=c11,$(CFLAGS)) $^ -o $@
deny: $(test)/deny.c identity/authorize.c $(common)
	$(CC) $(CFLAGS) $^ -o $@
evidence: $(test)/host.c lab.o $(common)
	$(CC) $(CFLAGS) -DHOST_TOOL $^ -o $@
core.so: $(p11)/module.c $(test)/dispatch.c $(host)
	$(CC) $(CFLAGS) -I. -Ioptee_client-4.0.0/libckteec/include -shared -pthread -Wl,-z,defs $^ -o $@
core-certs: $(p11)/certs.c $(test)/dispatch.c $(host)
	$(CC) $(CFLAGS) $^ -o $@
