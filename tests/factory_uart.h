/* Memory-only mock UART, timer and SHA256 for the actual factory callback. */
#include <openssl/sha.h>
#define IMSG(...) ((void)0)
#define EMSG(...) ((void)0)
#define boot_final(fn)
#define FACTORY_ID "test-only"
#define TEE_ALG_SHA256 1
#define consttime_memcmp memcmp
#define serial8250_uart_init(u, a, b, c) ((u)->chip.ops = &ops)
static uint8_t factory_pin[32], stream[65];
static unsigned int cursor, available, ticks;
static bool pending;
struct serial_chip;
struct mock_ops {
    bool (*have_rx_data)(struct serial_chip *);
    int (*getchar)(struct serial_chip *);
};
struct serial_chip { struct mock_ops *ops; };
struct serial8250_uart_data { struct serial_chip chip; };
static bool ready(struct serial_chip *p)
{
    return pending || (ticks && cursor < available);
}
static int consume(struct serial_chip *p)
{
    assert(cursor < available);
    return stream[cursor++];
}
static struct mock_ops ops = {ready, consume};
static uint64_t timeout_init_us(unsigned us)
{
    assert(us == 12000000);
    ticks = 1;
    return 128;
}
static bool timeout_elapsed(uint64_t deadline)
{
    return ++ticks >= deadline;
}
static int tee_hash_createdigest(int alg, uint8_t *msg, size_t len, uint8_t *out, size_t size)
{
    assert(alg == 1 && len == 64 && size == 32);
    return SHA256(msg, len, out) == NULL;
}
