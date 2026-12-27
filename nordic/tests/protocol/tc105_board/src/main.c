/* TC-105 on the nRF5340 board.
 *
 * The same case as the ztest test_tc105_late_battery_changes of
 * tests/protocol/src/main.c and the vector "TC-105" of ntl_vectors.c: this
 * image has TC-105 only, because the large image of tests/protocol does not
 * fit the 448 kB of RAM of the nRF5340 application core.
 *
 * Build and run:
 *   west build -b nrf5340dk/nrf5340/cpuapp nordic/tests/protocol/tc105_board
 *   west flash
 *   (or: west twister -p nrf5340dk/nrf5340/cpuapp -T nordic/tests/protocol \
 *        -s ntl.protocol.tc105 --device-testing --device-serial /dev/ttyACM0)
 */
#include <zephyr/ztest.h>
#include "ntl/ntl_bytes.h"
#include "ntl/ntl_crypto.h"

extern const char *tc105_run(void);

/* The platform's random generator (REQ-C-12), as in tests/protocol/src/main.c:
 * a fixed sequence is enough for TC-105 (no value it draws is checked). */
static uint32_t rand_state;

int ntl_random(uint8_t *out, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		rand_state++;
		out[i] = (uint8_t)((rand_state & 0x3Fu) + 1u);
	}
	return 0;
}

static void ntl_before(void *fixture)
{
	(void)fixture;
	zassert_equal(ntl_crypto_init(), NTL_OK, "psa_crypto_init");
}

ZTEST(ntl_protocol, test_tc105_late_battery_changes)
{
	const char *why = tc105_run();

	zassert_true(why == NULL, "TC-105: %s", why != NULL ? why : "");
}

ZTEST_SUITE(ntl_protocol, NULL, NULL, ntl_before, NULL, NULL);
