#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include "resource_bounds.h"

int main(void)
{
	unsigned char image[4096] = { 0 };
	const size_t stride = 2 * RESOURCE_BLOCK_SIZE;
	const size_t table = RESOURCE_BLOCK_SIZE;
	const size_t file = 5;
	unsigned char *second_entry = image + table + stride;
	unsigned char *second_block = image + (file + 1) * RESOURCE_BLOCK_SIZE;

	/* Non-default entry stride; nonzero block offset into a RAM file. */
	*second_entry = 0xee;
	*second_block = 0xa5;
	assert(resource_table_fits(sizeof(image), table, stride, 2, 268));
	assert(image[1536] == 0xee);
	assert(resource_span_fits(sizeof(image), file, 513));
	assert(resource_span_fits(513, 1, 1));
	assert(image[file * RESOURCE_BLOCK_SIZE + RESOURCE_BLOCK_SIZE] == 0xa5);

	assert(!resource_table_fits(sizeof(image), table, 0, 2, 268));
	assert(!resource_table_fits(2559, table, stride, 2, 268));
	assert(!resource_table_fits(sizeof(image), table, stride, SIZE_MAX, 268));
	assert(!resource_span_fits(sizeof(image), 8, 1));
	assert(!resource_span_fits(sizeof(image), SIZE_MAX, 1));
	assert(!resource_span_fits(513, 1, 2));
	assert(!resource_span_fits(513, 2, 0));
	puts("PASS: 512-byte RAM units, non-default table stride, nonzero file offset, and bounds");
	return 0;
}
