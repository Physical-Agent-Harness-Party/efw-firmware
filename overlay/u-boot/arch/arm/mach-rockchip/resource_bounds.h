/* SPDX-License-Identifier: GPL-2.0+ */
#ifndef ROCKCHIP_RESOURCE_BOUNDS_H
#define ROCKCHIP_RESOURCE_BOUNDS_H

/* Resource images use 512-byte units regardless of the backing device. */
#define RESOURCE_BLOCK_SIZE	512

static inline int resource_table_fits(size_t size, size_t start, size_t stride,
				      size_t count, size_t entry_size)
{
	return stride >= entry_size && start <= size &&
	       count <= (size - start) / stride;
}

static inline int resource_span_fits(size_t size, size_t block, size_t len)
{
	return block <= size / RESOURCE_BLOCK_SIZE &&
	       len <= size - block * RESOURCE_BLOCK_SIZE;
}

#endif
