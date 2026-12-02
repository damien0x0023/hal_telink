/*
 * Copyright (c) 2026 Telink Semiconductor
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* 由 sign_verify_optimize.c 提供（移植进来的并行驱动） */
extern unsigned int sign_verify_parallel(unsigned int data_adr, unsigned int data_size,
                                         unsigned char *pub_key, unsigned char *sign,
                                         unsigned char *ref_bin_hash);
extern unsigned char g_computed_bin_hash[32];

/*
 * MCUBOOT 与硬件之间的并行接口。
 * pub_key: raw 64B (x||y)，sign: raw 64B (r||s)，ref_hash: 32B。
 * 返回 0 表示签名有效且重算 hash == 参考 hash。
 */
int telink_tlx_sha_ecdsa_verify_parallel(uint32_t img_addr, uint32_t img_size,
                                         const uint8_t *pub_key, const uint8_t *sig,
                                         const uint8_t *ref_hash)
{
	return (int)sign_verify_parallel(img_addr, img_size,
					 (unsigned char *)pub_key,
					 (unsigned char *)sig,
					 (unsigned char *)ref_hash);
}

/* 回填 MCUBOOT 的 out_hash（驱动算出的真实镜像 hash） */
int telink_tlx_get_computed_hash(uint8_t *out, size_t out_len)
{
	if (out == NULL || out_len < sizeof(g_computed_bin_hash)) {
		return -1;
	}
	memcpy(out, g_computed_bin_hash, sizeof(g_computed_bin_hash));
	return 0;
}