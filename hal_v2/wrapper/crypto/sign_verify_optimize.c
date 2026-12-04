/********************************************************************************************************
 * @file    sign_verify_optimize.c
 *
 * @brief   This is the header file for secure boot
 *
 * @author
 * @date    2025
 *
 * @par     Copyright (c) 2025, Telink Semiconductor (Shanghai) Co., Ltd.
 *          All rights reserved.
 *
 *          The information contained herein is confidential property of Telink
 *          Semiconductor (Shanghai) Co., Ltd. and is available under the terms
 *          of Commercial License Agreement between Telink Semiconductor (Shanghai)
 *          Co., Ltd. and the licensee or the terms described here-in. This heading
 *          MUST NOT be removed from this file.
 *
 *          Licensee shall not delete, modify or alter (or permit any third party to delete, modify, or
 *          alter) any information contained herein in whole or in part except as expressly authorized
 *          by Telink semiconductor (shanghai) Co., Ltd. Otherwise, licensee shall be solely responsible
 *          for any claim to the extent arising out of or relating to such deletion(s), modification(s)
 *          or alteration(s).
 *
 *          Licensees are granted free, non-transferable use of the information in this
 *          file under Mutual Non-Disclosure Agreement. NO WARRANTY of ANY KIND is provided.
 *
 *******************************************************************************************************/
// #include "sign_verify_optimize.h"
#include "lib/include/hash/hash.h"
#include "lib/include/pke/pke.h"

#include "lib/include/ske/ske.h"
#include "driver.h"
#include <zephyr/irq.h>
#include <zephyr/sys/printk.h>      /* 调试打印 */

/* MCUboot 的 32K watchdog 在 1.9 MB Matter+Zigbee 镜像上会在并行验签期间超时；
 * 主循环里周期喂狗，避免验签被复位打断。 */
extern void wd_32k_feed(void);


unsigned int mspi_reg_data_lane = FLASH_DREAD_CMD;//single lane
//dma 方式
dma_config_t flash_sram_dma_reg_config = {
	.dst_req_sel   = 0,//tx req
	.src_req_sel 	= DMA_REG_MSPI_RX,
	.dst_addr_ctrl  = DMA_ADDR_INCREMENT,
	.src_addr_ctrl  = DMA_ADDR_FIX,
	.dstmode 		= DMA_NORMAL_MODE,
	.srcmode 		= DMA_HANDSHAKE_MODE,
	.dstwidth		= DMA_CTR_WORD_WIDTH,//must word
	.srcwidth 		= DMA_CTR_WORD_WIDTH,////must word
	.src_burst_size = 0,
	.read_num_en 	= 0,
	.priority 		= 0,
	.write_num_en	= 0,
	.auto_en 		= 0,//must 0
};


_attribute_ram_code_sec_noinline_ static void mspi_reg_read_dma_ram(dma_chn_e chn,unsigned int cmd,unsigned long addr, unsigned long len, unsigned char *buf){
//没有加保护信息

	reg_mspi_rxfifo_thres = (reg_mspi_rxfifo_thres &~(FLD_MSPI_RXFIFO_THRES)) | 0x04;

	reg_mspi_ctrl = (unsigned short)cmd;
	mspi_set_reg_ctrl0((cmd >> 16) & 0xff);

	BM_SET(reg_mspi_ctrl0, FLD_SPI_RX_DMA_EN);

	mspi_rx_cnt(len);

	mspi_set_address(addr);

   dma_set_address(chn, reg_mspi_wr_rd_data_adr, (unsigned int)buf);

   dma_set_size(chn, len, DMA_WORD_WIDTH);

   dma_chn_en(chn);


   mspi_set_cmd((cmd >> 24) & 0xff);

//	while(reg_dma_ctr0(chn) & BIT(0));
//  BM_CLR(reg_mspi_ctrl0, FLD_SPI_RX_DMA_EN);

}
unsigned char g_hash_data[2][4096];
volatile unsigned char g_hash_data_cnt=2;
volatile unsigned char g_last_buff=0;
volatile unsigned char g_active_buff=0;
/* =====================================================================
 *  并行流水线：DMA读flash / HASH计算 / ECDSA验证 三任务同步进行
 *
 *  原理：
 *    ecdsa_verify 只有在取 e = truncate(E) 时才需要 bin_hash。
 *    若外部已经"拿到 bin hash"（ref_bin_hash），则整个 ecdsa_verify 的
 *    PKE 硬件计算（s^-1、u1、u2、公钥点校验、u1*G、u2*Q、点加、x1 mod n）
 *    都可以提前启动，与"读 flash + 计算 bin hash"并行。
 *
 *    实现：把 ecdsa_verify / hash_update / hash_final 内部
 *    "启动硬件 + while(等完成)" 的阻塞写法，拆成 "kick(启动) + poll(轮询)" 两步；
 *    主循环里 DMA、HASH、PKE 三个状态机轮流推进，
 *    三个硬件各自并行，CPU 只负责喂数据/查结果。
 *    依赖的寄存器宏在 pke.h / hash_basic.h（driver.h 已包含）。
 * ===================================================================== */

/* 计算出的 bin hash 与参考 bin hash 不一致 */
#define ECDSA_HASH_MISMATCH (ECDSA_VERIFY_FAILED + 1u)

/* SDK rPKE_A/B are real Flash functions in this build. Calculate the
 * same addresses locally; every helper used with XIP off must stay in RAM. */
_attribute_ram_code_sec_noinline_ static unsigned int *parallel_pke_a(unsigned int index, unsigned int step)
{
    return (unsigned int *)(PKE_BASE_ADDR + 0x0400u + index * step);
}
_attribute_ram_code_sec_noinline_ static unsigned int *parallel_pke_b(unsigned int index, unsigned int step)
{
    return (unsigned int *)(PKE_BASE_ADDR + 0x1000u + index * step);
}
_attribute_ram_code_sec_noinline_ static unsigned int parallel_is_zero(const unsigned int *value, unsigned int words)
{
    unsigned int i;
    for (i = 0u; i < words; ++i) {
        if (value[i] != 0u) return 0u;
    }
    return 1u;
}
_attribute_ram_code_sec_noinline_ static unsigned int parallel_integer_check(
    const unsigned int *value, const unsigned int *order, unsigned int words,
    unsigned int ret_zero, unsigned int ret_big, unsigned int ret_success)
{
    if (parallel_is_zero(value, words)) return ret_zero;
    if (uint32_BigNumCmp(value, words, order, words) >= 0) return ret_big;
    return ret_success;
}
_attribute_ram_code_sec_noinline_ static void parallel_subtract_words(
    const unsigned int *a, const unsigned int *b, unsigned int *out, unsigned int words)
{
    unsigned int i, borrow = 0u;
    for (i = 0u; i < words; ++i) {
        unsigned int ai = a[i], bi = b[i];
        unsigned int next_borrow = (ai < bi) || ((borrow != 0u) && (ai == bi));
        out[i] = ai - bi - borrow;
        borrow = next_borrow;
    }
}

/* ============================ 重要设计前提（勿删） ============================
 * 1) PKE 与 DMA/HASH 三路并行是"可用但非硬件保证"的方案。
 *    实测：PKE 的 START 若与 DMA 的 4KB 突发重叠，会返回假的 PKE_NO_MODINV(2)。
 *    这不是时间不足，而是总线仲裁的相位问题——在 kick 前插入纯 CPU 延时
 *    （甚至纳秒级空函数）即可错开；而插入任何"总线访问"（如读 stimer）反而会复现。
 * 2) 因此本文件用三层保险，任意一层都不要为了"干净"删掉：
 *      a. pke_op_kick() 前的纯 CPU 空转（PKE_KICK_HOLDOFF_LOOPS）；
 *      b. 失败后"排空 DMA 再重跑一次"的重试（sign_verify_parallel 尾部）；
 *      c. MCUboot 侧 image_validate.c 的软件验签兜底（防变砖）。
 * 3) 以下变更会改变 DMA 突发相位或循环节奏，必须重新做"多次上电 + 高低温 +
 *    换 flash 型号/批次"的验证，并重新确认 g_ecdsa_steps 与 ECDSA_STEP_GUARD 的余量：
 *      - 修改 PKE_KICK_HOLDOFF_LOOPS（尤其改成 0）；
 *      - 改变 flash 型号/批次、MSPI 时钟或四线模式；
 *      - 改变 CCLK（24/48/96MHz）或编译优化等级；
 *      - 镜像大小变化（直接影响每轮循环耗时，从而影响 steps 计数）。
 * ============================================================================ */

/* PKE kick 前的纯 CPU 空转次数：96MHz/-Os 下约 3~4us。
 * 不能用 delay_us()/k_busy_wait()——它们会读 32K stimer，
 * 那正好是把 START 拉回与 DMA 突发冲突相位的操作。 */
#define PKE_KICK_HOLDOFF_LOOPS   100u

/* ECDSA 状态机推进次数上限（防死等）。
 * 1MB 镜像实测 steps=23492，且多次上电恒定。
 * 不能按实测值贴近设置：steps 数的是"主循环迭代次数"，镜像变小/循环变快时，
 * 同样一次验签会被切成更多次迭代，steps 会显著变大。
 * 取 400000 是为小镜像、高低温等场景留足余量。 */
#define ECDSA_STEP_GUARD         400000u

/* 临时调试：验签结束后打一行结果。
 * 1=开启，0=关闭。一行约 75 字符 ≈ 6.5ms @115200，正式测时间时请置 0。 */
#define PV_DEBUG_PRINT   0

/* ---------------- PKE 非阻塞原语（等价 pke.c 的 start/clear/wait，但不等待） ---------------- */
_attribute_ram_code_sec_noinline_ static void pke_op_kick(unsigned int micro_code)
{
    /* 纯 CPU 空转，不产生任何总线访问：把 PKE 的 START 与 DMA 的 4KB 突发错开。
     * 对应复盘文档里"空 noinline 函数也能通过"的现象，但这里是确定性的。 */
    for (volatile unsigned int i = 0u; i < PKE_KICK_HOLDOFF_LOOPS; i++) {
        __asm__ volatile("nop");
    }

    rPKE_MC_PTR   = micro_code;     /* 写微码 */
    rPKE_RISR    &= ~1u;            /* 清完成标志(write 0 to clear)，等价 pke_clear_interrupt */
    rPKE_CTRL    |= PKE_START_CALC; /* 启动 */
}
_attribute_ram_code_sec_noinline_ static unsigned int pke_op_done(void)
{
    return (rPKE_RISR & 1u) ? 1u : 0u;  /* 等价 pke_wait_till_done 的轮询条件 */
}
_attribute_ram_code_sec_noinline_ static unsigned int pke_op_result(void)
{
    return rPKE_RT_CODE & 0x07u;        /* 等价 pke_check_rt_code */
}

/* 非阻塞版 eccp_pointMul：装载操作数并启动硬件，不等待、不读结果（与 lib pke.c 一致） */
_attribute_ram_code_sec_noinline_ static void ecdsa_point_mul_kick(eccp_curve_t *curve, unsigned int *k, const unsigned int *Px, const unsigned int *Py)
{
    unsigned int step_bytes, step_words;
    unsigned int pWordLen = get_word_len(curve->eccp_p_bitLen);
    unsigned int nWordLen = get_word_len(curve->eccp_n_bitLen);

    /* PKE_LP 下为纯寄存器装载，非阻塞 */
    pke_set_modulus_and_pre_monts(curve->eccp_p, curve->eccp_p_h, curve->eccp_p_n0, get_max_len(curve->eccp_p_bitLen, curve->eccp_n_bitLen));

    step_bytes = pke_get_operand_bytes();
    step_words = step_bytes >> 2;

    pke_load_operand((unsigned int *)(parallel_pke_b(0u, step_bytes)), Px, pWordLen);            /* B0 Px */
    pke_load_operand((unsigned int *)(parallel_pke_b(1u, step_bytes)), Py, pWordLen);            /* B1 Py */
    pke_load_operand((unsigned int *)(parallel_pke_a(5u, step_bytes)), curve->eccp_a, pWordLen); /* A5 a  */
    pke_load_operand((unsigned int *)(parallel_pke_a(4u, step_bytes)), k, nWordLen);             /* A4 k  */
    if (step_words > pWordLen) {
        uint32_clear((unsigned int *)(parallel_pke_b(0u, step_bytes)) + pWordLen, step_words - pWordLen);
        uint32_clear((unsigned int *)(parallel_pke_b(1u, step_bytes)) + pWordLen, step_words - pWordLen);
        uint32_clear((unsigned int *)(parallel_pke_a(5u, step_bytes)) + pWordLen, step_words - pWordLen);
    }
    if (step_words > nWordLen) {
        uint32_clear((unsigned int *)(parallel_pke_a(4u, step_bytes)) + nWordLen, step_words - nWordLen);
    }

    pke_set_exe_cfg(PKE_EXE_ECCP_POINT_MUL);
    pke_op_kick(MICROCODE_PMUL);
}

/* 非阻塞版 eccp_pointAdd：装载操作数并启动硬件 */
_attribute_ram_code_sec_noinline_ static void ecdsa_point_add_kick(eccp_curve_t *curve, unsigned int *P1x, unsigned int *P1y,
                                 unsigned int *P2x, unsigned int *P2y)
{
    unsigned int step_bytes, step_words;
    unsigned int pWordLen = get_word_len(curve->eccp_p_bitLen);

    pke_set_modulus_and_pre_monts(curve->eccp_p, curve->eccp_p_h, curve->eccp_p_n0, get_max_len(curve->eccp_p_bitLen, curve->eccp_n_bitLen));

    step_bytes = pke_get_operand_bytes();
    step_words = step_bytes >> 2;

    pke_load_operand((unsigned int *)(parallel_pke_a(0u, step_bytes)), P1x, pWordLen);           /* A0 P1x */
    pke_load_operand((unsigned int *)(parallel_pke_a(1u, step_bytes)), P1y, pWordLen);           /* A1 P1y */
    pke_load_operand((unsigned int *)(parallel_pke_b(0u, step_bytes)), P2x, pWordLen);           /* B0 P2x */
    pke_load_operand((unsigned int *)(parallel_pke_b(1u, step_bytes)), P2y, pWordLen);           /* B1 P2y */
    pke_load_operand((unsigned int *)(parallel_pke_a(5u, step_bytes)), curve->eccp_a, pWordLen); /* A5 a  */
    if (step_words > pWordLen) {
        uint32_clear((unsigned int *)(parallel_pke_a(0u, step_bytes)) + pWordLen, step_words - pWordLen);
        uint32_clear((unsigned int *)(parallel_pke_a(1u, step_bytes)) + pWordLen, step_words - pWordLen);
        uint32_clear((unsigned int *)(parallel_pke_b(0u, step_bytes)) + pWordLen, step_words - pWordLen);
        uint32_clear((unsigned int *)(parallel_pke_b(1u, step_bytes)) + pWordLen, step_words - pWordLen);
        uint32_clear((unsigned int *)(parallel_pke_a(5u, step_bytes)) + pWordLen, step_words - pWordLen);
    }

    pke_set_exe_cfg(PKE_EXE_ECCP_POINT_ADD);
    pke_op_kick(MICROCODE_PADD);
}

/* ---------------- ecdsa_verify 异步状态机 ---------------- */
#define ECDSA_A_INIT     0   /* 解析 r/s/公钥 + 范围检查（纯 CPU） */
#define ECDSA_A_SINV     1   /* 启动 s^-1 mod n */
#define ECDSA_A_SINV_W   2
#define ECDSA_A_U1       3   /* 由 E 得 e（纯 CPU），启动 u1 = e*s_inv mod n */
#define ECDSA_A_U1_W     4
#define ECDSA_A_U2       5   /* 启动 u2 = r*s_inv mod n */
#define ECDSA_A_U2_W     6
#define ECDSA_A_PVER     7   /* 启动公钥点校验 */
#define ECDSA_A_PVER_W   8
#define ECDSA_A_Q2       9   /* 启动 Q2 = u2*Q */
#define ECDSA_A_Q2_W     10
#define ECDSA_A_Q1       11  /* 启动 Q1 = u1*G */
#define ECDSA_A_Q1_W     12
#define ECDSA_A_PADD     13  /* 启动 Q = Q1 + Q2 */
#define ECDSA_A_PADD_W   14
#define ECDSA_A_MOD      15  /* x1 = Qx mod n（几乎总是纯 CPU） */
#define ECDSA_A_CMP      16  /* 比较 x1 与 r */
#define ECDSA_A_DONE     17
#define ECDSA_A_ERROR    18

typedef struct {
    unsigned char state;
    unsigned int  ret;
    eccp_curve_t *curve;
    unsigned char *E;
    unsigned int  EByteLen;
    unsigned char *pubKey;
    unsigned char *signature;
    /* 大数中间量（little-endian uint32） */
    unsigned int  r[ECCP_MAX_WORD_LEN];
    unsigned int  s[ECCP_MAX_WORD_LEN];
    unsigned int  s_inv[ECCP_MAX_WORD_LEN];
    unsigned int  u1[ECCP_MAX_WORD_LEN];
    unsigned int  u2[ECCP_MAX_WORD_LEN];
    unsigned int  Q1x[ECCP_MAX_WORD_LEN];
    unsigned int  Q1y[ECCP_MAX_WORD_LEN];
    unsigned int  Q2x[ECCP_MAX_WORD_LEN];
    unsigned int  Q2y[ECCP_MAX_WORD_LEN];
    unsigned int  e[ECCP_MAX_WORD_LEN];
    unsigned int  tmp[ECCP_MAX_WORD_LEN];
} ecdsa_async_t;

/* 推进 ecdsa_verify 状态机：CPU 步骤立即完成；PKE 步骤启动后返回，
   由主循环反复调用本函数轮询。返回 1 表示整条链完成。 */


//这里将ecdsa_verify 状态机，由while主循环反复调用本函数轮询，进行拆分，每次while的地方则通过whiel推动，在这等的期间可以做其他的事情，
//看下和hash bin如何同步进行工作的
volatile unsigned char g_ecdsa_step_debug=0;
volatile unsigned int  g_ecdsa_steps = 0u;   /* 调试：本轮 ECDSA 状态机推进次数 */
unsigned int g_parallel_n_bits_seen = 0u;
unsigned int g_parallel_p_bits_seen = 0u;
unsigned int g_parallel_bad_component = 0u; /* 1: r, 2: s */

__attribute__((optimize("no-jump-tables")))
_attribute_ram_code_sec_noinline_ static unsigned int ecdsa_async_step(ecdsa_async_t *v)
{
    unsigned int nByteLen, nWordLen, pByteLen, pWordLen;
    unsigned int step_bytes, step_words, ret;
    eccp_curve_t *curve = v->curve;

    g_parallel_n_bits_seen = curve->eccp_n_bitLen;
    g_parallel_p_bits_seen = curve->eccp_p_bitLen;
    if (g_parallel_n_bits_seen != 256u || g_parallel_p_bits_seen != 256u) {
        v->ret = ECDSA_INVALID_INPUT;
        v->state = ECDSA_A_ERROR;
        return v->ret;
    }
    nByteLen = get_byte_len(curve->eccp_n_bitLen);
    nWordLen = get_word_len(curve->eccp_n_bitLen);
    pByteLen = get_byte_len(curve->eccp_p_bitLen);
    pWordLen = get_word_len(curve->eccp_p_bitLen);

    for (;;) {
        switch (v->state) {
        case ECDSA_A_INIT:
        	  g_ecdsa_step_debug =1;
            /* 1) 校验 r ∈ [1,n-1] */
            v->r[nWordLen - 1u] = 0u;
            reverse_byte_array(v->signature, (unsigned char *)v->r, nByteLen);
            ret = parallel_integer_check(v->r, curve->eccp_n, nWordLen, ECDSA_ZERO_ALL, ECDSA_INTEGER_TOO_BIG, ECDSA_SUCCESS);
            if (ECDSA_SUCCESS != ret) { g_parallel_bad_component = 1u; v->ret = ret; v->state = ECDSA_A_ERROR; return ret; }

            /* 2) 校验 s ∈ [1,n-1] */
            v->s[nWordLen - 1u] = 0u;
            reverse_byte_array(v->signature + nByteLen, (unsigned char *)v->s, nByteLen);
            ret = parallel_integer_check(v->s, curve->eccp_n, nWordLen, ECDSA_ZERO_ALL, ECDSA_INTEGER_TOO_BIG, ECDSA_SUCCESS);
            if (ECDSA_SUCCESS != ret) { g_parallel_bad_component = 2u; v->ret = ret; v->state = ECDSA_A_ERROR; return ret; }

            /* 3) 解析公钥坐标（暂存 Q2x/Q2y，稍后点乘时直接用作 Q） */
            v->Q2x[pWordLen - 1u] = 0u;
            reverse_byte_array(v->pubKey, (unsigned char *)v->Q2x, pByteLen);
            v->Q2y[pWordLen - 1u] = 0u;
            reverse_byte_array(v->pubKey + pByteLen, (unsigned char *)v->Q2y, pByteLen);
            v->state = ECDSA_A_SINV;
            continue;

        case ECDSA_A_SINV:
        	  g_ecdsa_step_debug =2;
            /* 4) tmp = s^(-1) mod n（非阻塞版 pke_modinv） */
            step_bytes = pke_set_operand_width(get_valid_bits(curve->eccp_n, nWordLen));
            step_words = step_bytes >> 2;
            pke_load_operand((unsigned int *)(parallel_pke_b(3u, step_bytes)), curve->eccp_n, nWordLen);   /* B3 modulus */
            pke_load_operand((unsigned int *)(parallel_pke_b(0u, step_bytes)), v->s, nWordLen);            /* B0 a */
            if (step_words > nWordLen) {
                uint32_clear((unsigned int *)(parallel_pke_b(3u, step_bytes)) + nWordLen, step_words - nWordLen);
                uint32_clear((unsigned int *)(parallel_pke_b(0u, step_bytes)) + nWordLen, step_words - nWordLen);
            }
            pke_op_kick(MICROCODE_MODINV);
            v->state = ECDSA_A_SINV_W;
            return 0u;   //返回0？

        case ECDSA_A_SINV_W:
        	  g_ecdsa_step_debug =3;
            if (!pke_op_done()) return 0u;  //如果还没有准备好，则继续返回0
            ret = pke_op_result();
            if (PKE_SUCCESS != ret) { v->ret = ret; v->state = ECDSA_A_ERROR; return ret; }
            step_bytes = pke_get_operand_bytes();
            pke_read_operand((unsigned int *)(parallel_pke_a(0u, step_bytes)), v->s_inv, nWordLen);
            v->state = ECDSA_A_U1;
            continue;

        case ECDSA_A_U1:
        	  g_ecdsa_step_debug =4;
            /* 5) e = truncate_left(E)，e = e mod n（纯 CPU，同原 ecdsa_verify） */
            /* This interface accepts P-256/SHA256 only. Avoid the SDK's
             * Flash-resident generic Big_Div2n helper. */
            if (v->EByteLen != 32u) {
                v->ret = ECDSA_INVALID_INPUT;
                v->state = ECDSA_A_ERROR;
                return v->ret;
            }
            reverse_byte_array(v->E, (unsigned char *)v->e, 32u);
            if (uint32_BigNumCmp(v->e, nWordLen, curve->eccp_n, nWordLen) >= 0) {
                parallel_subtract_words(v->e, curve->eccp_n, v->e, nWordLen);
            }

            /* 6) u1 = e * s_inv mod n（先装 n 模数 + NON_MONT，再启动 MODMUL） */
            ret = pke_set_modulus_and_pre_monts(curve->eccp_n, curve->eccp_n_h, curve->eccp_n_n0, curve->eccp_n_bitLen);
            if (PKE_SUCCESS != ret) { v->ret = ret; v->state = ECDSA_A_ERROR; return ret; }
            pke_set_exe_cfg(PKE_EXE_CFG_ALL_NON_MONT);
            step_bytes = pke_get_operand_bytes();
            step_words = step_bytes >> 2;
            pke_load_operand((unsigned int *)(parallel_pke_a(0u, step_bytes)), v->e, nWordLen);       /* A0 e */
            pke_load_operand((unsigned int *)(parallel_pke_b(0u, step_bytes)), v->s_inv, nWordLen);   /* B0 s_inv */
            if (step_words > nWordLen) {
                uint32_clear((unsigned int *)(parallel_pke_a(0u, step_bytes)) + nWordLen, step_words - nWordLen);
                uint32_clear((unsigned int *)(parallel_pke_b(0u, step_bytes)) + nWordLen, step_words - nWordLen);
            }
            pke_op_kick(MICROCODE_MODMUL);
            v->state = ECDSA_A_U1_W;
            return 0u;

        case ECDSA_A_U1_W:
        	  g_ecdsa_step_debug =5;
            if (!pke_op_done()) return 0u;
            ret = pke_op_result();
            if (PKE_SUCCESS != ret) { v->ret = ret; v->state = ECDSA_A_ERROR; return ret; }
            step_bytes = pke_get_operand_bytes();
            pke_read_operand((unsigned int *)(parallel_pke_a(0u, step_bytes)), v->u1, nWordLen);
            v->state = ECDSA_A_U2;
            continue;

        case ECDSA_A_U2:
        	  g_ecdsa_step_debug =6;
            /* 7) u2 = r * s_inv mod n（模数/EXE 沿用上一步，同原代码） */
            step_bytes = pke_get_operand_bytes();
            step_words = step_bytes >> 2;
            pke_load_operand((unsigned int *)(parallel_pke_a(0u, step_bytes)), v->r, nWordLen);       /* A0 r */
            pke_load_operand((unsigned int *)(parallel_pke_b(0u, step_bytes)), v->s_inv, nWordLen);   /* B0 s_inv */
            if (step_words > nWordLen) {
                uint32_clear((unsigned int *)(parallel_pke_a(0u, step_bytes)) + nWordLen, step_words - nWordLen);
                uint32_clear((unsigned int *)(parallel_pke_b(0u, step_bytes)) + nWordLen, step_words - nWordLen);
            }
            pke_op_kick(MICROCODE_MODMUL);
            v->state = ECDSA_A_U2_W;
            return 0u;

        case ECDSA_A_U2_W:
        	  g_ecdsa_step_debug =7;
            if (!pke_op_done()) return 0u;
            ret = pke_op_result();
            if (PKE_SUCCESS != ret) { v->ret = ret; v->state = ECDSA_A_ERROR; return ret; }
            step_bytes = pke_get_operand_bytes();
            pke_read_operand((unsigned int *)(parallel_pke_a(0u, step_bytes)), v->u2, nWordLen);
            v->state = ECDSA_A_PVER;
            continue;

        case ECDSA_A_PVER:
        	  g_ecdsa_step_debug =8;
            /* 8) 公钥点校验（Q2x/Q2y 当前为公钥坐标），非阻塞版 eccp_pointVerify */
            ret = pke_set_modulus_and_pre_monts(curve->eccp_p, curve->eccp_p_h, curve->eccp_p_n0, get_max_len(curve->eccp_p_bitLen, curve->eccp_n_bitLen));
            if (PKE_SUCCESS != ret) { v->ret = ret; v->state = ECDSA_A_ERROR; return ret; }
            step_bytes = pke_get_operand_bytes();
            step_words = step_bytes >> 2;
            pke_load_operand((unsigned int *)(parallel_pke_b(0u, step_bytes)), v->Q2x, pWordLen);            /* B0 Px */
            pke_load_operand((unsigned int *)(parallel_pke_b(1u, step_bytes)), v->Q2y, pWordLen);            /* B1 Py */
            pke_load_operand((unsigned int *)(parallel_pke_a(5u, step_bytes)), curve->eccp_a, pWordLen);     /* A5 a */
            pke_load_operand((unsigned int *)(parallel_pke_a(4u, step_bytes)), curve->eccp_b, pWordLen);     /* A4 b */
            if (step_words > pWordLen) {
                uint32_clear((unsigned int *)(parallel_pke_b(0u, step_bytes)) + pWordLen, step_words - pWordLen);
                uint32_clear((unsigned int *)(parallel_pke_b(1u, step_bytes)) + pWordLen, step_words - pWordLen);
                uint32_clear((unsigned int *)(parallel_pke_a(5u, step_bytes)) + pWordLen, step_words - pWordLen);
                uint32_clear((unsigned int *)(parallel_pke_a(4u, step_bytes)) + pWordLen, step_words - pWordLen);
            }
            pke_set_exe_cfg(PKE_EXE_ECCP_POINT_VER);
            pke_op_kick(MICROCODE_PVER);
            v->state = ECDSA_A_PVER_W;
            return 0u;

        case ECDSA_A_PVER_W:
        	  g_ecdsa_step_debug =9;
            if (!pke_op_done()) return 0u;
            ret = pke_op_result();
            if (PKE_SUCCESS != ret) { v->ret = ret; v->state = ECDSA_A_ERROR; return ret; }   /* PKE_NOT_ON_CURVE */
            v->state = ECDSA_A_Q2;
            continue;

        case ECDSA_A_Q2:
        	  g_ecdsa_step_debug =10;
            /* 9) Q2 = u2 * Q（最耗时，与 hash 并行） */
        	ecdsa_point_mul_kick(curve, v->u2, v->Q2x, v->Q2y);
            v->state = ECDSA_A_Q2_W;
            return 0u;

        case ECDSA_A_Q2_W:
        	  g_ecdsa_step_debug =11;
            if (!pke_op_done()) return 0u;
            ret = pke_op_result();
            if (PKE_SUCCESS != ret) { v->ret = ret; v->state = ECDSA_A_ERROR; return ret; }
            step_bytes = pke_get_operand_bytes();
            pke_read_operand((unsigned int *)(parallel_pke_a(0u, step_bytes)), v->Q2x, pWordLen);
            pke_read_operand((unsigned int *)(parallel_pke_a(1u, step_bytes)), v->Q2y, pWordLen);
            if (0u != parallel_is_zero(v->u1, nWordLen)) {
                /* u1 == 0：结果即 Q2，直接用 Q2 的 x 做 pke_mod */
                uint32_copy(v->Q1x, v->Q2x, pWordLen);
                v->state = ECDSA_A_MOD;
            } else {
                v->state = ECDSA_A_Q1;
            }
            continue;

        case ECDSA_A_Q1:
        	  g_ecdsa_step_debug =12;
            /* 10) Q1 = u1 * G */
        	ecdsa_point_mul_kick(curve, v->u1, curve->eccp_Gx, curve->eccp_Gy);
            v->state = ECDSA_A_Q1_W;
            return 0u;

        case ECDSA_A_Q1_W:
        	  g_ecdsa_step_debug =13;
            if (!pke_op_done()) return 0u;
            ret = pke_op_result();
            if (PKE_SUCCESS != ret) { v->ret = ret; v->state = ECDSA_A_ERROR; return ret; }
            step_bytes = pke_get_operand_bytes();
            pke_read_operand((unsigned int *)(parallel_pke_a(0u, step_bytes)), v->Q1x, pWordLen);
            pke_read_operand((unsigned int *)(parallel_pke_a(1u, step_bytes)), v->Q1y, pWordLen);
            v->state = ECDSA_A_PADD;
            continue;

        case ECDSA_A_PADD:
        	  g_ecdsa_step_debug =14;
            /* 11) Q = Q1 + Q2（参照 eccp_pointAdd_safe） */
            if ((0 == uint32_BigNumCmp(v->Q1x, pWordLen, v->Q2x, pWordLen)) &&
                (0 == uint32_BigNumCmp(v->Q1y, pWordLen, v->Q2y, pWordLen))) {
                /* Q1 == Q2：Q = 2*Q1，用 PMUL(k=2) 实现 */
                step_bytes = pke_get_operand_bytes();
                uint32_clear((unsigned int *)(parallel_pke_a(4u, step_bytes)), nWordLen);
                ((unsigned int *)(parallel_pke_a(4u, step_bytes)))[0] = 2u;
                ecdsa_point_mul_kick(curve, (unsigned int *)(parallel_pke_a(4u, step_bytes)), v->Q1x, v->Q1y);
                v->state = ECDSA_A_PADD_W;
                return 0u;
            } else if (0 == uint32_BigNumCmp(v->Q1x, pWordLen, v->Q2x, pWordLen)) {
                /* Q1 == -Q2：结果为无穷远点，校验必失败（与库返回 PKE_NO_MODINV 一致） */
                v->ret = PKE_NO_MODINV;
                v->state = ECDSA_A_ERROR;
                return PKE_NO_MODINV;
            } else {
                ecdsa_point_add_kick(curve, v->Q1x, v->Q1y, v->Q2x, v->Q2y);
                v->state = ECDSA_A_PADD_W;
                return 0u;
            }

        case ECDSA_A_PADD_W:
        	  g_ecdsa_step_debug =15;
            if (!pke_op_done()) return 0u;
            ret = pke_op_result();
            if (PKE_SUCCESS != ret) { v->ret = ret; v->state = ECDSA_A_ERROR; return ret; }
            step_bytes = pke_get_operand_bytes();
            pke_read_operand((unsigned int *)(parallel_pke_a(0u, step_bytes)), v->Q1x, pWordLen);
            pke_read_operand((unsigned int *)(parallel_pke_a(1u, step_bytes)), v->Q1y, pWordLen);
            v->state = ECDSA_A_MOD;
            continue;

        case ECDSA_A_MOD:
        	  g_ecdsa_step_debug =16;
            /* 12) x1 = Qx mod n；secp256r1 下几乎恒有 Qx<n，纯 CPU 快速路径 */
            /* For P-256, Qx < p < 2*n. One CPU subtraction computes
             * Qx mod n and avoids pke_mod's Flash-resident generic helper. */
            if (uint32_BigNumCmp(v->Q1x, pWordLen, curve->eccp_n, nWordLen) < 0) {
                uint32_copy(v->tmp, v->Q1x, nWordLen);
            } else {
                parallel_subtract_words(v->Q1x, curve->eccp_n, v->tmp, nWordLen);
            }
            v->state = ECDSA_A_CMP;
            continue;

        case ECDSA_A_CMP:
        	  g_ecdsa_step_debug =17;
            /* 13) 比较 x1 与 r */
            if (0 != uint32_BigNumCmp(v->tmp, nWordLen, v->r, nWordLen)) {
                v->ret = ECDSA_VERIFY_FAILED;
                v->state = ECDSA_A_ERROR;
                return ECDSA_VERIFY_FAILED;
            }
            v->ret = ECDSA_SUCCESS;
            v->state = ECDSA_A_DONE;
            return 1u;

        case ECDSA_A_DONE:
        	  g_ecdsa_step_debug =18;
            return 1u;

        case ECDSA_A_ERROR:

        default:
        	  g_ecdsa_step_debug =20;
            return (0u != v->ret) ? v->ret : ECDSA_INVALID_INPUT;
        }
    }
}

/* ---------------- hash 非阻塞状态机（逐块喂硬件，不等待） ---------------- */
typedef struct {
    HASH_CTX *ctx;
    const unsigned char *src;       /* 当前 update 的消息指针 */
    unsigned int blocks_left;       /* 本次 update 剩余整块数 */
    unsigned int remainder_bytes;   /* 不足一块的剩余字节（缓冲到 ctx->hash_buffer） */
    unsigned char *digest;          /* hash_final 输出 */
    unsigned char state;            /* 0=空闲/完成 1=引擎正在处理一个块 */
} hash_async_t;

/* 喂一个块并启动引擎（等价 hash_calc_blocks 的单块非阻塞版）
   注意：迭代器只在每次 update 开始时写一次（见 hash_async_update_start），
   块与块之间硬件内部保持链接状态，不能每块重写 rHASH_IN。 */
_attribute_ram_code_sec_noinline_ static void hash_async_start_block(HASH_CTX *ctx, const unsigned char *msg)
{
    hash_input_msg_u8(msg, ctx->block_byte_len);
    hash_start_calculate(ctx);   /* 首个块会设置 IV */
}

/* 启动一次 hash_update（等价 hash_update 的非阻塞版；返回值含义同库） */
_attribute_ram_code_sec_noinline_ static unsigned int hash_async_update_start(hash_async_t *h, HASH_CTX *ctx, const unsigned char *msg, unsigned int msg_bytes)
{
    unsigned int count, rem, left;

    if ((NULL == ctx)) {
        return HASH_BUFFER_NULL;
    } else if ((NULL == msg) || (0U == msg_bytes)) {
        h->state = 0U;
        return HASH_SUCCESS;
    }

    /* 块缓冲里还有未满块（本流水线喂入顺序不会出现），退回阻塞版本保证正确 */
    left = (unsigned char)(ctx->total[0] % (ctx->block_byte_len));
    if (0U != left) {
        unsigned int ret = hash_update(ctx, msg, msg_bytes);
        h->state = 0U;
        return ret;
    }
#ifdef CONFIG_HASH_SUPPORT_MUL_THREAD
    ctx->status.busy = 1U;
    hash_set_cpu_mode();
    hash_set_last_block(0);
    hash_set_alg(ctx->alg);
#endif
    if (0U != (hash_total_byte_len_add_uint32(ctx->total, (ctx->block_byte_len) / 32U, msg_bytes))) {
        return HASH_LEN_OVERFLOW;
    }

    count = msg_bytes / (ctx->block_byte_len);
    rem   = msg_bytes % (ctx->block_byte_len);

    h->ctx = ctx;
    h->src = msg;
    h->blocks_left = count;
    h->remainder_bytes = rem;
    h->state = 0U;

    if (0U != count) {
        h->state = 1U;
#ifdef CONFIG_HASH_SUPPORT_MUL_THREAD
        if (1u != ctx->first_update_flag) {
            hash_set_iterator(ctx->iterator, ctx->iterator_word_len);
        }
#endif
        hash_async_start_block(ctx, msg);
    } else {
        /* 不足一块：全部缓冲到 hash_buffer，等 hash_final 处理 */
        if (0U != rem) {
            memcpy_(ctx->hash_buffer, msg, rem);
        }
        ctx->status.busy = 0U;
    }
    return HASH_SUCCESS;
}

/* 轮询一次 hash_update；返回 1 表示本次 update 完成 */
_attribute_ram_code_sec_noinline_ static unsigned int hash_async_update_poll(hash_async_t *h)
{
    HASH_CTX *ctx = h->ctx;

    if (0U == h->state) return 1U;
    if (0U == (rHASH_SR2 & 1u)) return 0U;   /* 引擎还在算 */
    rHASH_SR2 = 0u;                          /* 清完成标志（同 hash_wait_till_done） */

    if (--h->blocks_left) {
        h->src += ctx->block_byte_len;

        hash_async_start_block(ctx, h->src);   /* 立即喂下一块 */

        return 0U;
    }
    if (0U != h->remainder_bytes) {
        memcpy_(ctx->hash_buffer, h->src + ctx->block_byte_len, h->remainder_bytes);
    }
#ifdef CONFIG_HASH_SUPPORT_MUL_THREAD
    hash_get_iterator((unsigned char *)(ctx->iterator), ctx->iterator_word_len);   /* MUL_THREAD：保存迭代器 */
#endif
    h->state = 0U;
    ctx->status.busy= 0U;
    return 1U;
}

/* 启动 hash_final（非阻塞版） */
_attribute_ram_code_sec_noinline_ static unsigned int hash_final_async_start(hash_async_t *h, HASH_CTX *ctx, unsigned char *digest)
{
    unsigned char tmp;

    if ((NULL == ctx) || (NULL == digest)) {
        return HASH_BUFFER_NULL;
    }
#ifdef CONFIG_HASH_SUPPORT_MUL_THREAD
    hash_set_cpu_mode();
    hash_disable_interruption();
    hash_set_alg(ctx->alg);
#endif
    /* 设置整条消息总长，硬件做填充 */
    hash_set_msg_total_byte_len(ctx->total, (ctx->block_byte_len) / 32U);
    ctx->finish_flag = 1u;
    tmp = (unsigned char)(ctx->total[0] % (ctx->block_byte_len));

    h->ctx = ctx;
    h->digest = digest;
    h->state = 1U;
#ifdef CONFIG_HASH_SUPPORT_MUL_THREAD
    if (1u != ctx->first_update_flag) {
        hash_set_iterator(ctx->iterator, ctx->iterator_word_len);
    }
#endif
    hash_set_last_block(1);
    hash_input_msg_u8(ctx->hash_buffer, tmp);
    hash_start_calculate(ctx);
    return HASH_SUCCESS;
}

/* 轮询 hash_final；返回 1 表示 digest 已输出 */
_attribute_ram_code_sec_noinline_ static unsigned int hash_final_async_poll(hash_async_t *h)
{
    if (0U == h->state) return 1U;
    if (0U == (rHASH_SR2 & 1u)) return 0U;
    rHASH_SR2 = 0u;
    hash_get_iterator(h->digest, (h->ctx->digest_byte_len) >> 2);
    memset_((unsigned char *)h->ctx, 0, sizeof(HASH_CTX));
    h->state = 0U;
    return 1U;
}

/* ---------------- DMA 读 flash 状态机（双缓冲） ---------------- */
typedef struct {
    unsigned int base;         /* 起始 flash 地址 */
    unsigned int  cycle_4k;     /* 完整 4K 块数 */
    unsigned int  leftlen;      /* 末尾不足 4K 的长度 */
    unsigned int  total_chunks; /* cycle_4k + (leftlen?1:0) */
    unsigned int  next_chunk;   /* 下一个要读的 chunk 序号 */
    unsigned int chn;          /* 当前传输使用的 dma 通道(=buffer 号) */
    unsigned int dma_busy;         /* 有传输在飞 */
    unsigned int all_done;
} dma_async_t;

/* 推进 DMA 状态机；buf_state[2]: 0=空闲 2=已填好待 hash（buffer 号 == dma 通道号） */
volatile unsigned int g_dma_addr=0;
volatile unsigned int g_dma_chn=0;
volatile unsigned char g_dma_debug[256]={0};
volatile unsigned char g_dma_debug_flag=0;
volatile unsigned int g_dma_debug1[256]={0};
volatile unsigned char g_dma_debug1_flag=0;
_attribute_ram_code_sec_noinline_ static unsigned int dma_async_step(dma_async_t *d, volatile unsigned char *buf_state)
{
    if (d->all_done) return 1u;

    if (d->dma_busy) {
        if (reg_dma_ctr0(d->chn) & BIT(0)) {
            return 0u;   /* 传输中 */
        }
        BM_CLR(reg_mspi_ctrl0, FLD_SPI_RX_DMA_EN);
        buf_state[d->chn] = 2u;   /* 该 buffer 已填好，交给 hash 任务 */
        d->dma_busy = 0u;
        d->next_chunk++;
    }

    if (d->next_chunk >= d->total_chunks) {
        d->all_done = 1u;
        return 1u;
    }


    /* 启动下一段传输（与 hash 任务双缓冲交替） */
    {
    	g_dma_debug[g_dma_debug_flag]= d->next_chunk;   //这里多的原因是因为 hash运行时间长，这时两路dma都工作完了，这时就会这里一直加加，下面却不会加加
    	g_dma_debug_flag++;
        unsigned int chn = d->next_chunk & 1u;
        unsigned long addr;
        unsigned int len;

        if (0u != buf_state[chn]) {
            return 0u;   /* 目标 buffer 还没被 hash 任务释放，不能覆盖 */
        }
        if (d->next_chunk < d->cycle_4k) {
            len = 4096u;
            addr = d->base + ((unsigned long)d->next_chunk << 12);
        } else {
            len = d->leftlen;
            addr = d->base + ((unsigned long)d->cycle_4k << 12);
        }
        g_dma_addr= addr;
        g_dma_chn = chn;
        g_dma_debug1[g_dma_debug1_flag]= g_dma_addr;
        g_dma_debug1_flag++;

       // while(1);
        mspi_reg_read_dma_ram(chn, mspi_reg_data_lane, addr, len, (unsigned char *)g_hash_data[chn]);

        d->chn = chn;
        d->dma_busy = 1u;

    }
    return 0u;
}

/* ---------------- hash 任务状态机：按顺序消费 DMA 填好的 buffer ---------------- */
typedef struct {
    unsigned int  chunk_idx;    /* 当前要消费的 chunk 序号 */
    unsigned int  total_chunks;
    unsigned int  cycle_4k;
    unsigned int  leftlen;
    unsigned char consuming_chn; /* 正在消费的 buffer(=dma 通道) */
    unsigned char active;        /* 1: 正在 hash 一个 buffer */
} hash_task_t;
volatile unsigned int g_hash_debug1=0;
volatile unsigned int g_hash_debug2=0;
volatile unsigned char g_task_step=0;
_attribute_ram_code_sec_noinline_ static unsigned int hash_task_step(hash_task_t *t, hash_async_t *h, volatile unsigned char *buf_state, HASH_CTX *ctx)
{
    if (t->chunk_idx >= t->total_chunks) {
        return 1u;
    }
    if (t->active) {
        if (!hash_async_update_poll(h)) {
        	// gpio_set_high_level(GPIO_PA3);
        	// gpio_set_low_level(GPIO_PA3);
            return 0u;
        }
        // gpio_set_high_level(GPIO_PA2);
        // gpio_set_low_level(GPIO_PA2);
        t->active = 0u;
        buf_state[t->consuming_chn] = 0u;   /* 释放 buffer 给 DMA 复用 */
        t->chunk_idx++;
        if (t->chunk_idx >= t->total_chunks) {
            return 1u;
        }
    }

    {
    	g_hash_debug2++;  //这里的空隙是什么时候过来的呢 这里是因为如果dma没有一个搬完，再等这个的时候这里会一直进，下面是有多少4k进多少次
        unsigned int chn = t->chunk_idx & 1u;
        unsigned int size;
        if (2u != buf_state[chn]) {
            return 0u;   /* 该 chunk 数据还没由 DMA 填好 */
        }
        g_hash_debug1++;
        if (t->chunk_idx < t->cycle_4k) {
            size = 4096u;
        } else {
            size = t->leftlen;
        }

        hash_async_update_start(h, ctx, (const unsigned char *)g_hash_data[chn], size);
        t->consuming_chn = chn;
        if (0u != h->state) {
            t->active = 1u;
        } else {
            /* 不足一块的末尾 chunk：立即完成，直接释放 */
            buf_state[chn] = 0u;
            t->chunk_idx++;
        }
    }
    return (t->chunk_idx >= t->total_chunks) ? 1u : 0u;
}

/* ---------------- 主流水线：DMA + HASH + ECDSA 三任务同步 ---------------- */
//看下实现的含义的过程，是如何进行三个模块同时进行的
//需要看下这个接口如何进行debug

volatile unsigned char g_debug=0;
volatile unsigned int g_total_chunks_debug=0;
unsigned char g_computed_bin_hash[32]={0};
/* MCUboot reads these snapshots after the driver restores XIP. */
unsigned int g_parallel_ecdsa_state = 0u;
unsigned int g_parallel_ecdsa_ret = 0u;
unsigned int g_parallel_hash_equal = 2u; /* 2: comparison not completed */
unsigned int g_ecdsa_retry_cnt = 0u;     /* 硬件失败后触发重试的次数 */
unsigned int g_parallel_sig_r_nonzero = 0u;
unsigned int g_parallel_sig_s_nonzero = 0u;

/* Mutable static objects reside in RAM. Copy all pointees, not just the
 * curve descriptor, before stopping XIP. This path is P-256 only. */
static eccp_curve_t parallel_curve_ram;
static unsigned int parallel_curve_words[8][8];
#if (defined(PKE_LP) || defined(PKE_SECURE) || defined(PKE_UHP_ECC))
static unsigned int parallel_curve_n0[2];
#endif
#if (defined(PKE_HP) || defined(PKE_UHP) || defined(PKE_UHP_ECC))
static unsigned int parallel_half_g[2][8];
#endif
static unsigned char parallel_pubkey_ram[64];
static unsigned char parallel_signature_ram[64];
static unsigned char parallel_ref_hash_ram[32];

static unsigned int parallel_prepare_ram_inputs(const unsigned char *pub_key,
                                               const unsigned char *sign,
                                               const unsigned char *ref_hash)
{
    unsigned int i;
    const eccp_curve_t *src = secp256r1;
    if (pub_key == NULL || sign == NULL || ref_hash == NULL) {
        return ECDSA_POINTER_NULL;
    }
    if (src->eccp_p_bitLen != 256u || src->eccp_n_bitLen != 256u) {
        return ECDSA_INVALID_INPUT;
    }
    parallel_curve_ram = *src;
#define COPY_CURVE_FIELD(field, index) \
    do { \
        if (src->field == NULL) return ECDSA_INVALID_INPUT; \
        uint32_copy(parallel_curve_words[index], src->field, 8u); \
        parallel_curve_ram.field = parallel_curve_words[index]; \
    } while (0)
    COPY_CURVE_FIELD(eccp_p, 0);
    COPY_CURVE_FIELD(eccp_p_h, 1);
    COPY_CURVE_FIELD(eccp_a, 2);
    COPY_CURVE_FIELD(eccp_b, 3);
    COPY_CURVE_FIELD(eccp_Gx, 4);
    COPY_CURVE_FIELD(eccp_Gy, 5);
    COPY_CURVE_FIELD(eccp_n, 6);
    COPY_CURVE_FIELD(eccp_n_h, 7);
#undef COPY_CURVE_FIELD
#if (defined(PKE_LP) || defined(PKE_SECURE) || defined(PKE_UHP_ECC))
    if (src->eccp_p_n0 == NULL || src->eccp_n_n0 == NULL) {
        return ECDSA_INVALID_INPUT;
    }
    parallel_curve_n0[0] = src->eccp_p_n0[0];
    parallel_curve_n0[1] = src->eccp_n_n0[0];
    parallel_curve_ram.eccp_p_n0 = &parallel_curve_n0[0];
    parallel_curve_ram.eccp_n_n0 = &parallel_curve_n0[1];
#endif
#if (defined(PKE_HP) || defined(PKE_UHP) || defined(PKE_UHP_ECC))
    if (src->eccp_half_Gx == NULL || src->eccp_half_Gy == NULL) {
        return ECDSA_INVALID_INPUT;
    }
    uint32_copy(parallel_half_g[0], src->eccp_half_Gx, 8u);
    uint32_copy(parallel_half_g[1], src->eccp_half_Gy, 8u);
    parallel_curve_ram.eccp_half_Gx = parallel_half_g[0];
    parallel_curve_ram.eccp_half_Gy = parallel_half_g[1];
#endif
    memcpy_(parallel_pubkey_ram, pub_key, sizeof(parallel_pubkey_ram));
    memcpy_(parallel_signature_ram, sign, sizeof(parallel_signature_ram));
    memcpy_(parallel_ref_hash_ram, ref_hash, sizeof(parallel_ref_hash_ram));
    g_parallel_sig_r_nonzero = 0u;
    g_parallel_sig_s_nonzero = 0u;
    for (i = 0u; i < 32u; ++i) {
        g_parallel_sig_r_nonzero |= parallel_signature_ram[i];
        g_parallel_sig_s_nonzero |= parallel_signature_ram[i + 32u];
    }
    g_parallel_sig_r_nonzero = (g_parallel_sig_r_nonzero != 0u);
    g_parallel_sig_s_nonzero = (g_parallel_sig_s_nonzero != 0u);
    return ECDSA_SUCCESS;
}
_attribute_ram_code_sec_noinline_ unsigned int sign_verify_parallel(unsigned int data_adr, unsigned int data_size,
                                         unsigned char *pub_key, unsigned char *sign,
                                         unsigned char *ref_bin_hash
                                         )
{
    unsigned int  cycle_4k = data_size >> 12;
    unsigned int  leftlen  = data_size & 0xfff;
    unsigned int  total_chunks = cycle_4k + ((0u != leftlen) ? 1u : 0u);
    unsigned char hash_all_done = 0u;
    unsigned char final_started = 0u;
    unsigned char final_done    = 0u;
    unsigned char ecdsa_failed  = 0u;
    SHA256_CTX hash_ctx[1];
    unsigned char *computed_bin_hash=g_computed_bin_hash;
    /* boot 单线程环境，状态机用 static 避免占用小的栈空间 */
    static ecdsa_async_t ecdsa;
    static dma_async_t   dma_asy;
    static hash_async_t  hash_asy;
    static hash_task_t   hash_task;
    static volatile unsigned char buf_state[2];

    eccp_curve_t *curve = &parallel_curve_ram;
    unsigned int prepare_ret;
    unsigned int irq_key;

    g_parallel_ecdsa_state = ECDSA_A_INIT;
    g_parallel_ecdsa_ret = ECDSA_SUCCESS;
    g_parallel_hash_equal = 2u;
    g_parallel_n_bits_seen = 0u;
    g_parallel_p_bits_seen = 0u;
    g_parallel_bad_component = 0u;
    g_parallel_sig_r_nonzero = 0u;
    g_parallel_sig_s_nonzero = 0u;
    g_ecdsa_steps = 0u;
    prepare_ret = parallel_prepare_ram_inputs(pub_key, sign, ref_bin_hash);
    if (prepare_ret != ECDSA_SUCCESS) {
        g_parallel_ecdsa_ret = prepare_ret;
        return prepare_ret;
    }
    prepare_ret = hash_init(hash_ctx, HASH_SHA256);
    if (prepare_ret != HASH_SUCCESS) {
        return prepare_ret;
    }

    /* DMA 使能 + 配置（DMA0/DMA1 双通道，对应 g_hash_data[0]/[1] 双缓冲） */
    reg_rst1 |= FLD_RST1_DMA;
    reg_clk_en1 |= FLD_CLK1_DMA_EN;
    dma_config(DMA0, &flash_sram_dma_reg_config);
    dma_config(DMA1, &flash_sram_dma_reg_config);

    /* 初始化三个状态机 */
    ecdsa.state    = ECDSA_A_INIT;
    ecdsa.ret      = ECDSA_SUCCESS;
    ecdsa.curve    = curve;
    ecdsa.E        = parallel_ref_hash_ram;
    ecdsa.EByteLen = 32u;
    ecdsa.pubKey   = parallel_pubkey_ram;
    ecdsa.signature = parallel_signature_ram;

    dma_asy.base        = data_adr;
    dma_asy.cycle_4k    = cycle_4k;
    dma_asy.leftlen     = leftlen;
    dma_asy.total_chunks = total_chunks;
    dma_asy.next_chunk  = 0u;
    dma_asy.chn         = 0u;
    dma_asy.dma_busy        = 0u;
    dma_asy.all_done    = 0u;

    hash_task.chunk_idx     = 0u;
    hash_task.total_chunks  = total_chunks;
    hash_task.cycle_4k      = cycle_4k;
    hash_task.leftlen       = leftlen;
    hash_task.consuming_chn = 0u;
    hash_task.active        = 0u;

    hash_asy.state = 0u;
    buf_state[0] = 0u;
    buf_state[1] = 0u;

    /* ECDSA 不再串行前置：回到 DMA / HASH / PKE 三路并行推进。
     * 竞态由 pke_op_kick() 的纯 CPU 错相 + 主循环退出条件 + 失败重试三层保证。 */

    /* 启动：DMA 读 flash + HASH 计算 */
    g_total_chunks_debug = total_chunks;
    /* Zephyr timer/ISR code may live in Flash. Hold interrupts until XIP
     * is restored. This pipeline polls DMA/HASH and needs no ISR. */
    irq_key = irq_lock();
    /* hash_start_calculate normally reads the IV from Flash on its first
     * block. Seed the IV now, while XIP is still enabled, and preserve it
     * in the RAM context for the multi-thread HASH interface. */
    hash_set_cpu_mode();
    hash_disable_interruption();
    hash_set_alg(hash_ctx->alg);
    hash_set_last_block(0);
    hash_set_iv(hash_ctx->alg, hash_ctx->iterator_word_len);
    hash_get_iterator((unsigned char *)hash_ctx->iterator, hash_ctx->iterator_word_len);
    hash_ctx->first_update_flag = 0u;
    DISABLE_BTB;
    mspi_stop_xip();
    if (0u != total_chunks) {
        dma_async_step(&dma_asy, buf_state);
    }

    g_debug++;
    /* 主循环：DMA / HASH / PKE 三个状态机并行推进 */
    while (1) {
                /* 大镜像（Matter+Zigbee）验签时间可能超过 32K watchdog 上限 */
                wd_32k_feed();
                if(hash_task.active ==0){
                	 dma_async_step(&dma_asy, buf_state);                     /* 1. DMA 读 flash */
                }
    	        if (!hash_all_done) {                                    /* 2. hash 计算 */
    	            hash_all_done = hash_task_step(&hash_task, &hash_asy, buf_state, hash_ctx);
    	        }//这个也是一次性填入，以4096为块，工作完成，然后进入下面的操作

    	        if (hash_all_done && !final_done) {
    	            if (!final_started) {
    	                hash_final_async_start(&hash_asy, hash_ctx, computed_bin_hash);
    	                final_started = 1u;
    	            } else {
    	                final_done = hash_final_async_poll(&hash_asy);
    	            }
    	        }//目前计算hash 计算的是对的

        /* 3. ECDSA(PKE)：带推进次数上限，避免竞态挂死时无限空转 */
        if (!ecdsa_failed && (ECDSA_A_DONE != ecdsa.state) && (ECDSA_A_ERROR != ecdsa.state)) {
            if (++g_ecdsa_steps > ECDSA_STEP_GUARD) {
                ecdsa.ret   = ECDSA_INVALID_INPUT;
                ecdsa.state = ECDSA_A_ERROR;
            } else {
                ecdsa_async_step(&ecdsa);
            }
        }
        if (ECDSA_A_ERROR == ecdsa.state) {
            ecdsa_failed = 1u;
        }

        /* hash 完成 且 ECDSA 明确结束（DONE 或 ERROR）才退出，
         * 避免提前跳出导致签名没验。 */
        if (final_done && (ecdsa_failed || (ECDSA_A_DONE == ecdsa.state))) {
            break;
        }
    }
    mspi_set_xip_en();
    ENABLE_BTB;
    reg_rst1 &= ~FLD_RST1_DMA;
    reg_clk_en1 &= ~FLD_CLK1_DMA_EN;
    irq_unlock(irq_key);

    /* 硬件竞态自愈：仅在失败时重跑 ECDSA。
     * 此刻 DMA 已关、XIP 已恢复，PKE 独占总线，
     * 等同于复盘文档里验证过的"串行前置"环境；hash 结果不受影响，不用重读 flash。 */
    if (ecdsa_failed) {
        unsigned int retry_guard = 0u;

        g_ecdsa_retry_cnt++;
        ecdsa.state   = ECDSA_A_INIT;
        ecdsa.ret     = ECDSA_SUCCESS;
        ecdsa_failed  = 0u;
        g_parallel_bad_component = 0u;

        while ((ECDSA_A_DONE != ecdsa.state) && (ECDSA_A_ERROR != ecdsa.state)) {
            if (++retry_guard > ECDSA_STEP_GUARD) {
                ecdsa.ret   = ECDSA_INVALID_INPUT;
                ecdsa.state = ECDSA_A_ERROR;
                break;
            }
            ecdsa_async_step(&ecdsa);
        }
        if (ECDSA_A_ERROR == ecdsa.state) {
            ecdsa_failed = 1u;
        }
    }

    g_parallel_ecdsa_state = ecdsa.state;
    g_parallel_ecdsa_ret = ecdsa.ret;
    g_parallel_hash_equal = (0 == memcmp(computed_bin_hash, parallel_ref_hash_ram, 32));

#if PV_DEBUG_PRINT
    /* XIP 已恢复、DMA 已关、中断已开，可以安全走 UART */
    printk("PV st=%u ret=0x%x heq=%u steps=%u retry=%u chunks=%u\n",
           g_parallel_ecdsa_state,   /* 17=DONE 18=ERROR 1~16=中间态 */
           g_parallel_ecdsa_ret,     /* 0=OK 0x2=NO_MODINV 0x54=签名错 0x55=hash不符 */
           g_parallel_hash_equal,
           g_ecdsa_steps,            /* 第一轮推进步数 */
           g_ecdsa_retry_cnt,        /* 0=一次通过；>0=靠重试救回 */
           g_total_chunks_debug);
#endif

    if (ecdsa_failed) {
        return ecdsa.ret; /* Preserve the actual SDK error. */
    }
    /* 计算出的 bin hash 与拿到的 bin hash 对比 */
    if (!g_parallel_hash_equal) {
        return ECDSA_HASH_MISMATCH;
    }
    return ECDSA_SUCCESS;
}