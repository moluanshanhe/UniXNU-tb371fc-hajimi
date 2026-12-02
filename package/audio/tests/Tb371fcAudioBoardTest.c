/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Host unit tests (compiled with -fsanitize=address,undefined) for TB371FC audio board constants,
 * TFA9894 register tables, APR packet encoder/decoder, and GENI I2C state machine. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "GeniI2c.h"
#include "ShengApr.h"
#include "Tb371fcSmartPABoard.h"

static void test_smartpa_board_constants(void)
{
    assert(TB371FC_PA_SE_BASE == 0x00884000ULL);
    assert(TB371FC_PA_GCC_VOTE == 0x00052010u);
    assert(TB371FC_PA_GCC_VOTE_BITS == 0x2fu);
    /* Shared vote reg with Touch SPI SE14 (0x1f): OR-ing must preserve BIT(4) and enable BIT(5). */
    assert((0x1fu | TB371FC_PA_GCC_VOTE_BITS) == 0x3fu);
    assert(tb371fc_pa_tlmm_ctl(TB371FC_PA_TILE_SOUTH, TB371FC_PA_GPIO_SDA) == 0x0052c000u);
    assert(tb371fc_pa_tlmm_ctl(TB371FC_PA_TILE_SOUTH, TB371FC_PA_GPIO_SCL) == 0x0052d000u);
    assert(tb371fc_pa_tlmm_ctl(TB371FC_PA_TILE_NORTH, TB371FC_PA_RST_PRI_L) == 0x00973000u);

    /* Verify all 4 speaker slots have unique I2C addresses, reset GPIOs, and 0..3 TDM slots. */
    for (unsigned i = 0; i < TB371FC_PA_COUNT; ++i) {
        assert(kTb371fcPaSlots[i].tdm_slot == i);
        assert((kTb371fcPaSlots[i].tdm_cfg4 >> 12) == i);
        for (unsigned j = i + 1; j < TB371FC_PA_COUNT; ++j) {
            assert(kTb371fcPaSlots[i].addr != kTb371fcPaSlots[j].addr);
            assert(kTb371fcPaSlots[i].reset_gpio != kTb371fcPaSlots[j].reset_gpio);
        }
    }

    /* Verify revision dispatch for all 4 TFA9894 revisions and rejection of TFA9874. */
    const Tb371fcPaRegOp *ops = NULL;
    assert(tb371fc_pa_spec_ops(TFA9894_REV_N1A1, &ops) > 0u && ops == kTfa9894SpecN1A1);
    assert(tb371fc_pa_spec_ops(TFA9894_REV_N1A2, &ops) > 0u && ops == kTfa9894SpecN1A2);
    assert(tb371fc_pa_spec_ops(TFA9894_REV_N2A1, &ops) > 0u && ops == kTfa9894SpecN2);
    assert(tb371fc_pa_spec_ops(TFA9894_REV_N2A2, &ops) > 0u && ops == kTfa9894SpecN2);
    assert(tb371fc_pa_spec_ops(0x0974u, &ops) == 0u);

    /* Verify bypass play table powers on (PWDN=0), disables DSP (CFE=0), enables amp + bypass, and unmutes. */
    int saw_sys0 = 0, saw_mute = 0;
    for (size_t i = 0; i < sizeof(kTfa9894BypassPlay) / sizeof(kTfa9894BypassPlay[0]); ++i) {
        if (kTfa9894BypassPlay[i].reg == TFA9894_REG_SYS_CTRL0) {
            assert((kTfa9894BypassPlay[i].mask & 0x201du) == 0x201du);
            assert((kTfa9894BypassPlay[i].val & 0x0001u) == 0u);     /* PWDN=0 */
            assert((kTfa9894BypassPlay[i].val & 0x0004u) == 0u);     /* CFE=0 (DSP bypass) */
            assert((kTfa9894BypassPlay[i].val & 0x0018u) == 0x0018u);/* AMPE=1, DCA=1 */
            assert((kTfa9894BypassPlay[i].val & 0x2000u) == 0x2000u);/* BYP=1 */
            saw_sys0 = 1;
        }
        if (kTfa9894BypassPlay[i].reg == TFA9894_REG_AUDIO_MUTE) {
            assert(kTfa9894BypassPlay[i].mask == 0x0008u && kTfa9894BypassPlay[i].val == 0u);
            saw_mute = 1;
        }
    }
    assert(saw_sys0 && saw_mute);
}

static void test_apr_packets(void)
{
    uint8_t pkt[APR_MAX_PACKET];
    AprMessage m;

    const AprClkSet clk = {AFE_CLK_ID_PRI_TDM_IBIT, AFE_TDM_CLK_HZ, 1u, AFE_CLK_ATTR_INVERT_COUPLE_NO, AFE_CLK_ROOT_DEFAULT};
    uint32_t n = apr_afe_clock_set(pkt, sizeof(pkt), &clk);
    assert(n > APR_HEADER_BYTES && n <= APR_MAX_PACKET);
    assert(apr_decode(pkt, n, &m) == AprOk);
    assert(m.dest_svc == AprSvcAfe && m.opcode == APR_OP_AFE_SVC_SET_PARAM);

    const AprTdmCfg tdm = {4u, 48000u, 16u, AFE_LINEAR_PCM_DATA, AFE_PORT_TDM_SHORT_SYNC_SLOT_MODE,
                           AFE_PORT_TDM_SYNC_SRC_INTERNAL, 4u, 0u, 1u, 1u, 32u, 0xfu};
    n = apr_afe_tdm_config(pkt, sizeof(pkt), 7u, AFE_PORT_ID_PRIMARY_TDM_RX, &tdm);
    assert(n > APR_HEADER_BYTES && apr_decode(pkt, n, &m) == AprOk);
    assert(m.opcode == APR_OP_AFE_PORT_SET_PARAM_V2 && m.token == 7u);

    const uint16_t off[4] = {0u, 4u, 8u, 12u};
    const AprSlotMap smap = {4u, 16u, 0u, 1u, off};
    n = apr_afe_slot_mapping(pkt, sizeof(pkt), 8u, AFE_PORT_ID_PRIMARY_TDM_RX, &smap);
    assert(n > APR_HEADER_BYTES && apr_decode(pkt, n, &m) == AprOk);
    assert(m.token == 8u);

    const uint32_t tok = apr_asm_token(1u, ASM_STREAM_ID_1, 3u, ASM_TOKEN_DIR_OUT);
    assert(apr_asm_token_buf_index(tok) == 3u);
    assert(apr_asm_token_stream(tok) == ASM_STREAM_ID_1);

    n = apr_asm_set_volume(pkt, sizeof(pkt), 9u, 1u, ASM_STREAM_ID_1, ASM_Q13_UNITY);
    assert(n > APR_HEADER_BYTES && apr_decode(pkt, n, &m) == AprOk);
    assert(m.dest_svc == AprSvcAsm && m.opcode == APR_OP_ASM_SET_PP_PARAMS_V2);
}

typedef struct {
    uint32_t fw_rev;
    uint32_t clk_cfg;
    uint32_t scl;
    uint32_t last_cmd;
    uint32_t tx_word;
    uint32_t rx_word;
    uint32_t rx_count;
    uint32_t cmd_ctrl;
    uint32_t irq_status;
} FakeGeni;

static uint32_t fake_rd(void *ctx, uint32_t reg)
{
    FakeGeni *f = (FakeGeni *)ctx;
    switch (reg) {
    case GENI_FW_REVISION:    return f->fw_rev;
    case GENI_CLK_CFG:        return f->clk_cfg;
    case GENI_SCL_COUNTERS:   return f->scl;
    case GENI_M_IRQ_STATUS:   return f->irq_status;
    case GENI_RX_FIFO_STATUS: return f->rx_count;
    case GENI_RX_FIFO:        return f->rx_word;
    default:                  return 0u;
    }
}

static void fake_wr(void *ctx, uint32_t reg, uint32_t val)
{
    FakeGeni *f = (FakeGeni *)ctx;
    if (reg == GENI_M_CMD0) f->last_cmd = val;
    else if (reg == GENI_TX_FIFO) f->tx_word = val;
    else if (reg == GENI_M_CMD_CTRL) f->cmd_ctrl = val;
    else if (reg == GENI_M_IRQ_CLEAR) f->irq_status &= ~val;
}

static void test_geni_i2c_state_machine(void)
{
    FakeGeni fake;
    memset(&fake, 0, sizeof(fake));
    fake.fw_rev = (GENI_PROTO_I2C << 8) | 0x01u;
    fake.clk_cfg = (TB371FC_PA_SE_CLK_DIV << 4) | 1u;
    fake.scl = (TB371FC_PA_SE_T_HIGH << 20) | (TB371FC_PA_SE_T_LOW << 10) | TB371FC_PA_SE_T_CYCLE;

    GeniI2c bus;
    const GeniIo io = {fake_rd, fake_wr, &fake};
    uint32_t cfg = 0u;
    assert(geni_i2c_prepare(&bus, &io, TB371FC_PA_ADDR_PRI_L, &cfg) == 0);
    assert((cfg >> 24) == GENI_PROTO_I2C);

    /* 2-byte big-endian register read (TFA9894 reg 0x03 -> 0x0a 0x94). */
    const uint8_t reg = TFA9894_REG_REV;
    assert(geni_i2c_start_read_bytes(&bus, &reg, 1u, 2u) == 0);
    assert(geni_i2c_event(&bus, GENI_M_TX_WATERMARK) == GeniPending);
    assert(fake.tx_word == TFA9894_REG_REV);
    assert(geni_i2c_event(&bus, GENI_M_CMD_DONE) == GeniPending);
    fake.rx_count = 1u;
    fake.rx_word = 0x0000940au; /* byte 0 = 0x0a (MSB), byte 1 = 0x94 (LSB) */
    assert(geni_i2c_event(&bus, GENI_M_CMD_DONE) == GeniDone);
    assert(((bus.rx & 0xffu) << 8 | ((bus.rx >> 8) & 0xffu)) == TFA9894_REV_N1A1);

    /* 3-byte write {reg, hi, lo} and NACK failure path. */
    const uint8_t wr_buf[3] = {TFA9894_REG_AUDIO_MUTE, 0x00u, 0x00u};
    assert(geni_i2c_start_write_bytes(&bus, wr_buf, 3u) == 0);
    assert(geni_i2c_event(&bus, GENI_M_TX_WATERMARK) == GeniPending);
    assert(geni_i2c_event(&bus, GENI_M_GP_IRQ) == GeniFailed);
    assert(bus.error == GeniErrBus);

    /* Timeout -> cancel -> abort path. */
    assert(geni_i2c_start_write_bytes(&bus, wr_buf, 3u) == 0);
    assert(geni_i2c_timeout(&bus) == GeniPending);
    assert(fake.cmd_ctrl == GENI_CMD_CTRL_CANCEL);
    assert(geni_i2c_event(&bus, GENI_M_CMD_CANCEL) == GeniFailed);
    assert(bus.error == GeniErrTimeout);
}

int main(void)
{
    test_smartpa_board_constants();
    test_apr_packets();
    test_geni_i2c_state_machine();
    puts("TB371FC_AUDIO_BOARD_TEST_PASS");
    return 0;
}
