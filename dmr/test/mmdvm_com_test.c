/*
 * Host test of the CAT / MMDVM splitter mmdvm_com() (dmr/arm/mmdvm.c): the function is cut out of the source and run
 * against recorded frames, stray 0xE0 bytes and every chunk size.     make -C dmr/test mmdvm_com_test && ./mmdvm_com_test
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint8_t hs_mem[64];
#define HS ((volatile uint8_t *)hs_mem)
#define HS_MAGIC 0x53484D4Du
#define CMD_YSF_DATA  0x20
#define CMD_P25_HDR   0x30
#define CMD_P25_LDU   0x31
#define CMD_NXDN_DATA 0x40
static struct { uint8_t buf[256]; uint16_t n, want; } asm_[2];
static uint32_t mmdvm_cnt[12], catlog_n;
static uint8_t catlog[512], mm_port, mmdvm_term, mmdvm_hot;

/* what came out: in order (CAT bytes as they are, a frame as "<cmd:len>"), and each kind on its own */
static char out[8192], cat[8192], frames[8192];
static unsigned out_n, cat_n, frames_n;
static void CAT_LINEBUF(uint8_t *m)
{
    unsigned n = *(uint16_t *)m;
    memcpy(out + out_n, m + 4, n); out_n += n; out[out_n] = 0;
    memcpy(cat + cat_n, m + 4, n); cat_n += n; cat[cat_n] = 0;
}
static void frame(unsigned port, const uint8_t *f, unsigned len)
{
    unsigned i, sum = 0;
    (void)port;
    for (i = 0; i < len; i++) sum = sum * 31u + f[i];              /* the content too, not only the length */
    frames_n += (unsigned)sprintf(frames + frames_n, "<%02X:%u:%08X>", f[2], len, sum);
    out_n += (unsigned)sprintf(out + out_n, "<%02X:%u>", f[2], len);
}
#include "mmdvm_com.inc"

static int fails, runs;
static void check(const char *name, const uint8_t *in, unsigned n, const char *want)
{
    static char cat1[8192], frames1[8192];
    unsigned step, port;
    for (port = 0; port < 2; port++)
        for (step = 1; step <= n; step++) {
            unsigned i;
            memset(asm_, 0, sizeof asm_);
            out_n = cat_n = frames_n = 0; out[0] = cat[0] = frames[0] = 0;
            for (i = 0; i < n; i += step) {
                struct { uint16_t len; uint8_t port, pad, d[1024]; uint8_t guard; } m;
                unsigned k = n - i < step ? n - i : step;
                memset(&m, 0xA5, sizeof m);
                m.len = (uint16_t)k; m.port = (uint8_t)port;
                memcpy(m.d, in + i, k);
                mmdvm_com((uint8_t *)&m);
            }
            runs++;
            /* CAT in a chunk is passed on after the chunk's frames, as before: the common order holds only byte by byte,
               the CAT bytes and the frames on their own must always be the same */
            if (step == 1) { strcpy(cat1, cat); strcpy(frames1, frames); }
            if (step == 1 ? strcmp(out, want) != 0 : strcmp(cat, cat1) || strcmp(frames, frames1)) {
                fails++;
                printf("FAIL %s, port %u, chunks of %u:\n  got  %s\n  want %s\n", name, port, step, out, want);
                return;
            }
        }
    printf("ok   %s\n", name);
}
static unsigned mk(uint8_t *b, uint8_t len, uint8_t cmd)
{
    unsigned i;
    b[0] = 0xE0; b[1] = len; b[2] = cmd;
    for (i = 3; i < len; i++) b[i] = (uint8_t)(i * 37u + 0xE0u);      /* payload with 0xE0 and CR in it */
    return len;
}
int main(void)
{
    static const uint8_t ok[][2] = {          /* {length, command} as hosts send them */
        { 3, 0x00 }, { 3, 0x01 }, { 10, 0x02 }, { 13, 0x02 }, { 4, 0x03 }, { 12, 0x04 }, { 13, 0x04 }, { 44, 0x10 }, { 15, 0x11 },
        { 3, 0x12 }, { 3, 0x13 }, { 37, 0x18 }, { 37, 0x1A }, { 3, 0x1B }, { 124, 0x20 }, { 3, 0x21 }, { 103, 0x30 },
        { 220, 0x31 }, { 22, 0x31 }, { 58, 0x31 }, { 3, 0x32 }, { 52, 0x40 }, { 3, 0x41 }, { 32, 0x80 }, { 4, 0x1D } };
    uint8_t b[1024];
    unsigned i, n;
    char want[64], name[64];
    for (i = 0; i < sizeof ok / sizeof ok[0]; i++) {
        n = mk(b, ok[i][0], ok[i][1]);
        n += mk(b + n, ok[i][0], ok[i][1]);
        memcpy(b + n, "ID\r", 3); n += 3;
        sprintf(want, "<%02X:%u><%02X:%u>ID\r", ok[i][1], ok[i][0], ok[i][1], ok[i][0]);
        sprintf(name, "frame %02X, length %u", ok[i][1], ok[i][0]);
        check(name, b, n, want);
    }
#define T(name, in, want) check(name, (const uint8_t *)in, sizeof in - 1, want)
    T("plain CAT", "ID\rFA 0\r", "ID\rFA 0\r");
    T("stray E0 before ID", "\xE0" "ID\rFV\r", "ID\rFV\r");
    T("stray E0 before GP (POCSAG's length)", "\xE0" "GP\rID\r", "GP\rID\r");
    T("stray E0 before a one-letter line", "\xE0" "\rID\r", "\rID\r");
    T("stray E0 before the last CR", "ID\xE0\rFV\r", "ID\rFV\r");
    T("stray E0 inside a command", "FO 0,\xE0" "0145\rID\r", "FO 0,0145\rID\r");
    T("two strays", "\xE0\xE0" "ID\r", "ID\r");
    T("stray E0 before a frame", "\xE0\xE0\x03\x01" "ID\r", "<01:3>ID\r");
    T("stray E0, one letter, a frame", "\xE0" "I\xE0\x03\x01" "D\r", "I<01:3>D\r");
    T("0M PROGRAM after a stray", "\xE0" "0M PROGRAM\r", "0M PROGRAM\r");
    mmdvm_hot = 1;                              /* a host mode is on: every E0 len is a frame */
    n = mk(b, 10, 0x0A); memcpy(b + 3, "DL1ABC1", 7); memcpy(b + n, "ID\r", 3);
    check("hotspot: CW ID, length 10", b, n + 3, "<0A:10>ID\r");
    n = mk(b, 71, 0x50); memcpy(b + n, "ID\r", 3);
    check("hotspot: POCSAG", b, n + 3, "<50:71>ID\r");
    n = mk(b, 60, 0x20); memcpy(b + n, "ID\r", 3);
    check("hotspot: YSF, unusual length", b, n + 3, "<20:60>ID\r");
    mmdvm_hot = 0;
    printf("%d runs, %d failed\n", runs, fails);
    return fails != 0;
}
