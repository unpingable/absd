/* Only wire checks execute on the host. Control probes are compiled separately. */
#include <absd/syscall.h>
#ifdef ABSD_KEYBOARD_CONTROL_PROBES
int64_t probe_raw(uint64_t h, uint64_t op, uint64_t arg) { return absd_keyboard_control(h, op, arg); }
int64_t probe_open(void) { return absd_keyboard_admin_open(); }
int64_t probe_self(uint64_t h) { return absd_keyboard_designate_self(h); }
int64_t probe_unused(uint64_t h, uint64_t arg) { return absd_keyboard_control(h, 2, arg); }
int64_t probe_claim(uint64_t h) { return absd_keyboard_claim(h); }
int64_t probe_revoke(uint64_t h) { return absd_keyboard_revoke(h); }
#else
#include <assert.h>
#include <stdio.h>
#include <string.h>
_Static_assert(ABSD_SYS_KEYBOARD_CONTROL == 0x7fa9, "selector");
_Static_assert(ABSD_KEYBOARD_OPEN_ADMIN == 0 && ABSD_KEYBOARD_DESIGNATE_SELF == 1 &&
    ABSD_KEYBOARD_CLAIM == 3 && ABSD_KEYBOARD_REVOKE == 4, "ops");
_Static_assert(ABSD_KEYBOARD_LOSS_ROLLOVER == 2 && ABSD_KEYBOARD_LOSS_UNSUPPORTED == 3, "reasons");
static uint64_t le(const unsigned char *b, unsigned offset, unsigned count) {
    uint64_t value = 0;
    for (unsigned i = 0; i < count; ++i) value |= (uint64_t)b[offset+i] << (8*i);
    return value;
}
int main(int argc, char **argv) {
    assert(argc == 2);
    FILE *input = fopen(argv[1], "r");
    assert(input);
    char line[256], name[64], hex[129];
    unsigned count = 0;
    while (fgets(line, sizeof line, input)) {
        if (line[0] == '#') continue;
        assert(sscanf(line, "%63s %128s", name, hex) == 2);
        assert(strlen(hex) == ABSD_KEYBOARD_RECORD_BYTES * 2);
        unsigned char record[ABSD_KEYBOARD_RECORD_BYTES];
        for (unsigned i = 0; i < sizeof record; ++i) {
            unsigned byte;
            assert(sscanf(hex + i*2, "%2x", &byte) == 1);
            record[i] = (unsigned char)byte;
        }
        assert(le(record, ABSD_KEYBOARD_VERSION_OFFSET, 2) == ABSD_KEYBOARD_VERSION);
        assert(le(record, ABSD_KEYBOARD_SEAT_OFFSET, 8) == 1);
        assert(le(record, ABSD_KEYBOARD_ATTACHMENT_OFFSET, 8) == 2);
        assert(le(record, ABSD_KEYBOARD_LEASE_OFFSET, 8) == 3);
        assert(le(record, ABSD_KEYBOARD_SEQUENCE_OFFSET, 8) == 4);
        assert(le(record, ABSD_KEYBOARD_TICKS_OFFSET, 8) == 5);
        unsigned kind = (unsigned)le(record, ABSD_KEYBOARD_KIND_OFFSET, 2);
        unsigned flags = (unsigned)le(record, ABSD_KEYBOARD_FLAGS_OFFSET, 4);
        if (!strcmp(name, "press-modifier") || !strcmp(name, "release-key")) {
            int press = !strcmp(name, "press-modifier");
            assert(kind == (press ? ABSD_KEYBOARD_PRESS : ABSD_KEYBOARD_RELEASE));
            assert(flags == 0);
            assert(le(record, ABSD_KEYBOARD_USAGE_OFFSET, 2) == (press ? 0xe1 : 4));
            assert(record[ABSD_KEYBOARD_EDGE_MODIFIERS_OFFSET] == (press ? 2 : 0));
            for (unsigned i = 51; i < sizeof record; ++i) assert(record[i] == 0);
        } else if (!strcmp(name, "sync-held") || !strcmp(name, "lost-overflow")) {
            int sync = !strcmp(name, "sync-held");
            assert(kind == (sync ? ABSD_KEYBOARD_SYNC : ABSD_KEYBOARD_LOST));
            assert(flags == ABSD_KEYBOARD_BASELINE_VALID);
            assert(record[ABSD_KEYBOARD_BASELINE_MODIFIERS_OFFSET] == 2);
            assert(record[ABSD_KEYBOARD_KEY_COUNT_OFFSET] == 2);
            assert(!memcmp(record + ABSD_KEYBOARD_KEYS_OFFSET, "\004\117\000\000\000\000", 6));
            assert(le(record, ABSD_KEYBOARD_REASON_OFFSET, 2) == (sync ? 0 : ABSD_KEYBOARD_LOSS_OVERFLOW));
            assert(record[58] == 0 && record[59] == 0);
            assert(le(record, ABSD_KEYBOARD_OMITTED_OFFSET, 4) == (sync ? 0 : UINT32_MAX));
        } else {
            assert(!strcmp(name, "lost-unknown"));
            assert(kind == ABSD_KEYBOARD_LOST && flags == 0);
            for (unsigned i = 48; i < 56; ++i) assert(record[i] == 0);
            assert(le(record, ABSD_KEYBOARD_REASON_OFFSET, 2) == ABSD_KEYBOARD_LOSS_MALFORMED);
            for (unsigned i = 58; i < 64; ++i) assert(record[i] == 0);
        }
        count++;
    }
    assert(!ferror(input));
    assert(fclose(input) == 0);
    assert(count == 5);
    puts("C KEYBOARD WIRE OK vectors=5; no syscall executed");
}
#endif
