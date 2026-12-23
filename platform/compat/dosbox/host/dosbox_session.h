#ifndef ABSD_DOSBOX_SESSION_H
#define ABSD_DOSBOX_SESSION_H

#include <stdint.h>

struct AbsdDosDisplay {
    void *session;
    uint32_t width;
    uint32_t height;
};

struct AbsdDosKey {
    uint16_t usage;
    uint8_t pressed;
    uint8_t modifiers;
};

extern "C" {
int absd_dos_graphics_open(AbsdDosDisplay *display);
void absd_dos_graphics_close(void *session);
int absd_dos_graphics_present(void *session, uint32_t x, uint32_t y, uint32_t width,
                             uint32_t height, const uint32_t *pixels);
int absd_dos_graphics_try_key(void *session, AbsdDosKey *key);
// 1 for the expected launch, 0 for the wrong FSD view, -1 for unexpected roles.
int absd_dos_storage_ready();
// The roles of a refused launch (valid after `absd_dos_storage_ready` returned -1).
const char *absd_dos_refusal_text();
}

#endif
