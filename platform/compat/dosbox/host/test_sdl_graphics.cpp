#include "dosbox_session.h"
#include "sdl_absd.h"
#include "mem.h"

#include <absd/runtime.h>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {
struct Frame {
    uint32_t x, y, width, height;
    std::vector<uint32_t> pixels;
};

std::vector<Frame> frames;
std::vector<AbsdDosKey> keys;
size_t next_key;
size_t stdin_reads;
int key_failure;
int present_failure;
int session;
}

extern "C" int absd_dos_graphics_open(AbsdDosDisplay *display) {
    *display = {&session, 640, 480};
    return 0;
}

extern "C" void absd_dos_graphics_close(void *handle) { assert(handle == &session); }

extern "C" int absd_dos_graphics_present(void *handle, uint32_t x, uint32_t y, uint32_t width,
                                         uint32_t height, const uint32_t *pixels) {
    assert(handle == &session);
    assert(width * height <= 16384);
    frames.push_back({x, y, width, height, {pixels, pixels + width * height}});
    return present_failure;
}

extern "C" int absd_dos_graphics_try_key(void *handle, AbsdDosKey *key) {
    assert(handle == &session);
    if (key_failure) return -key_failure;
    if (next_key == keys.size()) return 0;
    *key = keys[next_key++];
    return 1;
}

extern "C" ptrdiff_t __absd_std_read(unsigned char *, size_t) {
    ++stdin_reads;
    return 0;
}
extern "C" ptrdiff_t __absd_std_write(const unsigned char *, size_t length) { return length; }
extern "C" ptrdiff_t __absd_std_stderr_write(const unsigned char *, size_t length) { return length; }
extern "C" uint64_t __absd_std_ticks() { return 0; }
extern "C" [[noreturn]] void __absd_std_exit(int32_t status) { std::_Exit(status); }

void MEM_BlockRead(PhysPt, void *, Bitu) { std::abort(); }

int main(int argc, char **argv) {
    assert(argc == 2);
    assert(SDL_Init(SDL_INIT_VIDEO) == 0);
    SDL_Surface *screen = SDL_SetVideoMode(320, 200, 8, 0);
    assert(screen);
    SDL_Color red{0xff, 0x12, 0x34, 0};
    assert(SDL_SetPalette(screen, SDL_PHYSPAL, &red, 1, 1) == 1);
    assert(SDL_FillRect(screen, nullptr, 1) == 0);
    frames.clear();

    const std::string run = argv[1];
    if (run == "revoke-present") {
        present_failure = 130;
        SDL_Flip(screen);
        return 1;
    }
    ABSD_SDL_InputReady();
    SDL_Event event{};
    if (run == "revoke-input" || run == "input-failure") {
        key_failure = run == "revoke-input" ? 130 : 2;
        SDL_PollEvent(&event);
        return 1;
    }
    assert(run == "play");
    assert(SDL_Flip(screen) == 0);
    assert(!frames.empty());
    uint32_t next_row = 140;
    for (const Frame &frame : frames) {
        assert(frame.x == 160 && frame.y == next_row && frame.width == 320);
        for (uint32_t pixel : frame.pixels) assert(pixel == 0x00ff1234);
        next_row += frame.height;
    }
    assert(next_row == 340);
    frames.clear();
    SDL_Rect dirty{0, 10, 320, 2};
    SDL_UpdateRects(screen, 1, &dirty);
    assert(!frames.empty());
    keys = {{0x52, 1, 0}, {0xe0, 1, 1}, {0xe0, 0, 0}, {0x52, 0, 0}};
    const SDLKey expected[] = {SDLK_UP, SDLK_LCTRL, SDLK_LCTRL, SDLK_UP};
    for (size_t index = 0; index < keys.size(); ++index) {
        assert(SDL_PollEvent(&event) == 1);
        assert(event.type == (keys[index].pressed ? SDL_KEYDOWN : SDL_KEYUP));
        assert(event.key.keysym.sym == expected[index]);
    }
    assert(SDL_PollEvent(&event) == 0);
    assert(stdin_reads == 0);
    SDL_Quit();
}
