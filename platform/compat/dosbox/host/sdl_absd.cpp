#include "sdl_absd.h"

#ifdef ABSD_DOSBOX_GAME
#include "dosbox_session.h"
#include <algorithm>
#endif

#include <absd/runtime.h>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <time.h>

namespace {
SDL_Event event_queue[256];
unsigned queue_read;
unsigned queue_write;
unsigned queue_count;
bool input_armed;
#ifndef ABSD_DOSBOX_GAME
bool input_eof;
bool forced_quit;
uint64_t eof_deadline;
#endif
char error_text[256];
SDL_Surface *video_surface;
SDL_VideoInfo video_info;
int cursor_state = SDL_ENABLE;
SDL_GrabMode grab_mode = SDL_GRAB_OFF;
int unicode_enabled;
Uint8 key_states[SDLK_LAST];
SDLMod current_mod = KMOD_NONE;
SDL_version linked_version = {1, 2, 15};
int dummy_mutex;
Uint32 initialized;

void fail(const char *text) {
    ABSD_DOS0_Fail();
    ABSD_DOS0_Log(text);
}

bool push_event(const SDL_Event &event) {
    if (queue_count == 256) {
        fail("SDL event queue exhausted");
        return false;
    }
    event_queue[queue_write] = event;
    queue_write = (queue_write + 1) % 256;
    queue_count++;
    return true;
}

bool pop_event(SDL_Event *event) {
    if (!queue_count) return false;
    *event = event_queue[queue_read];
    queue_read = (queue_read + 1) % 256;
    queue_count--;
    return true;
}

void push_key(Uint8 type, SDLKey sym, Uint8 scan, SDLMod mod, Uint16 unicode) {
    SDL_Event event{};
    event.type = type;
    event.key.which = 0;
    event.key.state = type == SDL_KEYDOWN ? SDL_PRESSED : SDL_RELEASED;
    event.key.keysym.scancode = scan;
    event.key.keysym.sym = sym;
    event.key.keysym.mod = mod;
    event.key.keysym.unicode = unicode;
    current_mod = mod;
    if (sym >= 0 && sym < SDLK_LAST) key_states[sym] = type == SDL_KEYDOWN;
    push_event(event);
}

#ifdef ABSD_DOSBOX_GAME
AbsdDosDisplay display{};
constexpr uint32_t tile_pixels = 16384;
uint32_t tile[tile_pixels];

void check_graphics(int status) {
    if (!status) return;
    if (status != 130) std::fputs("DOS-GAME GRAPHICS FAILED\n", stderr);
    __absd_std_exit(status);
}

void close_graphics() {
    if (!display.session) return;
    absd_dos_graphics_close(display.session);
    display = {};
}

bool fits_display(int width, int height) {
    return display.session && width > 0 && height > 0 &&
        static_cast<uint32_t>(width) <= std::min(display.width, tile_pixels) &&
        static_cast<uint32_t>(height) <= display.height;
}

SDLKey hid_key(uint16_t usage) {
    if (usage >= 0x04 && usage <= 0x1d) return static_cast<SDLKey>(SDLK_a + usage - 0x04);
    if (usage >= 0x1e && usage <= 0x26) return static_cast<SDLKey>(SDLK_1 + usage - 0x1e);
    if (usage >= 0x3a && usage <= 0x45) return static_cast<SDLKey>(SDLK_F1 + usage - 0x3a);
    switch (usage) {
    case 0x27: return SDLK_0;
    case 0x28: return SDLK_RETURN;
    case 0x29: return SDLK_ESCAPE;
    case 0x2a: return SDLK_BACKSPACE;
    case 0x2b: return SDLK_TAB;
    case 0x2c: return SDLK_SPACE;
    case 0x2d: return SDLK_MINUS;
    case 0x2e: return SDLK_EQUALS;
    case 0x2f: return SDLK_LEFTBRACKET;
    case 0x30: return SDLK_RIGHTBRACKET;
    case 0x31: return SDLK_BACKSLASH;
    case 0x33: return SDLK_SEMICOLON;
    case 0x34: return SDLK_QUOTE;
    case 0x35: return SDLK_BACKQUOTE;
    case 0x36: return SDLK_COMMA;
    case 0x37: return SDLK_PERIOD;
    case 0x38: return SDLK_SLASH;
    case 0x39: return SDLK_CAPSLOCK;
    case 0x47: return SDLK_SCROLLOCK;
    case 0x48: return SDLK_PAUSE;
    case 0x49: return SDLK_INSERT;
    case 0x4a: return SDLK_HOME;
    case 0x4b: return SDLK_PAGEUP;
    case 0x4c: return SDLK_DELETE;
    case 0x4d: return SDLK_END;
    case 0x4e: return SDLK_PAGEDOWN;
    case 0x4f: return SDLK_RIGHT;
    case 0x50: return SDLK_LEFT;
    case 0x51: return SDLK_DOWN;
    case 0x52: return SDLK_UP;
    case 0xe0: return SDLK_LCTRL;
    case 0xe1: return SDLK_LSHIFT;
    case 0xe2: return SDLK_LALT;
    case 0xe4: return SDLK_RCTRL;
    case 0xe5: return SDLK_RSHIFT;
    case 0xe6: return SDLK_RALT;
    default: return SDLK_UNKNOWN;
    }
}

#ifdef ABSD_DOSBOX_CRASH_DIAGNOSTIC
// Diagnostic build only: the kernel's own frame counts (SYS_FRAME_STATS, 35),
// printed beside the child's launch so a later launch can be compared with an
// earlier one after a crash. Nothing here is estimated.
void diagnostic_frames(const char *where) {
    uint64_t record[4] = {0, 0, 0, 0};
    long result;
    __asm__ volatile("int $0x80" : "=a"(result) : "0"(35L), "D"(record), "S"(0L), "d"(0L)
                     : "memory", "rcx", "r11");
    if (result < 0) {
        std::fprintf(stderr, "DOS-DIAG FRAMES %s unavailable code=%ld\n", where, result);
        return;
    }
    std::fprintf(stderr, "DOS-DIAG FRAMES %s free=%llu allocated=%llu limit=%llu frame_bytes=%llu\n", where,
                 static_cast<unsigned long long>(record[0]), static_cast<unsigned long long>(record[1]),
                 static_cast<unsigned long long>(record[2]), static_cast<unsigned long long>(record[3]));
}
#endif

void poll_graphics_key() {
    AbsdDosKey key{};
    int result = absd_dos_graphics_try_key(display.session, &key);
    if (result < 0) check_graphics(-result);
    if (result == 0) return;
#ifdef ABSD_DOSBOX_CRASH_DIAGNOSTIC
    // Diagnostic build only, never the product: F11 faults and F12 aborts
    // after the display session is live and has delivered a key.
    if (key.pressed && (key.usage == 0x44 || key.usage == 0x45)) diagnostic_frames("before-crash");
    if (key.pressed && key.usage == 0x44) *static_cast<volatile int *>(nullptr) = 1;
    if (key.pressed && key.usage == 0x45) abort();
#endif
    SDLKey symbol = hid_key(key.usage);
    if (symbol == SDLK_UNKNOWN) return;
    constexpr int mods[] = {KMOD_LCTRL, KMOD_LSHIFT, KMOD_LALT, KMOD_LMETA,
                            KMOD_RCTRL, KMOD_RSHIFT, KMOD_RALT, KMOD_RMETA};
    int flags = KMOD_NONE;
    for (unsigned i = 0; i < 8; ++i) {
        if (key.modifiers & (1u << i)) flags |= mods[i];
    }
    push_key(key.pressed ? SDL_KEYDOWN : SDL_KEYUP, symbol, 0, static_cast<SDLMod>(flags), 0);
}

uint32_t rgb(const SDL_PixelFormat &format, const uint8_t *source) {
    if (format.palette) {
        const SDL_Color color = format.palette->colors[*source];
        return (uint32_t(color.r) << 16) | (uint32_t(color.g) << 8) | color.b;
    }
    if (format.BytesPerPixel >= 3) {
        return (uint32_t(source[2]) << 16) | (uint32_t(source[1]) << 8) | source[0];
    }
    uint16_t value;
    std::memcpy(&value, source, sizeof(value));
    auto expand = [value](uint32_t mask, uint8_t shift) {
        return ((value & mask) >> shift) * 255 / (mask >> shift);
    };
    return (expand(format.Rmask, format.Rshift) << 16) |
        (expand(format.Gmask, format.Gshift) << 8) | expand(format.Bmask, format.Bshift);
}

void present_rect(const SDL_Surface &screen, int x, int y, int width, int height) {
    const int left = std::max(0, x);
    const int top = std::max(0, y);
    const int right = std::min(screen.w, x + width);
    const int bottom = std::min(screen.h, y + height);
    if (left >= right || top >= bottom) return;
    const int columns = right - left;
    const int rows_per_tile = tile_pixels / columns;
    const uint32_t origin_x = (display.width - screen.w) / 2;
    const uint32_t origin_y = (display.height - screen.h) / 2;
    for (int first = top; first < bottom; first += rows_per_tile) {
        int rows = std::min(rows_per_tile, bottom - first);
        uint32_t *out = tile;
        for (int y = first; y < first + rows; ++y) {
            auto source = static_cast<const uint8_t *>(screen.pixels) + y * screen.pitch +
                left * screen.format->BytesPerPixel;
            for (int x = 0; x < columns; ++x) {
                *out++ = rgb(*screen.format, source);
                source += screen.format->BytesPerPixel;
            }
        }
        check_graphics(absd_dos_graphics_present(
            display.session, origin_x + left, origin_y + first, columns, rows, tile));
    }
}

void clear_display() {
    std::fill_n(tile, tile_pixels, 0);
    const uint32_t rows_per_tile = tile_pixels / display.width;
    for (uint32_t y = 0; y < display.height; y += rows_per_tile) {
        check_graphics(absd_dos_graphics_present(
            display.session, 0, y, display.width, std::min(rows_per_tile, display.height - y), tile));
    }
}
#else
void push_ascii(unsigned char value) {
    if (value == '\r' || value == '\n') {
        push_key(SDL_KEYDOWN, SDLK_RETURN, 0x1c, KMOD_NONE, '\r');
        push_key(SDL_KEYUP, SDLK_RETURN, 0x1c, KMOD_NONE, '\r');
        return;
    }
    if (value >= 'A' && value <= 'Z') {
        static const Uint8 scans[] = {
            0x1e, 0x30, 0x2e, 0x20, 0x12, 0x21, 0x22, 0x23, 0x17,
            0x24, 0x25, 0x26, 0x32, 0x31, 0x18, 0x19, 0x10, 0x13,
            0x1f, 0x14, 0x16, 0x2f, 0x11, 0x2d, 0x15, 0x2c,
        };
        unsigned index = value - 'A';
        SDLKey sym = static_cast<SDLKey>(SDLK_a + index);
        push_key(SDL_KEYDOWN, SDLK_LSHIFT, 0x2a, KMOD_LSHIFT, 0);
        push_key(SDL_KEYDOWN, sym, scans[index], KMOD_LSHIFT, value);
        push_key(SDL_KEYUP, sym, scans[index], KMOD_LSHIFT, value);
        push_key(SDL_KEYUP, SDLK_LSHIFT, 0x2a, KMOD_NONE, 0);
        return;
    }
    if (value == '1') {
        push_key(SDL_KEYDOWN, SDLK_1, 0x02, KMOD_NONE, value);
        push_key(SDL_KEYUP, SDLK_1, 0x02, KMOD_NONE, value);
        return;
    }
    if (value >= 'a' && value <= 'z') {
        static const Uint8 scans[] = {
            0x1e, 0x30, 0x2e, 0x20, 0x12, 0x21, 0x22, 0x23, 0x17,
            0x24, 0x25, 0x26, 0x32, 0x31, 0x18, 0x19, 0x10, 0x13,
            0x1f, 0x14, 0x16, 0x2f, 0x11, 0x2d, 0x15, 0x2c,
        };
        unsigned index = value - 'a';
        SDLKey sym = static_cast<SDLKey>(SDLK_a + index);
        push_key(SDL_KEYDOWN, sym, scans[index], KMOD_NONE, value);
        push_key(SDL_KEYUP, sym, scans[index], KMOD_NONE, value);
    }
}

#endif

SDL_PixelFormat *make_format(Uint8 bits) {
    if (bits != 8 && bits != 15 && bits != 16 && bits != 24 && bits != 32) return nullptr;
    SDL_PixelFormat *format = static_cast<SDL_PixelFormat *>(std::calloc(1, sizeof(SDL_PixelFormat)));
    if (!format) return nullptr;
    format->BitsPerPixel = bits;
    format->BytesPerPixel = (bits + 7) / 8;
    if (bits == 8) {
        format->palette = static_cast<SDL_Palette *>(std::calloc(1, sizeof(SDL_Palette)));
        if (!format->palette) {
            std::free(format);
            return nullptr;
        }
        format->palette->ncolors = 256;
        format->palette->colors = static_cast<SDL_Color *>(std::calloc(256, sizeof(SDL_Color)));
        if (!format->palette->colors) {
            std::free(format->palette);
            std::free(format);
            return nullptr;
        }
    } else if (bits == 15) {
        format->Rmask = 0x7c00;
        format->Gmask = 0x03e0;
        format->Bmask = 0x001f;
        format->Rshift = 10;
        format->Gshift = 5;
        format->Bshift = 0;
    } else if (bits == 16) {
        format->Rmask = 0xf800;
        format->Gmask = 0x07e0;
        format->Bmask = 0x001f;
        format->Rshift = 11;
        format->Gshift = 5;
        format->Bshift = 0;
    } else {
        format->Rmask = 0x00ff0000;
        format->Gmask = 0x0000ff00;
        format->Bmask = 0x000000ff;
        format->Rshift = 16;
        format->Gshift = 8;
        format->Bshift = 0;
    }
    return format;
}

SDL_Surface *make_surface(int width, int height, Uint8 bits, Uint32 flags, void *pixels) {
    if (width <= 0 || height <= 0) return nullptr;
    size_t bytes_per_pixel = (bits + 7) / 8;
    size_t pitch = static_cast<size_t>(width) * bytes_per_pixel;
    if (pitch == 0 || pitch > 0xffff || static_cast<size_t>(height) > (SIZE_MAX / pitch)) return nullptr;
    SDL_Surface *surface = static_cast<SDL_Surface *>(std::calloc(1, sizeof(SDL_Surface)));
    if (!surface) return nullptr;
    surface->format = make_format(bits);
    if (!surface->format) {
        std::free(surface);
        return nullptr;
    }
    surface->w = width;
    surface->h = height;
    surface->pitch = static_cast<Uint16>(pitch);
    surface->flags = flags | SDL_SWSURFACE;
    surface->clip_rect.w = static_cast<Uint16>(width);
    surface->clip_rect.h = static_cast<Uint16>(height);
    surface->refcount = 1;
    if (pixels) {
        surface->pixels = pixels;
        surface->flags |= SDL_PREALLOC;
    } else {
        surface->pixels = std::calloc(static_cast<size_t>(height), pitch);
        if (!surface->pixels) {
            if (surface->format->palette) {
                std::free(surface->format->palette->colors);
                std::free(surface->format->palette);
            }
            std::free(surface->format);
            std::free(surface);
            return nullptr;
        }
    }
    return surface;
}

void free_format(SDL_PixelFormat *format) {
    if (!format) return;
    if (format->palette) {
        std::free(format->palette->colors);
        std::free(format->palette);
    }
    std::free(format);
}

Uint32 channel(Uint8 value, Uint32 mask, Uint8 shift) {
    return (static_cast<Uint32>(value) * mask) >> 8 & mask;
}
}

extern "C" {

void ABSD_SDL_InputReady(void) { input_armed = true; }

int SDL_Init(Uint32 flags) { return SDL_InitSubSystem(flags); }

int SDL_InitSubSystem(Uint32 flags) {
    const Uint32 supported = SDL_INIT_TIMER | SDL_INIT_VIDEO | SDL_INIT_AUDIO |
                             SDL_INIT_CDROM | SDL_INIT_JOYSTICK | SDL_INIT_NOPARACHUTE;
    if (flags & SDL_INIT_EVENTTHREAD) {
        SDL_SetError("SDL event threads are unavailable");
        return -1;
    }
    if (flags & ~supported) {
        SDL_SetError("unsupported SDL subsystem flags 0x%lx", static_cast<unsigned long>(flags));
        return -1;
    }
#ifdef ABSD_DOSBOX_GAME
    if ((flags & SDL_INIT_VIDEO) && !display.session) {
#ifdef ABSD_DOSBOX_CRASH_DIAGNOSTIC
        diagnostic_frames("before-session");
#endif
        check_graphics(absd_dos_graphics_open(&display));
#ifdef ABSD_DOSBOX_CRASH_DIAGNOSTIC
        diagnostic_frames("with-session");
#endif
        if (!display.width || display.width > tile_pixels || !display.height) check_graphics(2);
    }
#endif
    initialized |= flags;
    return 0;
}

void SDL_Quit(void) {
    SDL_FreeSurface(video_surface);
#ifdef ABSD_DOSBOX_GAME
    close_graphics();
#endif
    initialized = 0;
}

void SDL_QuitSubSystem(Uint32 flags) {
    if (flags & SDL_INIT_VIDEO) {
        SDL_FreeSurface(video_surface);
#ifdef ABSD_DOSBOX_GAME
        close_graphics();
#endif
    }
    initialized &= ~flags;
}
Uint32 SDL_WasInit(Uint32 flags) { return flags ? initialized & flags : initialized; }

char *SDL_GetError(void) { return error_text; }
void SDL_ClearError(void) { error_text[0] = 0; }
void SDL_SetError(const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    vsnprintf(error_text, sizeof(error_text), fmt, args);
    va_end(args);
}
void SDL_Error(SDL_errorcode code) { (void)code; }
const SDL_version *SDL_Linked_Version(void) { return &linked_version; }

Uint32 SDL_GetTicks(void) { return static_cast<Uint32>(__absd_std_ticks()); }
void SDL_Delay(Uint32 ms) {
    struct timespec request {};
    request.tv_sec = ms / 1000;
    request.tv_nsec = static_cast<long>(ms % 1000) * 1000000;
    while (nanosleep(&request, &request) != 0) {}
}

int SDL_PollEvent(SDL_Event *event) {
    if (pop_event(event)) return 1;
    if (!input_armed) return 0;
#ifdef ABSD_DOSBOX_GAME
    if (display.session) poll_graphics_key();
    return pop_event(event);
#else
    if (input_eof) {
        if (__absd_std_ticks() < eof_deadline) return 0;
        SDL_Event quit{};
        quit.type = SDL_QUIT;
        forced_quit = true;
        ABSD_DOS0_ForceEofQuit();
        return push_event(quit) && pop_event(event);
    }
    unsigned char value;
    ptrdiff_t result = __absd_std_read(&value, 1);
    if (result < 0) {
        fail("native input read failed");
        SDL_Event quit{};
        quit.type = SDL_QUIT;
        return push_event(quit) && pop_event(event);
    }
    if (result == 0) {
        input_eof = true;
        eof_deadline = __absd_std_ticks() + 10000;
        return 0;
    }
    push_ascii(value);
    return pop_event(event);
#endif
}

int SDL_WaitEvent(SDL_Event *event) {
    for (;;) {
        int result = SDL_PollEvent(event);
        if (result != 0) return result;
        SDL_Delay(1);
    }
}

int SDL_PeepEvents(SDL_Event *events, int count, SDL_eventaction action, Uint32 mask) {
    (void)mask;
    if (action == SDL_ADDEVENT) {
        int added = 0;
        while (added < count && push_event(events[added])) added++;
        return added;
    }
    if (action == SDL_GETEVENT) {
        int removed = 0;
        while (removed < count && pop_event(events + removed)) removed++;
        return removed;
    }
    if (action == SDL_PEEKEVENT) {
        if (!queue_count) return 0;
        int available = 0;
        for (unsigned i = 0; i < queue_count && i < static_cast<unsigned>(count); i++) {
            events[i] = event_queue[(queue_read + i) % 256];
            available++;
        }
        return available;
    }
    return -1;
}

int SDL_PushEvent(SDL_Event *event) { return push_event(*event) ? 0 : -1; }
Uint8 SDL_EventState(Uint8 type, int state) { (void)type; return static_cast<Uint8>(state); }

SDL_Surface *SDL_SetVideoMode(int width, int height, int bpp, Uint32 flags) {
#ifdef ABSD_DOSBOX_HOST_TEST
    if (std::getenv("ABSD_DOSBOX_FAIL_VIDEO")) {
        SDL_SetError("forced test video failure");
        return nullptr;
    }
#endif
    if (bpp == 0) bpp = 32;
    if (flags & SDL_OPENGL) {
        SDL_SetError("OpenGL is unavailable");
        return nullptr;
    }
    if (width <= 0 || height <= 0) {
        SDL_SetError("invalid video dimensions %dx%d", width, height);
        return nullptr;
    }
#ifdef ABSD_DOSBOX_GAME
    if (!fits_display(width, height)) {
        SDL_SetError("video mode does not fit the foreground display");
        return nullptr;
    }
    if (!video_surface || width != video_surface->w || height != video_surface->h) clear_display();
#endif
    SDL_FreeSurface(video_surface);
    video_surface = make_surface(width, height, static_cast<Uint8>(bpp), flags, nullptr);
    if (!video_surface) SDL_SetError("unsupported or unallocatable video mode %dx%dx%d", width, height, bpp);
    video_info.vfmt = video_surface ? video_surface->format : nullptr;
    video_info.current_w = width;
    video_info.current_h = height;
    return video_surface;
}

int SDL_VideoModeOK(int width, int height, int bpp, Uint32 flags) {
    if (flags & SDL_OPENGL || width <= 0 || height <= 0) return 0;
#ifdef ABSD_DOSBOX_GAME
    if (!fits_display(width, height)) return 0;
#endif
    if (bpp == 0) return 32;
    return bpp == 8 || bpp == 15 || bpp == 16 || bpp == 24 || bpp == 32 ? bpp : 0;
}

const SDL_VideoInfo *SDL_GetVideoInfo(void) { return &video_info; }
char *SDL_VideoDriverName(char *name, int maxlen) { (void)name; (void)maxlen; return nullptr; }

SDL_Surface *SDL_CreateRGBSurface(Uint32 flags, int width, int height, int depth,
                                  Uint32 rmask, Uint32 gmask, Uint32 bmask, Uint32 amask) {
    (void)rmask; (void)gmask; (void)bmask; (void)amask;
    return make_surface(width, height, static_cast<Uint8>(depth), flags, nullptr);
}

SDL_Surface *SDL_CreateRGBSurfaceFrom(void *pixels, int width, int height, int depth, int pitch,
                                      Uint32 rmask, Uint32 gmask, Uint32 bmask, Uint32 amask) {
    (void)rmask; (void)gmask; (void)bmask; (void)amask;
    SDL_Surface *surface = make_surface(width, height, static_cast<Uint8>(depth), 0, pixels);
    if (surface) surface->pitch = static_cast<Uint16>(pitch);
    return surface;
}

void SDL_FreeSurface(SDL_Surface *surface) {
    if (!surface) return;
    if (surface == video_surface) {
        video_surface = nullptr;
        video_info.vfmt = nullptr;
    }
    if (!(surface->flags & SDL_PREALLOC)) std::free(surface->pixels);
    free_format(surface->format);
    std::free(surface);
}

int SDL_LockSurface(SDL_Surface *surface) { return surface ? 0 : -1; }
void SDL_UnlockSurface(SDL_Surface *surface) { (void)surface; }
Uint32 SDL_MapRGB(const SDL_PixelFormat *format, Uint8 r, Uint8 g, Uint8 b) {
    if (!format) return 0;
    if (format->BitsPerPixel == 8) return (r & 0xe0) | ((g & 0xe0) >> 3) | ((b & 0xc0) >> 6);
    return channel(r, format->Rmask, format->Rshift) |
           channel(g, format->Gmask, format->Gshift) |
           channel(b, format->Bmask, format->Bshift);
}

int SDL_SetPalette(SDL_Surface *surface, int flags, SDL_Color *colors, int first, int count) {
    if (!surface || !surface->format->palette || !colors || first < 0 || count < 0 || first + count > 256) return 0;
    for (int i = 0; i < count; i++) {
        if (flags & (SDL_LOGPAL | SDL_PHYSPAL)) surface->format->palette->colors[first + i] = colors[i];
    }
#ifdef ABSD_DOSBOX_GAME
    if ((flags & SDL_PHYSPAL) && surface == video_surface && count) SDL_Flip(surface);
#endif
    return 1;
}

int SDL_SetAlpha(SDL_Surface *surface, Uint32 flag, Uint8 alpha) {
    if (!surface) return -1;
    surface->flags |= flag;
    surface->format->alpha = alpha;
    return 0;
}

int SDL_FillRect(SDL_Surface *dst, SDL_Rect *dstrect, Uint32 color) {
    if (!dst || !dst->pixels) return -1;
    SDL_Rect rect{0, 0, static_cast<Uint16>(dst->w), static_cast<Uint16>(dst->h)};
    if (dstrect) rect = *dstrect;
    if (rect.x < 0 || rect.y < 0 || rect.x + rect.w > dst->w || rect.y + rect.h > dst->h) return -1;
    size_t bytes_per_pixel = dst->format->BytesPerPixel;
    for (int y = rect.y; y < rect.y + rect.h; y++) {
        auto *row = static_cast<unsigned char *>(dst->pixels) + static_cast<size_t>(y) * dst->pitch + static_cast<size_t>(rect.x) * bytes_per_pixel;
        if (bytes_per_pixel == 1) {
            std::memset(row, static_cast<int>(color), rect.w);
        } else {
            for (int x = 0; x < rect.w; x++) std::memcpy(row + x * bytes_per_pixel, &color, bytes_per_pixel);
        }
    }
    return 0;
}

int SDL_UpperBlit(SDL_Surface *src, SDL_Rect *srcrect, SDL_Surface *dst, SDL_Rect *dstrect) {
    if (!src || !dst || src->format->BitsPerPixel != dst->format->BitsPerPixel) return -1;
    SDL_Rect source{0, 0, static_cast<Uint16>(src->w), static_cast<Uint16>(src->h)};
    SDL_Rect dest{0, 0, static_cast<Uint16>(dst->w), static_cast<Uint16>(dst->h)};
    if (srcrect) source = *srcrect;
    if (dstrect) dest = *dstrect;
    int width = source.w;
    int height = source.h;
    if (width <= 0 || height <= 0 || width != dest.w || height != dest.h) return -1;
    if (source.x < 0 || source.y < 0 || dest.x < 0 || dest.y < 0 ||
        source.x + width > src->w || source.y + height > src->h ||
        dest.x + width > dst->w || dest.y + height > dst->h) return -1;
    size_t bpp = src->format->BytesPerPixel;
    for (int y = 0; y < height; y++) {
        const auto *in = static_cast<const unsigned char *>(src->pixels) +
            static_cast<size_t>(source.y + y) * src->pitch + static_cast<size_t>(source.x) * bpp;
        auto *out = static_cast<unsigned char *>(dst->pixels) +
            static_cast<size_t>(dest.y + y) * dst->pitch + static_cast<size_t>(dest.x) * bpp;
        std::memmove(out, in, static_cast<size_t>(width) * bpp);
    }
    return 0;
}

void SDL_UpdateRects(SDL_Surface *screen, int numrects, SDL_Rect *rects) {
#ifdef ABSD_DOSBOX_GAME
    if (!screen || screen != video_surface) return;
    for (int i = 0; i < numrects; ++i) {
        const SDL_Rect &rect = rects[i];
        present_rect(*screen, rect.x, rect.y, rect.w, rect.h);
    }
#else
    (void)screen;
    (void)numrects;
    (void)rects;
#endif
}
int SDL_Flip(SDL_Surface *screen) {
#ifdef ABSD_DOSBOX_GAME
    if (!screen || screen != video_surface) return -1;
    present_rect(*screen, 0, 0, screen->w, screen->h);
#else
    (void)screen;
#endif
    return 0;
}

SDL_Overlay *SDL_CreateYUVOverlay(int width, int height, Uint32 format, SDL_Surface *display) {
    (void)display;
    if (width <= 0 || height <= 0 || format != SDL_YV12_OVERLAY) return nullptr;
    SDL_Overlay *overlay = static_cast<SDL_Overlay *>(std::calloc(1, sizeof(SDL_Overlay)));
    if (!overlay) return nullptr;
    overlay->format = format;
    overlay->w = width;
    overlay->h = height;
    overlay->planes = 3;
    overlay->pitches = static_cast<Uint16 *>(std::calloc(3, sizeof(Uint16)));
    overlay->pixels = static_cast<Uint8 **>(std::calloc(3, sizeof(Uint8 *)));
    if (!overlay->pitches || !overlay->pixels) {
        std::free(overlay->pitches);
        std::free(overlay->pixels);
        std::free(overlay);
        return nullptr;
    }
    for (int i = 0; i < 3; i++) {
        overlay->pitches[i] = i == 0 ? width : width / 2;
        overlay->pixels[i] = static_cast<Uint8 *>(std::calloc(overlay->pitches[i], height));
        if (!overlay->pixels[i]) {
            for (int j = 0; j < i; j++) std::free(overlay->pixels[j]);
            std::free(overlay->pitches);
            std::free(overlay->pixels);
            std::free(overlay);
            return nullptr;
        }
    }
    return overlay;
}

int SDL_LockYUVOverlay(SDL_Overlay *overlay) { return overlay ? 0 : -1; }
void SDL_UnlockYUVOverlay(SDL_Overlay *overlay) { (void)overlay; }
int SDL_DisplayYUVOverlay(SDL_Overlay *overlay, SDL_Rect *dstrect) { (void)overlay; (void)dstrect; return 0; }
void SDL_FreeYUVOverlay(SDL_Overlay *overlay) {
    if (!overlay) return;
    for (int i = 0; i < 3; i++) std::free(overlay->pixels[i]);
    std::free(overlay->pixels);
    std::free(overlay->pitches);
    std::free(overlay);
}

int SDL_ShowCursor(int toggle) {
    int previous = cursor_state;
    if (toggle != SDL_QUERY) cursor_state = toggle;
    return previous;
}
SDL_GrabMode SDL_WM_GrabInput(SDL_GrabMode mode) { (void)mode; return grab_mode; }
void SDL_WM_SetCaption(const char *title, const char *icon) { (void)title; (void)icon; }
void SDL_WM_SetIcon(SDL_Surface *icon, Uint8 *mask) { (void)icon; (void)mask; }
void SDL_WarpMouse(Uint16 x, Uint16 y) { (void)x; (void)y; }
Uint8 SDL_GetMouseState(int *x, int *y) { if (x) *x = 0; if (y) *y = 0; return 0; }
Uint8 SDL_GetRelativeMouseState(int *x, int *y) { if (x) *x = 0; if (y) *y = 0; return 0; }
SDL_Cursor *SDL_CreateCursor(Uint8 *data, Uint8 *mask, int w, int h, int hot_x, int hot_y) {
    (void)data; (void)mask; (void)w; (void)h; (void)hot_x; (void)hot_y;
    return static_cast<SDL_Cursor *>(std::calloc(1, sizeof(SDL_Cursor)));
}
void SDL_FreeCursor(SDL_Cursor *cursor) { std::free(cursor); }
void SDL_SetCursor(SDL_Cursor *cursor) { (void)cursor; }
SDL_Cursor *SDL_GetCursor(void) { return nullptr; }

char *SDL_GetKeyName(SDLKey key) {
    static char left_shift[] = "left shift";
    static char right_shift[] = "right shift";
    static char return_key[] = "return";
    static char unknown[] = "unknown";
    static char name[32];
    if (key == SDLK_LSHIFT) return left_shift;
    if (key == SDLK_RSHIFT) return right_shift;
    if (key == SDLK_RETURN) return return_key;
    if (key >= SDLK_a && key <= SDLK_z) {
        name[0] = static_cast<char>(key);
        name[1] = 0;
        return name;
    }
    return unknown;
}
SDLMod SDL_GetModState(void) { return current_mod; }
Uint8 *SDL_GetKeyState(int *numkeys) {
    if (numkeys) *numkeys = SDLK_LAST;
    return key_states;
}
int SDL_EnableUNICODE(int enable) {
    int previous = unicode_enabled;
    if (enable != SDL_QUERY) unicode_enabled = enable;
    return previous;
}
int SDL_EnableKeyRepeat(int delay, int interval) { (void)delay; (void)interval; return 0; }

int SDL_NumJoysticks(void) { return 0; }
const char *SDL_JoystickName(int index) { (void)index; return nullptr; }
SDL_Joystick *SDL_JoystickOpen(int index) { (void)index; return nullptr; }
void SDL_JoystickClose(SDL_Joystick *joystick) { (void)joystick; }
int SDL_JoystickEventState(int state) { (void)state; return SDL_IGNORE; }
Sint16 SDL_JoystickGetAxis(SDL_Joystick *joystick, int axis) { (void)joystick; (void)axis; return 0; }
Uint8 SDL_JoystickGetButton(SDL_Joystick *joystick, int button) { (void)joystick; (void)button; return 0; }
Uint8 SDL_JoystickGetHat(SDL_Joystick *joystick, int hat) { (void)joystick; (void)hat; return 0; }
int SDL_JoystickNumAxes(SDL_Joystick *joystick) { (void)joystick; return 0; }
int SDL_JoystickNumButtons(SDL_Joystick *joystick) { (void)joystick; return 0; }
int SDL_JoystickNumHats(SDL_Joystick *joystick) { (void)joystick; return 0; }
void SDL_JoystickUpdate(void) {}

int SDL_CDNumDrives(void) { return 0; }
const char *SDL_CDName(int drive) { (void)drive; return nullptr; }
SDL_CD *SDL_CDOpen(int drive) { (void)drive; return nullptr; }
void SDL_CDClose(SDL_CD *cdrom) { (void)cdrom; }
CDstatus SDL_CDStatus(SDL_CD *cdrom) { (void)cdrom; return CD_ERROR; }
int SDL_CDPlay(SDL_CD *cdrom, int start, int length) { (void)cdrom; (void)start; (void)length; return -1; }
int SDL_CDPause(SDL_CD *cdrom) { (void)cdrom; return -1; }
int SDL_CDResume(SDL_CD *cdrom) { (void)cdrom; return -1; }
int SDL_CDStop(SDL_CD *cdrom) { (void)cdrom; return -1; }
int SDL_CDEject(SDL_CD *cdrom) { (void)cdrom; return -1; }

int SDL_OpenAudio(SDL_AudioSpec *desired, SDL_AudioSpec *obtained) {
    if (!desired) return -1;
    if (obtained) *obtained = *desired;
    return 0;
}
void SDL_PauseAudio(int pause_on) { (void)pause_on; }
void SDL_LockAudio(void) {}
void SDL_UnlockAudio(void) {}
SDL_mutex *SDL_CreateMutex(void) { return reinterpret_cast<SDL_mutex *>(&dummy_mutex); }
void SDL_DestroyMutex(SDL_mutex *mutex) { (void)mutex; }
int SDL_mutexP(SDL_mutex *mutex) { (void)mutex; return 0; }
int SDL_mutexV(SDL_mutex *mutex) { (void)mutex; return 0; }
SDL_Thread *SDL_CreateThread(int (*fn)(void *), void *data) { (void)fn; (void)data; return nullptr; }
void SDL_WaitThread(SDL_Thread *thread, int *status) { (void)thread; (void)status; }
void SDL_KillThread(SDL_Thread *thread) { (void)thread; }
Uint32 SDL_GetThreadID(SDL_Thread *thread) { (void)thread; return 0; }
const char *SDL_GetThreadName(SDL_Thread *thread) { (void)thread; return nullptr; }

SDL_RWops *SDL_RWFromFile(const char *file, const char *mode) { (void)file; (void)mode; return nullptr; }
SDL_RWops *SDL_RWFromFP(FILE *fp, int autoclose) { (void)fp; (void)autoclose; return nullptr; }
SDL_RWops *SDL_RWFromMem(void *mem, int size) { (void)mem; (void)size; return nullptr; }
SDL_RWops *SDL_RWFromConstMem(const void *mem, int size) { (void)mem; (void)size; return nullptr; }
SDL_RWops *SDL_AllocRW(void) { return nullptr; }
void SDL_FreeRW(SDL_RWops *area) { (void)area; }
SDL_Surface *SDL_LoadBMP_RW(SDL_RWops *src, int freesrc) { (void)src; (void)freesrc; return nullptr; }
int SDL_SaveBMP_RW(SDL_Surface *surface, SDL_RWops *dst, int freedst) { (void)surface; (void)dst; (void)freedst; return -1; }
Uint16 SDL_ReadLE16(SDL_RWops *src) { (void)src; return 0; }
Uint32 SDL_ReadLE32(SDL_RWops *src) { (void)src; return 0; }
Uint16 SDL_ReadBE16(SDL_RWops *src) { (void)src; return 0; }
Uint32 SDL_ReadBE32(SDL_RWops *src) { (void)src; return 0; }
int SDL_WriteLE16(SDL_RWops *dst, Uint16 value) { (void)dst; (void)value; return 0; }
int SDL_WriteLE32(SDL_RWops *dst, Uint32 value) { (void)dst; (void)value; return 0; }
int SDL_WriteBE16(SDL_RWops *dst, Uint16 value) { (void)dst; (void)value; return 0; }
int SDL_WriteBE32(SDL_RWops *dst, Uint32 value) { (void)dst; (void)value; return 0; }
}
