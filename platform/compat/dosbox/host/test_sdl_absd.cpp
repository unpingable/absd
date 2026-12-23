#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "dos0_com.h"
#include "mem.h"

static std::string input_bytes;
static size_t input_offset;
static size_t input_reads;
static uint64_t now_ticks;
static std::string native_output;
static std::string native_errors;
static int short_write_at = -1;
static int short_write_once = -1;
static unsigned char guest_memory[0x110000];

extern "C" ptrdiff_t __absd_std_read(unsigned char *bytes, size_t length) {
    input_reads++;
    if (input_offset == input_bytes.size()) return 0;
    bytes[0] = input_bytes[input_offset++];
    return 1;
}

extern "C" ptrdiff_t __absd_std_write(const unsigned char *bytes, size_t length) {
    if (short_write_at >= 0 && native_output.size() >= static_cast<size_t>(short_write_at)) return 0;
    if (short_write_once >= 0 && length > static_cast<size_t>(short_write_once)) {
        length = static_cast<size_t>(short_write_once);
        short_write_once = -1;
    }
    native_output.append(reinterpret_cast<const char *>(bytes), length);
    return static_cast<ptrdiff_t>(length);
}

extern "C" ptrdiff_t __absd_std_stderr_write(const unsigned char *bytes, size_t length) {
    native_errors.append(reinterpret_cast<const char *>(bytes), length);
    return static_cast<ptrdiff_t>(length);
}

extern "C" uint64_t __absd_std_ticks(void) { return now_ticks; }
extern "C" [[noreturn]] void __absd_std_exit(int32_t status) { std::_Exit(status); }

void MEM_BlockRead(PhysPt address, void *data, Bitu size) {
    assert(address <= sizeof(guest_memory) && size <= sizeof(guest_memory) - address);
    std::memcpy(data, guest_memory + address, size);
}

static void load_fixture(uint16_t psp) {
    assert(PhysMake(psp, 0x100) + sizeof(dos0_com) <= sizeof(guest_memory));
    std::memset(guest_memory, 0, sizeof(guest_memory));
    std::memcpy(guest_memory + PhysMake(psp, 0x100), dos0_com, sizeof(dos0_com));
}

static void load_other(uint16_t psp) {
    assert(PhysMake(psp, 0x100) < sizeof(guest_memory));
    std::memset(guest_memory, 0, sizeof(guest_memory));
    guest_memory[PhysMake(psp, 0x100)] = 0xc3;
}

#include "sdl_absd.cpp"

static void expect_key(const SDL_Event &event, Uint8 type, SDLKey sym, Uint8 scan, Uint16 unicode) {
    assert(event.type == type);
    assert(event.key.keysym.sym == sym);
    assert(event.key.keysym.scancode == scan);
    assert(event.key.keysym.unicode == unicode);
}

static void test_input_lifecycle() {
    input_bytes = "A1";
    input_offset = input_reads = now_ticks = 0;
    SDL_Event event;
    assert(SDL_PollEvent(&event) == 0);
    assert(input_reads == 0);
    assert(ABSD_DOS0_CanSucceed());
    ABSD_SDL_InputReady();
    assert(SDL_PollEvent(&event) == 1);
    expect_key(event, SDL_KEYDOWN, SDLK_LSHIFT, 0x2a, 0);
    assert(SDL_PollEvent(&event) == 1);
    expect_key(event, SDL_KEYDOWN, SDLK_a, 0x1e, 'A');
    assert(event.key.keysym.mod == KMOD_LSHIFT);
    assert(SDL_PollEvent(&event) == 1);
    expect_key(event, SDL_KEYUP, SDLK_a, 0x1e, 'A');
    assert(SDL_PollEvent(&event) == 1);
    expect_key(event, SDL_KEYUP, SDLK_LSHIFT, 0x2a, 0);
    assert(SDL_PollEvent(&event) == 1);
    expect_key(event, SDL_KEYDOWN, SDLK_1, 0x02, '1');
    assert(SDL_PollEvent(&event) == 1);
    expect_key(event, SDL_KEYUP, SDLK_1, 0x02, '1');
    assert(SDL_PollEvent(&event) == 0);
    now_ticks += 9999;
    assert(SDL_PollEvent(&event) == 0);
    now_ticks++;
    assert(SDL_PollEvent(&event) == 1);
    assert(event.type == SDL_QUIT);
    assert(ABSD_DOS0_ExitStatus() == 70);
}

static void test_surfaces_and_devices() {
    const Uint32 initial = SDL_INIT_AUDIO | SDL_INIT_VIDEO | SDL_INIT_CDROM | SDL_INIT_NOPARACHUTE;
    assert(SDL_WasInit(0) == 0);
    assert(SDL_Init(initial) == 0);
    assert(SDL_WasInit(0) == initial);
    assert(SDL_WasInit(SDL_INIT_CDROM) == SDL_INIT_CDROM);
    assert(SDL_VideoModeOK(640, 400, 0, 0) == 32);
    SDL_Surface *initial_surface = SDL_SetVideoMode(640, 400, 0, 0);
    assert(initial_surface != nullptr);
    assert(initial_surface->format->BitsPerPixel == 32);
    SDL_FreeSurface(initial_surface);
    assert(SDL_SetVideoMode(0, 200, 8, SDL_SWSURFACE) == nullptr);
    assert(SDL_GetError()[0] != 0);
    SDL_Surface *surface = SDL_SetVideoMode(320, 200, 8, SDL_SWSURFACE);
    assert(surface != nullptr);
    assert(surface->w == 320 && surface->h == 200);
    assert(surface->format->BitsPerPixel == 8);
    SDL_FillRect(surface, nullptr, 7);
    assert(static_cast<unsigned char *>(surface->pixels)[0] == 7);
    SDL_FreeSurface(surface);
    assert(SDL_NumJoysticks() == 0);
    assert(SDL_CDNumDrives() == 0);
    assert(SDL_Init(SDL_INIT_EVENTTHREAD) == -1);
    assert(SDL_GetError()[0] != 0);
    assert(SDL_Init(0x80000000u) == -1);
    SDL_AudioSpec desired{}, obtained{};
    desired.freq = 22050;
    desired.format = AUDIO_S16SYS;
    desired.channels = 2;
    assert(SDL_OpenAudio(&desired, &obtained) == 0);
    assert(obtained.freq == desired.freq);
    assert(obtained.format == desired.format);
    SDL_PauseAudio(0);
    SDL_QuitSubSystem(SDL_INIT_VIDEO | SDL_INIT_CDROM);
    assert(SDL_WasInit(0) == (SDL_INIT_AUDIO | SDL_INIT_NOPARACHUTE));
    SDL_Quit();
    assert(SDL_WasInit(0) == 0);
}

static void test_observation() {
    assert(ABSD_DOS0_ExitStatus() == 70);
    load_other(0x1234);
    ABSD_DOS0_Started(0x1234);
    assert(!ABSD_DOS0_CaptureActive());
    load_fixture(0x1234);
    assert(!ABSD_DOS0_CaptureActive());
    const unsigned char expected[] = "x";
    assert(ABSD_DOS0_Write(0x1234, expected, 1));
    assert(native_output.empty());
    ABSD_DOS0_Started(0x1234);
    assert(ABSD_DOS0_CaptureActive());
    assert(ABSD_DOS0_Write(0x1234, expected, 1));
    assert(native_output == "x");
    ABSD_DOS0_End(0x1234, 0, 0);
    assert(!ABSD_DOS0_CaptureActive());
    assert(ABSD_DOS0_ExitStatus() == 0);
    native_output.clear();
    assert(ABSD_DOS0_Write(0x1234, expected, 1));
    assert(native_output.empty());
    ABSD_DOS0_Log("startup diagnostics");
    ABSD_DOS0_Log(std::string(5000, 'x'));
    ABSD_DOS0_FlushLogs();
    assert(native_errors.size() <= 4097);
    assert(native_errors.find("startup diagnostics") != std::string::npos);
}

static void test_load_failure() {
    assert(ABSD_DOS0_ExitStatus() == 70);
    load_other(0x1234);
    ABSD_DOS0_Started(0x1234);
    assert(!ABSD_DOS0_CaptureActive());
    const unsigned char expected[] = "not executed";
    assert(ABSD_DOS0_Write(0x1234, expected, sizeof(expected) - 1));
    assert(native_output.empty());
    assert(ABSD_DOS0_ExitStatus() == 70);
}

static void test_partial_write() {
    assert(ABSD_DOS0_ExitStatus() == 70);
    load_fixture(0x1234);
    ABSD_DOS0_Started(0x1234);
    const unsigned char expected[] = "xy";
    short_write_once = 1;
    assert(ABSD_DOS0_Write(0x1234, expected, 2));
    assert(native_output == "xy");
    assert(ABSD_DOS0_ExitStatus() == 70);
    ABSD_DOS0_End(0x1234, 0, 0);
    assert(ABSD_DOS0_ExitStatus() == 0);
}

static void test_short_write() {
    assert(ABSD_DOS0_ExitStatus() == 70);
    load_fixture(0x1234);
    ABSD_DOS0_Started(0x1234);
    const unsigned char expected[] = "x";
    short_write_at = 0;
    assert(!ABSD_DOS0_Write(0x1234, expected, 1));
    assert(native_output.empty());
    assert(ABSD_DOS0_ExitStatus() == 70);
    ABSD_DOS0_End(0x1234, 0, 0);
    assert(ABSD_DOS0_ExitStatus() == 70);
}

static void test_guest_exit() {
    assert(ABSD_DOS0_ExitStatus() == 70);
    load_fixture(0x1234);
    ABSD_DOS0_Started(0x1234);
    ABSD_DOS0_End(0x1234, 3, 0);
    assert(!ABSD_DOS0_CaptureActive());
    assert(ABSD_DOS0_ExitStatus() == 70);
}

static void test_guest_tsr() {
    assert(ABSD_DOS0_ExitStatus() == 70);
    load_fixture(0x1234);
    ABSD_DOS0_Started(0x1234);
    ABSD_DOS0_End(0x1234, 0, 1);
    assert(ABSD_DOS0_ExitStatus() == 70);
}

static void test_wrong_name() {
    assert(ABSD_DOS0_ExitStatus() == 70);
    load_other(0x1234);
    ABSD_DOS0_Started(0x1234);
    assert(!ABSD_DOS0_CaptureActive());
    const unsigned char expected[] = "not captured";
    assert(ABSD_DOS0_Write(0x1234, expected, sizeof(expected) - 1));
    assert(native_output.empty());
    assert(ABSD_DOS0_ExitStatus() == 70);
}

static void test_interrupted_fixture() {
    assert(ABSD_DOS0_ExitStatus() == 70);
    load_fixture(0x1234);
    ABSD_DOS0_Started(0x1234);
    load_other(0x9999);
    ABSD_DOS0_Started(0x9999);
    assert(ABSD_DOS0_CaptureActive());
    const unsigned char foreign[] = "OTHER";
    assert(ABSD_DOS0_Write(0x9999, foreign, sizeof(foreign) - 1));
    assert(native_output.empty());
    assert(ABSD_DOS0_ExitStatus() == 70);
    ABSD_DOS0_End(0x9999, 3, 0);
    assert(ABSD_DOS0_CaptureActive());
    assert(ABSD_DOS0_ExitStatus() == 70);
    ABSD_DOS0_End(0x1234, 0, 0);
    assert(!ABSD_DOS0_CaptureActive());
    assert(ABSD_DOS0_ExitStatus() == 70);
}

static void test_unmatched_termination() {
    assert(ABSD_DOS0_ExitStatus() == 70);
    load_fixture(0x1234);
    ABSD_DOS0_Started(0x1234);
    ABSD_DOS0_End(0x9999, 3, 0);
    assert(ABSD_DOS0_CaptureActive());
    assert(ABSD_DOS0_ExitStatus() == 70);
    ABSD_DOS0_End(0x1234, 0, 0);
    assert(!ABSD_DOS0_CaptureActive());
    assert(ABSD_DOS0_ExitStatus() == 70);
}

static void test_repeat_fixture() {
    assert(ABSD_DOS0_ExitStatus() == 70);
    load_fixture(0x1234);
    ABSD_DOS0_Started(0x1234);
    ABSD_DOS0_End(0x1234, 0, 0);
    assert(ABSD_DOS0_ExitStatus() == 0);
    load_fixture(0x9999);
    ABSD_DOS0_Started(0x9999);
    assert(!ABSD_DOS0_CaptureActive());
    assert(ABSD_DOS0_ExitStatus() == 70);
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    const std::string test = argv[1];
    if (test == "input") test_input_lifecycle();
    else if (test == "surfaces") test_surfaces_and_devices();
    else if (test == "observation") test_observation();
    else if (test == "load-failure") test_load_failure();
    else if (test == "partial-write") test_partial_write();
    else if (test == "short-write") test_short_write();
    else if (test == "guest-exit") test_guest_exit();
    else if (test == "guest-tsr") test_guest_tsr();
    else if (test == "wrong-name") test_wrong_name();
    else if (test == "interrupted") test_interrupted_fixture();
    else if (test == "unmatched-termination") test_unmatched_termination();
    else if (test == "repeat-fixture") test_repeat_fixture();
    else return 2;
    std::puts("SDL ABSD HOST OK input=shift+a eof=70 surfaces=ok devices=bounded observation=bounded");
    return 0;
}
