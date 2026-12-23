#include <cassert>
#include <cstdlib>
#include <cstring>
#include <string>

#include "dos1_observe.h"

static unsigned char guest[1024 * 1024];
static unsigned char unrelated_ram[1024 * 1024];
static std::string output;
static std::string errors;
static bool fail_writes;
static unsigned write_calls;
HostPt MemBase = unrelated_ram;
HostPt GetMemBase(void) { return MemBase; }
void MEM_BlockRead(PhysPt address, void *data, Bitu size) {
    assert(address == 0xb8000);
    assert(size == 4000);
    std::memcpy(data, guest + address, size);
}

extern "C" ptrdiff_t __absd_std_write(const unsigned char *bytes, size_t length) {
    if (fail_writes) {
        write_calls++;
        if (write_calls == 1) {
            size_t accepted = length < 5 ? length : 5;
            output.append(reinterpret_cast<const char *>(bytes), accepted);
            return static_cast<ptrdiff_t>(accepted);
        }
        if (write_calls == 2) return -1;
    }
    output.append(reinterpret_cast<const char *>(bytes), length);
    return static_cast<ptrdiff_t>(length);
}

extern "C" ptrdiff_t __absd_std_read(unsigned char *, size_t) { return 0; }
extern "C" ptrdiff_t __absd_std_stderr_write(const unsigned char *bytes, size_t length) {
    errors.append(reinterpret_cast<const char *>(bytes), length);
    return static_cast<ptrdiff_t>(length);
}
extern "C" uint64_t __absd_std_ticks(void) { return 0; }
extern "C" [[noreturn]] void __absd_std_exit(int32_t status) { std::_Exit(status); }

static void put_text(unsigned offset, const char *text) {
    while (*text) {
        guest[0xb8000 + offset] = static_cast<unsigned char>(*text++);
        guest[0xb8000 + offset + 1] = 0x07;
        offset += 2;
    }
}

int main(int argc, char **argv) {
    assert(argc == 2);
    const std::string mode = argv[1];
    fail_writes = mode == "write-error";
    ABSD_DOS1_Observe();
    assert(output.empty());
    assert(ABSD_DOS1_ExitStatus() == 70);
    if (mode == "late-kernel") {
        put_text(0, "A:\\>ver");
        put_text(160, "FreeCom version 0.85a");
        put_text(320, "A:\\>");
        put_text(480, "FreeDOS 1.3");
        ABSD_DOS1_Observe();
        assert(output.empty());
        assert(ABSD_DOS1_ExitStatus() == 70);
        return 0;
    }
    if (mode == "good" || mode == "write-error") {
        put_text(0, "FreeDOS 1.3");
        put_text(160, "FreeCom version 0.85a");
    } else if (mode == "wrong") {
        put_text(0, "OtherDOS 1.3");
        put_text(160, "OtherCOM 0.1");
    } else {
        return 2;
    }
    put_text(320, "A:\\>");
    ABSD_DOS1_Observe();
    assert(output.empty());
    assert(ABSD_DOS1_ExitStatus() == 70);
    put_text(320, "A:\\>ver");
    ABSD_DOS1_Observe();
    assert(output.empty());
    assert(ABSD_DOS1_ExitStatus() == 70);
    put_text(480, mode == "wrong" ? "OtherCOM 0.1" : "FreeCom version 0.85a");
    put_text(640, "A:\\>");
    ABSD_DOS1_Observe();
    if (mode == "wrong") {
        assert(output.empty());
        assert(ABSD_DOS1_ExitStatus() == 70);
    } else if (mode == "write-error") {
        assert(output == "DOS1 ");
        ABSD_DOS1_Observe();
        assert(output == "DOS1 ");
        assert(ABSD_DOS1_ExitStatus() == 70);
        assert(!ABSD_DOS0_CanSucceed());
    } else {
        assert(output == "DOS1 VERIFIED\n");
        assert(ABSD_DOS1_ExitStatus() == 0);
        SDL_Event event{};
        assert(SDL_PollEvent(&event) == 1);
        assert(event.type == SDL_QUIT);
        assert(ABSD_DOS1_FlushGuestText());
        assert(errors.find("DOS1 VGA TEXT BEGIN\n") == 0);
        assert(errors.find("FreeDOS 1.3") != std::string::npos);
        assert(errors.find("FreeCom version 0.85a") != std::string::npos);
        assert(errors.find("A:\\>ver") != std::string::npos);
        assert(errors.find("A:\\>") != std::string::npos);
        assert(errors.find('\0') == std::string::npos);
        ABSD_DOS0_Fail();
        assert(ABSD_DOS1_ExitStatus() == 70);
        ABSD_DOS0_ForceEofQuit();
        assert(ABSD_DOS1_ExitStatus() == 70);
    }
    return 0;
}
