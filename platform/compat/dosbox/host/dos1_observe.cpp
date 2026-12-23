#include "dos1_observe.h"

#include <absd/runtime.h>
#include <string>

namespace {
bool complete;
std::string evidence;

bool write_stderr(const char *bytes, size_t length) {
    size_t offset = 0;
    while (offset < length) {
        ptrdiff_t written = __absd_std_stderr_write(reinterpret_cast<const unsigned char *>(bytes) + offset,
                                                    length - offset);
        if (written <= 0 || static_cast<size_t>(written) > length - offset) return false;
        offset += static_cast<size_t>(written);
    }
    return true;
}
}

void ABSD_DOS1_Observe(void) {
    if (complete || !ABSD_DOS0_CanSucceed()) return;
    unsigned char cells[4000];
    MEM_BlockRead(0xb8000, cells, sizeof(cells));
    char text[4001] = {};
    for (unsigned offset = 0; offset < 4000; offset += 2) text[offset / 2] = cells[offset];
    text[4000] = 0;
    evidence.assign(text, 4000);
    const std::string &screen = evidence;
    size_t kernel = screen.find("FreeDOS");
    if (kernel == std::string::npos) return;
    size_t command = screen.find("A:\\>ver", kernel + 7);
    if (command == std::string::npos) return;
    size_t response = screen.find("FreeCom version", command + 6);
    if (response == std::string::npos) return;
    if (screen.find("A:\\>", response + 15) == std::string::npos) return;
    static const char marker[] = "DOS1 VERIFIED\n";
    size_t offset = 0;
    while (offset < sizeof(marker) - 1) {
        ptrdiff_t written = __absd_std_write(reinterpret_cast<const unsigned char *>(marker) + offset,
                                             sizeof(marker) - 1 - offset);
        if (written <= 0 || static_cast<size_t>(written) > sizeof(marker) - 1 - offset) {
            ABSD_DOS0_Fail();
            return;
        }
        offset += static_cast<size_t>(written);
    }
    SDL_Event quit{};
    quit.type = SDL_QUIT;
    if (SDL_PushEvent(&quit) != 0) return;
    complete = true;
}

bool ABSD_DOS1_FlushGuestText(void) {
    static const char heading[] = "DOS1 VGA TEXT BEGIN\n";
    bool ok = write_stderr(heading, sizeof(heading) - 1);
    for (size_t row = 0; row < 25 && ok; row++) {
        size_t end = 80;
        while (end > 0) {
            size_t index = row * 80 + end - 1;
            char value = index < evidence.size() ? evidence[index] : ' ';
            if (value != '\0' && value != ' ') break;
            end--;
        }
        char line[81];
        for (size_t column = 0; column < end; column++) {
            char value = evidence[row * 80 + column];
            line[column] = value == '\0' ? ' ' : value;
        }
        line[end] = '\n';
        ok = write_stderr(line, end + 1);
    }
    if (!ok) ABSD_DOS0_Fail();
    return ok;
}

int ABSD_DOS1_ExitStatus(void) { return complete && ABSD_DOS0_CanSucceed() ? 0 : 70; }
