#include "dos0_observe.h"

#include <absd/runtime.h>
#include <cerrno>
#include <cstring>
#include <cxxabi.h>
#include <exception>
#include <string>

#include "dos0_com.h"
#include "mem.h"

namespace {
bool selected;
bool capture;
bool terminated;
bool failed;
bool forced_quit;
uint16_t fixture_psp;
int guest_exit;
std::string startup_log;

[[noreturn]] void terminate() {
    std::type_info *type = __cxxabiv1::__cxa_current_exception_type();
    ABSD_DOS0_Log("terminate: ");
    ABSD_DOS0_Log(type ? type->name() : "no active exception");
    ABSD_DOS0_Log("\n");
    ABSD_DOS0_Fail();
    ABSD_DOS0_FlushLogs();
    __absd_std_exit(134);
}
}

void ABSD_DOS0_InstallFailureHooks(void) { std::set_terminate(terminate); }

void ABSD_DOS0_Started(uint16_t psp) {
    unsigned char loaded[sizeof(dos0_com)];
    MEM_BlockRead(PhysMake(psp, 0x100), loaded, sizeof(loaded));
    if (std::memcmp(loaded, dos0_com, sizeof(loaded)) != 0) {
        if (selected && !terminated) failed = true;
        return;
    }
    if (selected || terminated) {
        failed = true;
        return;
    }
    selected = true;
    fixture_psp = psp;
    capture = true;
}

void ABSD_DOS0_End(uint16_t psp, unsigned char status, int tsr) {
    if (!capture) return;
    if (psp != fixture_psp) {
        failed = true;
        return;
    }
    capture = false;
    terminated = true;
    guest_exit = status;
    if (status != 0 || tsr) failed = true;
}

bool ABSD_DOS0_CaptureActive(void) { return capture; }

bool ABSD_DOS0_Write(uint16_t psp, const unsigned char *data, unsigned short size) {
    if (!capture) return true;
    if (psp != fixture_psp) {
        failed = true;
        return true;
    }
    size_t offset = 0;
    while (offset < size) {
        ptrdiff_t result = __absd_std_write(data + offset, size - offset);
        if (result <= 0 || static_cast<size_t>(result) > size - offset) {
            ABSD_DOS0_Fail();
            return false;
        }
        offset += static_cast<size_t>(result);
    }
    return true;
}

void ABSD_DOS0_Log(const char *text) {
    if (text) ABSD_DOS0_Log(std::string(text));
}

void ABSD_DOS0_Log(const std::string &text) {
    if (startup_log.size() >= 4096) return;
    size_t remaining = 4096 - startup_log.size();
    startup_log.append(text, 0, remaining);
}

void ABSD_DOS0_FlushLogs(void) {
    size_t offset = 0;
    while (offset < startup_log.size()) {
        ptrdiff_t result = __absd_std_stderr_write(
            reinterpret_cast<const unsigned char *>(startup_log.data()) + offset, startup_log.size() - offset);
        if (result <= 0) return;
        offset += static_cast<size_t>(result);
    }
}

void ABSD_DOS0_Fail(void) { failed = true; }

void ABSD_DOS0_ForceEofQuit(void) { forced_quit = true; }

bool ABSD_DOS0_CanSucceed(void) { return !failed && !forced_quit; }

int ABSD_DOS0_RefuseExec(const char *program, const char *path, const char *sentinel) {
    (void)program;
    (void)path;
    (void)sentinel;
    errno = ENOSYS;
    return -1;
}

int ABSD_DOS0_ExitStatus(void) {
    return failed || forced_quit || !selected || !terminated || guest_exit != 0 ? 70 : 0;
}
