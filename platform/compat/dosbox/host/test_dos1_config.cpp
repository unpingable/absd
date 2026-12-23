#include <cassert>
#include <string>

#include "config_file_absd.h"

int main() {
    ABSD_ConfigFile input("/not/a/host/config");
    assert(input.IsOpen());
    const char *expected[] = {
        "[autoexec]",
        "imgmount 0 Z:\\FDOS.IMG -t floppy -fs none",
        "boot -l a",
    };
    std::string line;
    for (const char *text : expected) {
        assert(input.ReadLine(line));
        assert(line == text);
    }
    assert(!input.ReadLine(line));
    assert(!input.Failed());
    return 0;
}
