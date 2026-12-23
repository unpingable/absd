#include "config_file_absd.h"

#include <cstring>

ABSD_ConfigFile::ABSD_ConfigFile(const char *path) : file(nullptr), failed(false) {
#ifdef ABSD_DOS1_FIXTURE
    (void)path;
#else
    file = std::fopen(path, "r");
#endif
}

ABSD_ConfigFile::~ABSD_ConfigFile() {
    if (file) std::fclose(file);
}

bool ABSD_ConfigFile::ReadLine(std::string &line) {
#ifdef ABSD_DOS1_FIXTURE
    static const char *const startup[] = {
        "[autoexec]",
        "imgmount 0 Z:\\FDOS.IMG -t floppy -fs none",
        "boot -l a",
    };
    if (line_index < sizeof(startup) / sizeof(startup[0])) {
        line = startup[line_index++];
        return true;
    }
    return false;
#else
    char buffer[4096];
    if (!file) {
        failed = true;
        return false;
    }
    if (!std::fgets(buffer, sizeof(buffer), file)) {
        failed = std::ferror(file) != 0;
        return false;
    }
    if (!std::strchr(buffer, '\n') && !std::feof(file)) {
        failed = true;
        return false;
    }
    line.assign(buffer);
    if (line.back() == '\n') line.pop_back();
    return true;
#endif
}
