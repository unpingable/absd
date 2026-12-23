#include <cassert>
#include <cstdio>
#include <string>

#include "config_file_absd.h"

static void write_file(const std::string &path, const std::string &data) {
    FILE *file = std::fopen(path.c_str(), "w");
    assert(file != nullptr);
    assert(std::fwrite(data.data(), 1, data.size(), file) == data.size());
    assert(std::fclose(file) == 0);
}

int main(int argc, char **argv) {
    assert(argc == 2);
    const std::string base = argv[1];
    const std::string valid = base + "/valid.conf";
    {
        ABSD_ConfigFile input(valid.c_str());
        assert(!input.IsOpen());
        assert(!input.Failed());
    }
    write_file(valid, "[sdl]\nfullscreen=false\nlast");
    {
        ABSD_ConfigFile input(valid.c_str());
        assert(input.IsOpen());
        std::string line;
        for (const char *expected : {"[sdl]", "fullscreen=false", "last"}) {
            assert(input.ReadLine(line));
            assert(line == expected);
        }
        assert(!input.ReadLine(line));
        assert(!input.Failed());
    }
    const std::string overlong = base + "/overlong.conf";
    write_file(overlong, std::string(4096, 'x') + "\n");
    {
        ABSD_ConfigFile input(overlong.c_str());
        assert(input.IsOpen());
        std::string line;
        assert(!input.ReadLine(line));
        assert(input.Failed());
    }
    return 0;
}
