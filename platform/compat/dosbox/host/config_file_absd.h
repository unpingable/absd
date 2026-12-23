#ifndef ABSD_CONFIG_FILE_H
#define ABSD_CONFIG_FILE_H

#include <cstdio>
#include <string>

class ABSD_ConfigFile {
public:
    explicit ABSD_ConfigFile(const char *path);
    ~ABSD_ConfigFile();
    ABSD_ConfigFile(const ABSD_ConfigFile &) = delete;
    ABSD_ConfigFile &operator=(const ABSD_ConfigFile &) = delete;
#ifdef ABSD_DOS1_FIXTURE
    bool IsOpen() const { return true; }
#else
    bool IsOpen() const { return file != nullptr; }
#endif
    explicit operator bool() const { return IsOpen(); }
    bool Failed() const { return failed; }
    bool ReadLine(std::string &line);

private:
    FILE *file;
    bool failed;
    size_t line_index = 0;
};

#endif
