#include <cstdio>
#include <cstdlib>
#include <exception>

static bool unwound;

struct Cleanup {
    ~Cleanup() { unwound = true; }
};

[[gnu::noinline, noreturn]] static void throw_with_cleanup() {
    Cleanup cleanup;
    throw 42;
}

#ifdef ABSD_TEST_QSORT
extern "C" int compare(const void *, const void *) {
    throw_with_cleanup();
}
#endif

int main() {
    std::set_terminate([] {
        if (unwound)
            std::_Exit(12);
        if (std::puts("terminate before cleanup") < 0 || std::fflush(stdout) != 0)
            std::_Exit(14);
        std::abort();
    });
#ifdef ABSD_TEST_QSORT
    int values[] = {2, 1};
    try {
        std::qsort(values, 2, sizeof(values[0]), compare);
    } catch (int) {
        return unwound ? 11 : 10;
    }
    return 13;
#else
    throw_with_cleanup();
#endif
}
