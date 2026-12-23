#include <cstdio>
#include <sstream>
#include <string>

struct Base {
    virtual ~Base() = default;
};
struct Derived : Base {};

struct Trace {
    int id;
    explicit Trace(int value) : id(value) { std::printf("ctor=%d\n", id); }
    ~Trace() { std::printf("dtor=%d\n", id); }
};

void inner() {
    Trace trace(1);
    throw 7;
}

void outer() {
    Trace trace(2);
    try {
        inner();
    } catch (...) {
        Trace trace(3);
        throw;
    }
}

struct Other : Base {};

int main() {
    Derived derived;
    Other other;
    Base *base = &derived;
    Base *other_base = &other;
    Base *null_base = nullptr;
    Derived *cast = dynamic_cast<Derived *>(base);
    Derived *null = dynamic_cast<Derived *>(null_base);
    Derived *wrong = dynamic_cast<Derived *>(other_base);
    std::printf("cast=%d null=%d wrong=%d\n", cast == &derived,
                null == nullptr, wrong != nullptr);
    try {
        outer();
    } catch (int value) {
        std::ostringstream text;
        text << "caught=" << value << " cast=" << (cast == &derived)
             << " null=" << (null == nullptr) << " wrong=" << (wrong != nullptr);
        std::printf("%s\n", text.str().c_str());
        return text.str() == "caught=7 cast=1 null=1 wrong=0" ? 0 : 1;
    }
    return 2;
}
