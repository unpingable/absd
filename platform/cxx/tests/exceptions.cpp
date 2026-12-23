#include <cstdio>
#include <map>
#include <string>
#include <typeinfo>
#include <vector>

struct Trace {
    const char *name;
    explicit Trace(const char *label) : name(label) {
        std::printf("construct %s\n", name);
    }
    ~Trace() { std::printf("destroy %s\n", name); }
};

Trace global("global");

struct Base {
    virtual ~Base() = default;
};
struct Derived : Base {
    std::string word;
    explicit Derived(const char *value) : word(value) {}
};

[[gnu::noinline]] bool check_rtti(Base &base) {
    auto *derived = dynamic_cast<Derived *>(&base);
    return derived && typeid(base) == typeid(Derived) &&
           derived->word == "ABSD";
}

[[gnu::noinline]] void raise(const std::string &word) {
    Trace inner("inner");
    throw word;
}

[[gnu::noinline]] void relay(const std::string &word) {
    Trace outer("outer");
    try {
        raise(word);
    } catch (...) {
        std::puts("rethrow");
        throw;
    }
}

int main() {
    static Trace local("local");
    Derived object("ABSD");
    Base plain;
    if (!check_rtti(object) || check_rtti(plain))
        return 1;
    std::puts("rtti ok");

    std::vector<std::string> values{object.word, "C++"};
    std::map<std::string, std::string> lookup{{values.at(0), values.at(1)}};
    try {
        relay(values.front() + " " + lookup.at("ABSD"));
    } catch (const std::string &message) {
        if (message != "ABSD C++")
            return 2;
        std::printf("caught %s\n", message.c_str());
        return 0;
    }
    return 3;
}
