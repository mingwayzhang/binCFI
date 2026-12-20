/* SPDX-License-Identifier: BSD-2-Clause */
// C++ exceptions: landing pads, unwinding through several frames, destructors, rethrow,
// exceptions crossing a std::function callback, and catch-all.
#include <cstdio>
#include <functional>
#include <stdexcept>
#include <string>

struct Guard {
    const char *name;
    explicit Guard(const char *n) : name(n) {}
    ~Guard() { std::printf("  ~Guard(%s)\n", name); }
};

struct MyError : std::runtime_error {
    int code;
    MyError(const std::string &m, int c) : std::runtime_error(m), code(c) {}
};

__attribute__((noinline)) static int level3(int x) {
    Guard g("level3");
    if (x % 3 == 0) throw MyError("divisible by three", x);
    if (x % 5 == 0) throw std::out_of_range("divisible by five");
    if (x % 7 == 0) throw 42;
    return x * 2;
}

__attribute__((noinline)) static int level2(int x) {
    Guard g("level2");
    return level3(x) + 1;
}

__attribute__((noinline)) static int level1(int x) {
    try {
        return level2(x);
    } catch (const MyError &e) {
        std::printf("  level1 caught MyError(%s, %d), rethrowing\n", e.what(), e.code);
        throw;
    }
}

static int via_callback(const std::function<int(int)> &f, int x) { return f(x); }

int main() {
    for (int x = 1; x <= 8; x++) {
        std::printf("x=%d\n", x);
        try {
            std::printf("  result %d\n", level1(x));
        } catch (const MyError &e) {
            std::printf("  main caught MyError code=%d\n", e.code);
        } catch (const std::exception &e) {
            std::printf("  main caught std::exception: %s\n", e.what());
        } catch (...) {
            std::printf("  main caught something else\n");
        }
    }
    try {
        via_callback([](int v) -> int { if (v > 1) throw std::runtime_error("from lambda"); return v; }, 2);
    } catch (const std::runtime_error &e) {
        std::printf("caught through std::function: %s\n", e.what());
    }
    return 0;
}
