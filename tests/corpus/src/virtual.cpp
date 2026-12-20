/* SPDX-License-Identifier: BSD-2-Clause */
// Virtual calls, multiple inheritance (thunks), std::function and lambdas, algorithm callbacks.
#include <algorithm>
#include <cstdio>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

struct Shape {
    virtual ~Shape() = default;
    virtual double area() const = 0;
    virtual const char *name() const = 0;
};

struct Rect : Shape {
    double w, h;
    Rect(double w_, double h_) : w(w_), h(h_) {}
    double area() const override { return w * h; }
    const char *name() const override { return "rect"; }
};

struct Circle : Shape {
    double r;
    explicit Circle(double r_) : r(r_) {}
    double area() const override { return 3.14159265358979 * r * r; }
    const char *name() const override { return "circle"; }
};

struct Named {
    virtual ~Named() = default;
    virtual std::string label() const { return "named"; }
};

// Multiple inheritance: calls through the second base go via an adjustor thunk.
struct Square : Rect, Named {
    explicit Square(double s) : Rect(s, s) {}
    const char *name() const override { return "square"; }
    std::string label() const override { return std::string("square-") + std::to_string(static_cast<int>(w)); }
};

int main() {
    std::vector<std::unique_ptr<Shape>> shapes;
    shapes.emplace_back(new Rect(3, 4));
    shapes.emplace_back(new Circle(1.5));
    shapes.emplace_back(new Square(5));
    for (const auto &s : shapes) std::printf("%-6s area=%.3f\n", s->name(), s->area());

    Square sq(7);
    const Named &n = sq;
    std::printf("label via second base: %s\n", n.label().c_str());

    std::sort(shapes.begin(), shapes.end(), [](const auto &a, const auto &b) { return a->area() < b->area(); });
    std::printf("sorted:");
    for (const auto &s : shapes) std::printf(" %s", s->name());
    std::printf("\n");

    std::map<std::string, std::function<int(int, int)>> ops{
        {"add", [](int a, int b) { return a + b; }},
        {"max", [](int a, int b) { return std::max(a, b); }},
        {"pow", [](int a, int b) { int r = 1; while (b--) r *= a; return r; }},
    };
    for (const auto &[k, f] : ops) std::printf("%s(3,4)=%d\n", k.c_str(), f(3, 4));
    return 0;
}
