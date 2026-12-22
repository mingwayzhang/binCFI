// SPDX-License-Identifier: BSD-2-Clause
// C++ microbenchmarks for binCFI's call/return overhead (scripts/retbench/run.py builds and
// runs them). Each section prints "<name> <seconds>"; the work is fixed, so the original
// and the rewritten program do the same thing. Built with -O2 -fno-inline-functions where a
// call must stay a call.
#include <algorithm>
#include <cstdio>
#include <ctime>
#include <functional>
#include <map>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

static double now() {
  timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec + ts.tv_nsec * 1e-9;
}

static volatile long sink;

struct Shape {
  virtual ~Shape() = default;
  virtual long area(long k) const = 0;
};
struct Sq : Shape {
  long s;
  explicit Sq(long s) : s(s) {}
  long area(long k) const override { return s * s + k; }
};
struct Rect : Shape {
  long w, h;
  Rect(long w, long h) : w(w), h(h) {}
  long area(long k) const override { return w * h - k; }
};

__attribute__((noinline)) static long leaf(long x) { return x * 3 + 1; }
__attribute__((noinline)) static long mid(long x) { return leaf(x) + leaf(x ^ 5); }
__attribute__((noinline)) static long top(long x) { return mid(x) + mid(x + 1); }

__attribute__((noinline)) static int depth(int n) {
  if (n == 0) throw std::runtime_error("bottom");
  return depth(n - 1) + 1;
}

template <class F> static void section(const char *name, F f) {
  double t = now();
  f();
  printf("%s %.4f\n", name, now() - t);
}

int main() {
  section("direct_calls", [] {
    long s = 0;
    for (long i = 0; i < 20000000; i++) s += top(i);
    sink = s;
  });
  section("virtual_calls", [] {
    std::vector<std::unique_ptr<Shape>> v;
    for (int i = 0; i < 64; i++) {
      if (i % 3) v.emplace_back(new Sq(i));
      else v.emplace_back(new Rect(i, i + 1));
    }
    long s = 0;
    for (int r = 0; r < 300000; r++)
      for (auto &p : v) s += p->area(r);
    sink = s;
  });
  section("std_function", [] {
    std::vector<std::function<long(long)>> fs = {[](long x) { return x + 1; }, [](long x) { return x * 2; },
                                                 [](long x) { return x - 3; }};
    long s = 0;
    for (long i = 0; i < 20000000; i++) s += fs[i % 3](i);
    sink = s;
  });
  section("ostringstream", [] {
    long s = 0;
    for (int i = 0; i < 300000; i++) {
      std::ostringstream os;
      os << "item " << i << ' ' << i * 0.5;
      s += os.str().size();
    }
    sink = s;
  });
  section("istringstream", [] {
    long s = 0;
    for (int i = 0; i < 300000; i++) {
      std::istringstream is("12 34.5 word 99");
      int a, d;
      double b;
      std::string c;
      is >> a >> b >> c >> d;
      s += a + d + c.size();
    }
    sink = s;
  });
  section("sort_comparator", [] {
    std::vector<int> v(2000000);
    unsigned x = 12345;
    for (auto &e : v) e = (x = x * 1103515245 + 12345) >> 8;
    std::sort(v.begin(), v.end(), [](int a, int b) { return (a % 1000) < (b % 1000) || ((a % 1000) == (b % 1000) && a < b); });
    sink = v[1000];
  });
  section("map_string", [] {
    std::map<std::string, int> m;
    for (int i = 0; i < 300000; i++) m[std::to_string(i * 7919L % 1000003)] = i;
    long s = 0;
    for (int i = 0; i < 300000; i++) {
      auto it = m.find(std::to_string(i));
      if (it != m.end()) s += it->second;
    }
    sink = s + m.size();
  });
  section("throw_catch", [] {
    long s = 0;
    for (int i = 0; i < 100000; i++) {
      try {
        depth(i % 20);
      } catch (const std::exception &e) {
        s++;
      }
    }
    sink = s;
  });
  section("vdso_time", [] {
    long s = 0;
    for (int i = 0; i < 5000000; i++) s += time(nullptr) & 1;
    sink = s;
  });
  return 0;
}
