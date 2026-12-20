/* SPDX-License-Identifier: BSD-2-Clause */
/* dlopen/dlsym/dlclose of a plugin in the current directory, with a callback both ways. */
#include <dlfcn.h>
#include <stdio.h>

static int square_plus_one(int v) { return v * v + 1; }

int main(void) {
    void *h = dlopen("./libplugin.so", RTLD_NOW | RTLD_LOCAL);
    if (!h) {
        printf("dlopen failed: %s\n", dlerror());
        return 1;
    }
    const char *(*name)(void) = (const char *(*)(void))dlsym(h, "plugin_name");
    int (*scale)(int) = (int (*)(int))dlsym(h, "plugin_scale");
    int (*apply)(int (*)(int), int) = (int (*)(int (*)(int), int))dlsym(h, "plugin_apply");
    if (!name || !scale || !apply) {
        printf("dlsym failed\n");
        return 1;
    }
    printf("plugin: %s\n", name());
    for (int i = 0; i < 4; i++) printf("scale(%d)=%d apply(%d)=%d\n", i, scale(i), i, apply(square_plus_one, i));
    printf("dlclose: %d\n", dlclose(h));
    return 0;
}
