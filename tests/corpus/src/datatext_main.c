/* SPDX-License-Identifier: BSD-2-Clause */
/* Driver for datatext.S (data and a jump table inside .text). */
#include <stdio.h>

long datatext_sum(long n);
long datatext_pick(long i);

int main(void) {
    for (long n = 0; n <= 9; n++) printf("sum(%ld) = %ld\n", n, datatext_sum(n));
    for (long i = 0; i < 10; i++) printf("pick(%ld) = %ld\n", i, datatext_pick(i));
    return 0;
}
