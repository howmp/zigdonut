#include <stdio.h>

static __thread int tls_value = 7;

int main(void) {
    tls_value += 1;
    printf("hello arm64 tls=%d\n", tls_value);
    return 0;
}
