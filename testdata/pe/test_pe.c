#include <stdio.h>

static __thread int tls_value = 7;

int main(void) {
    tls_value += 1;
    printf("test pe tls=%d\n", tls_value);
    return tls_value == 8 ? 0 : 1;
}
