/*
 * Minimal Windows shellcode runner used by test-win.
 *
 * The shellcode is copied into RWX memory and invoked on a worker thread so
 * the .NET loader can return its status code. The thread exits the whole
 * process with ExitProcess() as soon as the shellcode returns:
 *
 *   - The worker must not start at the shellcode itself. The envelope's
 *     `call`/`pop` trampoline needs a real return address, and returning
 *     loaders use it. call_shellcode() provides that frame.
 *   - The worker must not return normally either. On Win7 x86, after the
 *     hosted CLR has been stopped by dotnetloader, normal thread teardown can
 *     block forever in loader detach. Exiting the process from the worker
 *     avoids that teardown entirely (dotnetdebugXX.exe does the same via
 *     ExitProcess).
 *
 * PE loaders usually call ExitProcess themselves; in that case
 * "[runner] thread exit" is not printed and the process exit code is the
 * payload's code.
 *
 * usage: runnerXX.exe <shellcode.sc> [args...]
 */

#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define RUNNER_TIMEOUT_MS 30000

typedef unsigned int (*shellcode_fn)(void);

static volatile DWORD g_shellcode_status;

static DWORD WINAPI call_shellcode(LPVOID param) {
    shellcode_fn fn = (shellcode_fn)param;

    /*
     * The result must be observed after the call. Without this volatile
     * store the compiler turns `return fn()` into a tail jump, so the
     * shellcode would see its caller's return address instead of ours.
     */
    DWORD code = (DWORD)fn();
    g_shellcode_status = code;

    fprintf(stderr, "[runner] thread exit %lu\n", code);
    fflush(stderr);
    ExitProcess(code);
    return code;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <shellcode.sc> [args...]\n", argv[0]);
        return 1;
    }

    FILE *f = fopen(argv[1], "rb");
    if (!f) {
        perror("fopen");
        return 2;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return 2;
    }
    long len = ftell(f);
    if (len <= 0) {
        fclose(f);
        return 3;
    }
    if (fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return 2;
    }

    unsigned char *buf = (unsigned char *)malloc((size_t)len);
    if (!buf) {
        fclose(f);
        return 3;
    }
    if (fread(buf, 1, (size_t)len, f) != (size_t)len) {
        fclose(f);
        free(buf);
        return 4;
    }
    fclose(f);

    void *mem = VirtualAlloc(NULL, (SIZE_T)len, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!mem) {
        fprintf(stderr, "VirtualAlloc failed: %lu\n", GetLastError());
        free(buf);
        return 5;
    }
    memcpy(mem, buf, (size_t)len);
    free(buf);

    if (!FlushInstructionCache(GetCurrentProcess(), mem, (SIZE_T)len)) {
        fprintf(stderr, "FlushInstructionCache failed: %lu\n", GetLastError());
        return 7;
    }

    fprintf(stderr, "[runner] shellcode at %p len %ld\n", mem, len);
    fflush(stderr);

#if defined(__aarch64__) || defined(_M_ARM64)
    /* Force the ARM64 test image off its preferred base so base relocations
     * are applied instead of becoming zero-delta no-ops. */
    void *blocked = VirtualAlloc((void *)(uintptr_t)0x140000000ULL, 0x10000,
                                 MEM_RESERVE, PAGE_NOACCESS);
    fprintf(stderr, "[runner] preferred image base unavailable for relocation test (%s)\n",
            blocked ? "reserved" : "already occupied");
    fflush(stderr);
#endif

    HANDLE th = CreateThread(NULL, 0, call_shellcode, mem, 0, NULL);
    if (!th) {
        fprintf(stderr, "CreateThread failed: %lu\n", GetLastError());
        return 6;
    }

    DWORD wait = WaitForSingleObject(th, RUNNER_TIMEOUT_MS);
    if (wait == WAIT_TIMEOUT) {
        fprintf(stderr, "[runner] timeout after %d ms\n", RUNNER_TIMEOUT_MS);
        TerminateProcess(GetCurrentProcess(), 124);
    }

    /* The worker exits the process; reaching here means it did not start. */
    fprintf(stderr, "[runner] worker did not exit the process (wait %lu)\n", wait);
    fflush(stderr);
    return 125;
}
