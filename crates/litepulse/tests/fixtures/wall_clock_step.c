// A test-only preload library that steps the wall clock of one process.
//
// CLOCK_REALTIME readings are shifted by the whole number of seconds stored
// in the file named by LITEPULSE_WALL_OFFSET_FILE, read again on every call,
// so a test can step the clock forward or back while the process runs. The
// monotonic clocks are untouched, as they are by a real wall-clock step.
//
// Build: cc -shared -fPIC -O2 -o wall_clock_step.so wall_clock_step.c -ldl
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

static long wall_offset(void) {
    const char *path = getenv("LITEPULSE_WALL_OFFSET_FILE");
    if (path == NULL) {
        return 0;
    }
    int file = open(path, O_RDONLY | O_CLOEXEC);
    if (file < 0) {
        return 0;
    }
    // A signed decimal number of seconds: sign, 19 digits, newline.
    char text[24] = {0};
    ssize_t length = read(file, text, sizeof text - 1);
    close(file);
    return length > 0 ? strtol(text, NULL, 10) : 0;
}

int clock_gettime(clockid_t clock, struct timespec *now) {
    static int (*real)(clockid_t, struct timespec *);
    if (real == NULL) {
        real = (int (*)(clockid_t, struct timespec *))dlsym(RTLD_NEXT, "clock_gettime");
    }
    int result = real(clock, now);
    if (result == 0 && (clock == CLOCK_REALTIME || clock == CLOCK_REALTIME_COARSE)) {
        now->tv_sec += wall_offset();
    }
    return result;
}
