/*
 * Dynamic evidence: QuickJS double-fclose in ti_get_default_timezone
 * Reproduces the exact pattern from temporal/temporal.c lines 294-308
 *
 * Bug: When /etc/timezone contains only "\n", fclose(f) is called twice.
 * ASan catches this as a heap-use-after-free or double-free.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void pstrcpy(char *buf, size_t buf_size, const char *str)
{
    size_t len = strlen(str);
    if (len >= buf_size) len = buf_size - 1;
    memcpy(buf, str, len);
    buf[len] = '\0';
}

/*
 * Exact reproduction of temporal.c:272-308 (the /etc/timezone path only)
 * Instead of opening /etc/timezone, we open a temp file we control.
 */
static void ti_get_default_timezone_BUGGY(const char *fake_timezone_path,
                                           char *buf, size_t buf_size)
{
    /* ---- This is the exact code from temporal.c:293-308 ---- */
    {
        FILE *f = fopen(fake_timezone_path, "r");
        if (f) {
            char line[256];
            if (fgets(line, sizeof(line), f)) {
                size_t len = strlen(line);
                if (len > 0 && line[len - 1] == '\n')
                    line[len - 1] = '\0';
                fclose(f);            /* LINE 301: first fclose */
                if (line[0]) {
                    pstrcpy(buf, buf_size, line);
                    return;            /* OK path - single close */
                }
            }
            fclose(f);                /* LINE 307: DOUBLE FCLOSE when line[0]=='\0' */
        }
    }
    pstrcpy(buf, buf_size, "UTC");
}

int main(void)
{
    char buf[256];

    printf("=== Venom Dynamic Evidence: QuickJS Double fclose ===\n\n");

    /* Create a temp file containing just "\n" to trigger the bug */
    char tmppath[] = "/tmp/venom-repro-tz-XXXXXX";
    int fd = mkstemp(tmppath);
    if (fd < 0) { perror("mkstemp"); return 1; }
    write(fd, "\n", 1);
    close(fd);

    /* Test 1: Trigger the double-fclose with "\n"-only file */
    printf("[TEST 1] /etc/timezone contains only \"\\n\"\n");
    printf("  Created temp file: %s (content: \"\\n\")\n", tmppath);
    printf("  Calling ti_get_default_timezone_BUGGY()...\n");
    fflush(stdout);

    ti_get_default_timezone_BUGGY(tmppath, buf, sizeof(buf));
    printf("  Returned: \"%s\"\n\n", buf);

    /* Test 2: Normal operation - file contains "America/Chicago\n" */
    FILE *f2 = fopen(tmppath, "w");
    fprintf(f2, "America/Chicago\n");
    fclose(f2);

    printf("[TEST 2] /etc/timezone contains \"America/Chicago\\n\" (normal)\n");
    printf("  Calling ti_get_default_timezone_BUGGY()...\n");
    fflush(stdout);

    ti_get_default_timezone_BUGGY(tmppath, buf, sizeof(buf));
    printf("  Returned: \"%s\"\n\n", buf);

    /* Test 3: Empty file - fgets returns NULL, only one fclose */
    f2 = fopen(tmppath, "w");
    fclose(f2);

    printf("[TEST 3] /etc/timezone is empty (fgets fails, single fclose)\n");
    printf("  Calling ti_get_default_timezone_BUGGY()...\n");
    fflush(stdout);

    ti_get_default_timezone_BUGGY(tmppath, buf, sizeof(buf));
    printf("  Returned: \"%s\"\n\n", buf);

    unlink(tmppath);
    return 0;
}
