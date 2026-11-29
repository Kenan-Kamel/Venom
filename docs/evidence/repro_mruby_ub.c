/*
 * Dynamic evidence: mruby NULL pointer arithmetic UB
 * Reproduces the exact pattern from src/string.c lines 3553 and 3861
 *
 * Bug: NULL + len is computed BEFORE the NULL check.
 * Per C11 §6.5.6¶8, pointer arithmetic on NULL is undefined behavior.
 * UBSan catches this; under -O2 without UBSan, the compiler may
 * eliminate the NULL check entirely.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdint.h>

/* ---- Exact reproduction of mruby string.c:3549-3571 ---- */

typedef long mrb_int;

/* This is the BUGGY version from mruby string.c line 3550 */
static mrb_int
mrb_str_len_to_integer_BUGGY(const char *str, size_t len, mrb_int base, int badcheck)
{
    const char *p = str;
    const char *pend = str + len;   /* LINE 3553: UB if str == NULL */
    char sign = 1;
    mrb_int n = 0;

    if (!p) {                        /* LINE 3568: NULL check AFTER UB */
        printf("  [NULL check reached - returning 0]\n");
        return 0;
    }

    while (p < pend && isspace((unsigned char)*p))
        p++;

    if (p[0] == '-') { sign = -1; p++; }
    else if (p[0] == '+') { p++; }

    while (p < pend) {
        int c = *p;
        if (c >= '0' && c <= '9') n = n * base + (c - '0');
        else break;
        p++;
    }
    return sign * n;
}

/* ---- Exact reproduction of mruby string.c:3854-3870 ---- */

/* This is the BUGGY version from mruby string.c line 3855 */
static double
mrb_str_len_to_dbl_BUGGY(const char *s, size_t len)
{
    const char *p = s;
    const char *pend = p + len;     /* LINE 3861: UB if s == NULL */
    double d = 0.0;

    if (!p) return 0.0;             /* LINE 3870: NULL check AFTER UB */

    while (p < pend && isspace((unsigned char)*p)) p++;

    /* simplified: just parse digits */
    while (p < pend && *p >= '0' && *p <= '9') {
        d = d * 10.0 + (*p - '0');
        p++;
    }
    return d;
}

/* ---- Show what -O2 does to the NULL check ---- */

/*
 * Under -O2, the compiler sees str + len and may conclude str != NULL.
 * This version shows the effect: the NULL check is "dead code" after UB.
 */

int main(void)
{
    printf("=== Venom Dynamic Evidence: mruby NULL Pointer Arithmetic UB ===\n\n");

    /* Test 1: mrb_str_len_to_integer with NULL */
    printf("[TEST 1] mrb_str_len_to_integer(NULL, len=5, base=10)\n");
    printf("  Calling with str=NULL, len=5...\n");
    fflush(stdout);

    mrb_int result1 = mrb_str_len_to_integer_BUGGY(NULL, 5, 10, 0);
    printf("  Result: %ld\n\n", result1);

    /* Test 2: mrb_str_len_to_dbl with NULL */
    printf("[TEST 2] mrb_str_len_to_dbl(NULL, len=5)\n");
    printf("  Calling with s=NULL, len=5...\n");
    fflush(stdout);

    double result2 = mrb_str_len_to_dbl_BUGGY(NULL, 5);
    printf("  Result: %f\n\n", result2);

    /* Test 3: Show it works fine with valid input */
    printf("[TEST 3] Normal operation (non-NULL input)\n");
    mrb_int r3 = mrb_str_len_to_integer_BUGGY("42", 2, 10, 0);
    double r4 = mrb_str_len_to_dbl_BUGGY("3.14", 4);
    printf("  to_integer(\"42\") = %ld\n", r3);
    printf("  to_dbl(\"3.14\") = %f\n", r4);

    return 0;
}
