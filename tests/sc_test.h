/* sc_test.h - tiny dependency-free test harness (runs on the QNX target). */
#ifndef SC_TEST_H
#define SC_TEST_H

#include <stdio.h>

static int sc_tests_run, sc_tests_failed;

#define SC_CHECK(cond)                                                          \
    do {                                                                        \
        if (!(cond)) {                                                          \
            printf("    FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);          \
            return 1;                                                           \
        }                                                                       \
    } while (0)

#define SC_RUN(test_fn)                                                         \
    do {                                                                        \
        sc_tests_run++;                                                         \
        if (test_fn()) { sc_tests_failed++; printf("[FAIL] %s\n", #test_fn); }  \
        else           { printf("[PASS] %s\n", #test_fn); }                     \
    } while (0)

#define SC_SUMMARY()                                                            \
    (printf("%d/%d tests passed\n", sc_tests_run - sc_tests_failed,            \
            sc_tests_run), sc_tests_failed ? 1 : 0)

#endif /* SC_TEST_H */
