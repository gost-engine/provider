/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on gost_lsan.h of gost-engine
 * (https://github.com/gost-engine/engine), commit 9ce8fc8.
 */

/*
 * Leak check before the module is unloaded.
 *
 * LeakSanitizer looks for leaks when the process exits. OpenSSL has unloaded
 * the module by then, and the report has "<unknown module>" instead of the
 * functions and lines of the module. One more check, at the end of the
 * teardown, prints them. It does not stop the program: the check at the exit
 * finds the same leaks and makes the exit code.
 *
 * Does nothing without AddressSanitizer. NOT part of the public API and not
 * installed.
 */

#ifndef GOST_LSAN_H
#define GOST_LSAN_H

/* GCC defines __SANITIZE_ADDRESS__, not all the versions of clang do */
#if defined(__linux__)
# if defined(__SANITIZE_ADDRESS__)
#  define GOST_LSAN
# elif defined(__has_feature)
#  if __has_feature(address_sanitizer)
#   define GOST_LSAN
#  endif
# endif
#endif

#ifdef GOST_LSAN
# include <sanitizer/lsan_interface.h>
# define GOST_LEAK_CHECK() ((void)__lsan_do_recoverable_leak_check())
#else
# define GOST_LEAK_CHECK() ((void)0)
#endif

#endif /* GOST_LSAN_H */
