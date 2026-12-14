/*
 * sc_secpol - optional QNX security-policy support, loaded at run time.
 *
 * libsecpol is only shipped as a shared library and a policy is only in force
 * on images built with --secpol; the same binaries must run on both kinds of
 * image, so the library is opened with dlopen() and every function reports
 * "no policy" when it is absent.
 */
#ifndef SC_SECPOL_H
#define SC_SECPOL_H

#include <stdint.h>

/* 1 if a security policy is in force, 0 if not. */
int sc_secpol_active(void);

/* Current process type id (0 = none / no policy). */
uint32_t sc_secpol_type(void);

/* Switch to the type derived from the current type and 'name'
 * (derive_type rule). Returns 1 if switched, 0 if no policy is in force,
 * -1 (errno set) if a policy is in force and the switch failed. */
int sc_secpol_transition(const char *name);

#endif
