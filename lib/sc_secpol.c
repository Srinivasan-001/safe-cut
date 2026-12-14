/* sc_secpol - see include/sc_secpol.h */
#include <dlfcn.h>
#include <errno.h>
#include <stddef.h>
#include "sc_secpol.h"

typedef uint32_t (*type_id_fn)(void);
typedef int (*transition_fn)(void *handle, const char *name, uint32_t flags);
typedef int (*policy_id_fn)(uint32_t *id);

static void *lib;
static type_id_fn    p_type_id;
static transition_fn p_transition;
static policy_id_fn  p_policy_id;

static int load(void)
{
    if (lib == NULL) {
        lib = dlopen("libsecpol.so.1", RTLD_NOW | RTLD_LOCAL);
        if (lib == NULL)
            return 0;
        p_type_id    = (type_id_fn)dlsym(lib, "secpol_type_id");
        p_transition = (transition_fn)dlsym(lib, "secpol_transition_type");
        p_policy_id  = (policy_id_fn)dlsym(lib, "secpol_get_policy_id");
    }
    return p_type_id != NULL && p_transition != NULL && p_policy_id != NULL;
}

int sc_secpol_active(void)
{
    uint32_t id = 0;
    return load() && p_policy_id(&id) == 0 && id != 0;
}

uint32_t sc_secpol_type(void)
{
    return load() ? p_type_id() : 0;
}

int sc_secpol_transition(const char *name)
{
    if (!sc_secpol_active())
        return 0;
    return p_transition(NULL, name, 0) == 0 ? 1 : -1;
}
