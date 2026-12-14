/*
 * sc_launchd - SAFE-CUT privilege-separated launcher (see include/sc_launchd.h).
 *
 * Install once as root into a root-owned location, then start it with the
 * deploy directory (owned by the operator):
 *   mkdir -p /data/var/safecut && cp sc_launchd /data/var/safecut/ &&
 *   chmod 755 /data/var/safecut /data/var/safecut/sc_launchd
 *   /data/var/safecut/sc_launchd -d /data/home/qnxuser/safecut
 * Unprivileged test mode (no root): ./sc_launchd -d "$PWD" [-f]
 *
 * Root code never runs anything from the operator's tree as root, never
 * follows a path the operator controls with root rights (every operation is
 * relative to a verified directory descriptor, with the operator's or the
 * response manager's identity where possible), and accepts only fixed-format
 * requests authorised from kernel-reported credentials:
 *   operator (owner of the deploy dir): START STOP RESET_AUDIT REGISTER ATTACK
 *   the response manager (pid and uid):  KILL of an unregistered helper
 *   anyone:                              STATUS
 */
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/dispatch.h>
#include <sys/iomsg.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include "sc_common.h"
#include "sc_guard.h"
#include "sc_launchd.h"
#include "sc_revtab.h"
#include "sc_secpol.h"

static int            privileged;
static int            learning;                 /* -L: policy-LEARNING image (see main) */
static uid_t          operator_uid;
static gid_t          operator_gid;
static int            dirfd_ = -1;              /* verified deploy directory */
static int            statefd = -1;             /* root-owned state dir (privileged) */
static char           dir[256];                 /* its path, for execv only */
static sc_reg_slot_t *reg;                      /* registry, written only here */
static pid_t          child[SC_NODE_COUNT];
static volatile sig_atomic_t terminate;

/* deferred reply for ATTACK (the probe talks to us while it runs) */
static rcvid_t        attack_rcvid;
static pid_t          attack_pid;
static uint64_t       attack_deadline;

static void lg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void lg(const char *fmt, ...)
{
    va_list ap;
    uint64_t now = sc_now_ns();
    printf("[%6llu.%03llu] sc_launchd: ", (unsigned long long)(now / 1000000000ull),
           (unsigned long long)((now / 1000000ull) % 1000ull));
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    putchar('\n');
    fflush(stdout);
}

static uid_t node_uid(sc_node_t n)
{
    return privileged ? (uid_t)(SC_UID_BASE + (unsigned)n) : getuid();
}

static int is_client_only(sc_node_t n)
{
    return n == SC_NODE_SENSOR || n == SC_NODE_TCU || n == SC_NODE_INFOTAIN || n == SC_NODE_IDS;
}

/* Temporarily act as uid/gid (no supplementary groups); restore() returns to
 * root. Failing to restore is fatal (fail closed). */
static int become(uid_t uid, gid_t gid)
{
    if (!privileged)
        return 0;
    if (setgroups(0, NULL) == -1 || setegid(gid) == -1 || seteuid(uid) == -1) {
        if (seteuid(0) == -1 || setegid(0) == -1)
            _exit(1);
        return -1;
    }
    return 0;
}

static void restore(void)
{
    if (privileged && (seteuid(0) == -1 || setegid(0) == -1))
        _exit(1);
}

/* Remove any squatted object, create it exclusively, size it, hand it to its writer. */
static int make_shm(const char *name, size_t size, uid_t uid, gid_t gid, mode_t mode)
{
    int fd = -1;
    for (int i = 0; i < 3 && fd == -1; i++) {
        shm_unlink(name);
        fd = shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
    }
    if (fd == -1) {
        lg("cannot create %s: %s", name, strerror(errno));
        return -1;
    }
    int rc = ftruncate(fd, (off_t)size);
    if (rc == 0 && privileged)
        rc = fchown(fd, uid, gid);
    if (rc == 0)
        rc = fchmod(fd, mode);
    if (rc != 0)
        lg("cannot prepare %s: %s", name, strerror(errno));
    close(fd);
    return rc;
}

static int init_registry(void)
{
    size_t size = sizeof(sc_reg_slot_t) * SC_NODE_COUNT;
    if (make_shm(SC_REGISTRY_SHM, size, 0, 0, 0644) != 0)
        return -1;
    int fd = shm_open(SC_REGISTRY_SHM, O_RDWR, 0);
    if (fd == -1)
        return -1;
    void *p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (p == MAP_FAILED)
        return -1;
    reg = p;
    memset(reg, 0, size);
    return 0;
}

static void reg_set(sc_node_t n, pid_t pid, uid_t uid)
{
    reg[n].uid = (uint32_t)uid;
    reg[n].start_ns = sc_now_ns();
    __atomic_store_n(&reg[n].pid, (int32_t)pid, __ATOMIC_RELEASE);
}

static void reg_clear_pid(pid_t pid)
{
    for (int n = SC_NODE_NONE + 1; n < SC_NODE_COUNT; n++)
        if (reg[n].pid == pid)
            __atomic_store_n(&reg[n].pid, 0, __ATOMIC_RELEASE);
}

static void attack_done(int code)
{
    sc_ld_reply_t rep = { code < 0 ? ETIMEDOUT : 0, code < 0 ? 0 : code };
    MsgReply(attack_rcvid, EOK, &rep, sizeof rep);
    attack_rcvid = 0;
    attack_pid = 0;
}

/* Clear a dead child's registry slot BEFORE reaping it, so its pid cannot be
 * reused while the registry still names it; its process group (helpers) goes
 * with it while the zombie still reserves the group id. */
static void reap(void)
{
    for (;;) {
        siginfo_t si;
        memset(&si, 0, sizeof si);
        if (waitid(P_ALL, 0, &si, WEXITED | WNOHANG | WNOWAIT) != 0 || si.si_pid == 0)
            break;
        pid_t p = si.si_pid;
        reg_clear_pid(p);
        kill(-p, SIGKILL);
        int st = 0;
        waitpid(p, &st, 0);
        for (int n = 0; n < SC_NODE_COUNT; n++)
            if (child[n] == p) {
                /* 118-123: refused in spawn() before exec (see there); 127: exec failed */
                if (WIFEXITED(st))
                    lg("%s (pid %d) exited, status %d", sc_node_name((sc_node_t)n), p,
                       WEXITSTATUS(st));
                else
                    lg("%s (pid %d) killed by signal %d", sc_node_name((sc_node_t)n), p,
                       WIFSIGNALED(st) ? WTERMSIG(st) : 0);
                child[n] = 0;
            }
        if (attack_rcvid != 0 && p == attack_pid)
            attack_done(WIFEXITED(st) ? WEXITSTATUS(st) : 128);
    }
    if (attack_rcvid != 0 && sc_now_ns() > attack_deadline) {
        kill(-attack_pid, SIGKILL);
        kill(attack_pid, SIGKILL);
        waitpid(attack_pid, NULL, 0);
        attack_done(-1);
    }
    /* Operator tools are not our children: drop slots of processes that are gone. */
    for (int n = SC_NODE_NONE + 1; n < SC_NODE_COUNT; n++) {
        pid_t p = reg[n].pid;
        if (p > 0 && child[n] == 0 && kill(p, 0) == -1 && errno == ESRCH)
            __atomic_store_n(&reg[n].pid, 0, __ATOMIC_RELEASE);
    }
}

/* Log files: opened with the operator's identity, non-blocking (no FIFO can
 * hang us), and only if they are plain files with a single link. */
static int open_log(const char *name)
{
    char path[64];
    snprintf(path, sizeof path, "logs/%s.log", name);
    if (become(operator_uid, operator_gid) != 0)
        return -1;
    int fd = openat(dirfd_, path,
                    O_WRONLY | O_CREAT | O_TRUNC | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY,
                    0644);
    int err = errno;
    restore();
    struct stat st;
    if (fd >= 0 && (fstat(fd, &st) == -1 || !S_ISREG(st.st_mode) || st.st_nlink != 1)) {
        close(fd);
        fd = -1;
        err = EPERM;
    }
    if (fd >= 0)
        fcntl(fd, F_SETFL, O_APPEND);               /* back to blocking writes */
    errno = err;
    return fd;
}

/* The audit directory. Privileged: inside the root-owned state directory, so
 * nobody but root can rename or replace it, and owning it to the response
 * manager by name (no-follow) is safe. Unprivileged: inside the deploy tree. */
static int audit_parent(void)
{
    return privileged ? statefd : dirfd_;
}

static int prepare_audit_dir(void)
{
    int parent = audit_parent();
    if (mkdirat(parent, SC_AUDIT_DIR, 0755) == -1 && errno != EEXIST)
        return errno;
    struct stat st;
    if (fstatat(parent, SC_AUDIT_DIR, &st, AT_SYMLINK_NOFOLLOW) == -1 || !S_ISDIR(st.st_mode))
        return EPERM;
    if (privileged &&
        (fchownat(parent, SC_AUDIT_DIR, node_uid(SC_NODE_RESP), node_uid(SC_NODE_RESP),
                  AT_SYMLINK_NOFOLLOW) == -1 ||
         fchmodat(parent, SC_AUDIT_DIR, 0755, 0) == -1))
        return errno;
    return 0;
}

static int open_audit_dir(void)
{
    if (prepare_audit_dir() != 0)
        return -1;
    return openat(audit_parent(), SC_AUDIT_DIR, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK);
}

static int reset_audit(void)
{
    int fd = open_audit_dir();
    if (fd == -1)
        return EPERM;
    int rc = 0;
    if (become(node_uid(SC_NODE_RESP), node_uid(SC_NODE_RESP)) != 0) {
        rc = EPERM;
    } else {
        unlinkat(fd, "audit.log", 0);
        unlinkat(fd, "audit.log.broken", 0);
        restore();
    }
    close(fd);
    return rc;
}

/* fork + drop privileges + exec. 'who' sets the uid; 'reg_node' is registered
 * before exec (SC_NODE_NONE: not registered, e.g. the attack probe). */
static pid_t spawn(sc_node_t who, sc_node_t reg_node, const char *exe, char *const argv[])
{
    int logfd = open_log(exe);
    int go[2];
    if (logfd < 0 || pipe(go) == -1) {
        lg("cannot start %s: %s", exe, strerror(errno));
        if (logfd >= 0)
            close(logfd);
        return -1;
    }
    uid_t uid = node_uid(who);
    pid_t pid = fork();
    if (pid == 0) {
        setsid();
        dup2(logfd, STDOUT_FILENO);
        dup2(logfd, STDERR_FILENO);
        int nul = open("/dev/null", O_RDONLY);
        if (nul >= 0)
            dup2(nul, STDIN_FILENO);
        /* nothing of the launcher survives into the node except stdio + go[0] */
        int keep = go[0];
        if (privileged && who == SC_NODE_RESP && fchdir(statefd) == -1)
            _exit(119);
        for (int fd = 3; fd < 1024; fd++)
            if (fd != keep)
                close(fd);
        clearenv();
        setenv("PATH", "/proc/boot:/system/bin", 1);
        umask(022);
        if (privileged) {
            /* Security policy (secpol images): take the type derived from ours
             * and the program name (derive_type sc_launchd_t <exe> <type>).
             * A policy in force without a rule for this program: fail closed. */
            int typed = sc_secpol_transition(exe);
            if (typed < 0)
                _exit(118);
            struct rlimit nofile = { 256, 256 }, nproc = { 64, 64 };
            setrlimit(RLIMIT_NOFILE, &nofile);
            setrlimit(RLIMIT_NPROC, &nproc);
            gid_t groups[1] = { SC_GID_VSTATE };
            int ngroups = (who == SC_NODE_SENSOR || who == SC_NODE_BRAKE) ? 1 : 0;
            /* Without a policy, drop PUBLIC_CHANNEL ourselves; with one, the
             * policy grants it only to server types (refusal here is fine). */
            if (is_client_only(who) &&
                procmgr_ability(0, PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK |
                                       PROCMGR_AOP_INHERIT_YES | PROCMGR_AID_PUBLIC_CHANNEL,
                                PROCMGR_AID_EOL) != EOK && !typed)   /* must survive exec */
                _exit(120);
            if (setgroups(ngroups, groups) == -1 || setgid((gid_t)uid) == -1 || setuid(uid) == -1)
                _exit(121);
            /* proof that root is gone for good (real, effective and saved ids).
             * Skipped only on a policy-learning image, where every ability is
             * granted on purpose and the attempt would be learned as needed. */
            if (getuid() == 0 || geteuid() == 0 || getgid() == 0 || getegid() == 0)
                _exit(122);
            if (!learning && (setuid(0) != -1 || setgid(0) != -1 || seteuid(0) != -1))
                _exit(122);
        }
        char c;
        if (read(keep, &c, 1) != 1)                 /* wait until registered */
            _exit(123);
        if (sc_secpol_active())
            dprintf(STDOUT_FILENO, "secpol type id %u\n", (unsigned)sc_secpol_type());
        close(keep);
        char path[PATH_MAX];
        snprintf(path, sizeof path, "%s/%s", dir, exe);
        execv(path, argv);
        _exit(127);
    }
    close(go[0]);
    close(logfd);
    if (pid > 0 && reg_node != SC_NODE_NONE)
        reg_set(reg_node, pid, uid);
    if (write(go[1], "g", 1) != 1)
        lg("cannot release %s", exe);
    close(go[1]);
    return pid;
}

static void stop_all(void)
{
    int any = 0;
    for (int n = 0; n < SC_NODE_COUNT; n++)
        if (child[n] > 0) {
            kill(-child[n], SIGTERM);               /* whole group: helpers too */
            kill(child[n], SIGTERM);
            any = 1;
        }
    for (int i = 0; any && i < 20; i++) {
        sc_sleep_ms(50);
        reap();
        any = 0;
        for (int n = 0; n < SC_NODE_COUNT; n++)
            any |= child[n] > 0;
    }
    for (int n = 0; n < SC_NODE_COUNT; n++)
        if (child[n] > 0) {
            kill(-child[n], SIGKILL);
            kill(child[n], SIGKILL);
        }
    sc_sleep_ms(50);
    reap();
    lg("all nodes stopped");
}

static int start_all(uint32_t flags, int32_t crash_after)
{
    if ((flags & ~SC_LDF_ALL) || crash_after < 0 || crash_after > 600)
        return EINVAL;
    stop_all();
    int err = prepare_audit_dir();
    if (err != 0)
        return err;

    /* Shared objects, each owned by its only writer. */
    static const sc_node_t servers[] = { SC_NODE_BRAKE, SC_NODE_STEER, SC_NODE_MODEM,
                                         SC_NODE_AEB, SC_NODE_ECALL, SC_NODE_RESP };
    if (make_shm(SC_REVTAB_SHM, sizeof(sc_revtab_t), node_uid(SC_NODE_RESP),
                 node_uid(SC_NODE_RESP), 0644) != 0 ||
        make_shm(SC_VSTATE_SHM, sizeof(sc_vstate_t), node_uid(SC_NODE_SENSOR),
                 privileged ? (gid_t)SC_GID_VSTATE : getgid(), 0664) != 0)
        return EIO;
    for (unsigned i = 0; i < sizeof servers / sizeof servers[0]; i++) {
        char name[64];
        snprintf(name, sizeof name, SC_TEL_SHM_FMT, sc_node_name(servers[i]));
        if (make_shm(name, sizeof(sc_tel_t), node_uid(servers[i]), node_uid(servers[i]), 0644))
            return EIO;
    }
    for (int n = SC_NODE_NONE + 1; n < SC_NODE_COUNT; n++)
        __atomic_store_n(&reg[n].pid, 0, __ATOMIC_RELEASE);

    char crash[16];
    snprintf(crash, sizeof crash, "%d", (int)crash_after);
    char *a_resp[4] = { "sc_resp_mgr", NULL, NULL, NULL };
    int ra = 1;
    if (flags & SC_LDF_RESP_FAULT)    a_resp[ra++] = "-X";
    if (flags & SC_LDF_RESP_KILLFAIL) a_resp[ra++] = "-K";
    char *a_brake[] = { "sc_brake_rm", NULL };
    char *a_steer[] = { "sc_steer_rm", NULL };
    char *a_modem[] = { "sc_modem_rm", (flags & SC_LDF_MODEM_STALL) ? "-S" : NULL, NULL };
    char *a_aeb[]   = { "sc_aeb", (flags & SC_LDF_AEB_ATTACK) ? "-a" : NULL, NULL };
    char *a_ecall[] = { "sc_ecall", NULL };
    char *a_ids[]   = { "sc_ids", (flags & SC_LDF_IDS_MONITOR) ? "-m" : NULL, NULL };
    char *a_sens[]  = { "sc_sensor_sim", "-c", crash, NULL };
    char *a_tcu[]   = { "sc_tcu_app", (flags & SC_LDF_TCU_DETACH) ? "-E"
                                     : (flags & SC_LDF_TCU_ESCAPE) ? "-e"
                                     : (flags & SC_LDF_TCU_ATTACK) ? "-a" : NULL, NULL };
    char *a_info[]  = { "sc_infotainment", NULL };
    static const struct { sc_node_t n; int wait_after; } order[] = {
        { SC_NODE_RESP, 1 }, { SC_NODE_BRAKE, 0 }, { SC_NODE_STEER, 0 }, { SC_NODE_MODEM, 1 },
        { SC_NODE_AEB, 0 }, { SC_NODE_ECALL, 1 }, { SC_NODE_IDS, 0 }, { SC_NODE_SENSOR, 0 },
        { SC_NODE_TCU, 0 }, { SC_NODE_INFOTAIN, 0 } };
    char **argv_of[SC_NODE_COUNT] = { 0 };
    argv_of[SC_NODE_RESP] = a_resp;   argv_of[SC_NODE_BRAKE] = a_brake;
    argv_of[SC_NODE_STEER] = a_steer; argv_of[SC_NODE_MODEM] = a_modem;
    argv_of[SC_NODE_AEB] = a_aeb;     argv_of[SC_NODE_ECALL] = a_ecall;
    argv_of[SC_NODE_IDS] = a_ids;     argv_of[SC_NODE_SENSOR] = a_sens;
    argv_of[SC_NODE_TCU] = a_tcu;     argv_of[SC_NODE_INFOTAIN] = a_info;

    for (unsigned i = 0; i < sizeof order / sizeof order[0]; i++) {
        sc_node_t n = order[i].n;
        child[n] = spawn(n, n, sc_node_name(n), argv_of[n]);
        lg("started %s pid %d uid %d", sc_node_name(n), child[n], (int)node_uid(n));
        if (order[i].wait_after)
            sc_sleep_ms(1000);
    }
    return 0;
}

/* KILL from the response manager: only an unregistered process in the
 * session of one of OUR running nodes, never ourselves or any node. */
static int broker_kill(sc_node_t node, pid_t pid)
{
    if (node <= SC_NODE_NONE || node >= SC_NODE_OPERATOR || pid <= 0 || pid == getpid())
        return EINVAL;
    pid_t owner = reg[node].pid;
    if (owner <= 0 || child[node] != owner)
        return ESRCH;
    for (int n = SC_NODE_NONE + 1; n < SC_NODE_COUNT; n++)
        if (reg[n].pid == pid)
            return EPERM;                          /* a registered node */
    pid_t sid = getsid(pid);
    if (sid != owner) {                            /* not the node's helper */
        lg("kill broker: pid %d refused (%s)", pid,
           sid == -1 ? strerror(errno) : "not in the node's session");
        return EPERM;
    }
    if (kill(pid, SIGKILL) == -1)
        return errno;
    lg("killed helper pid %d of %s for the response manager", pid, sc_node_name(node));
    return 0;
}

static int start_attack(rcvid_t rcvid)
{
    if (attack_rcvid != 0)
        return EBUSY;
    char *argv[] = { "sc_attack", NULL };
    pid_t pid = spawn(SC_NODE_TCU, SC_NODE_NONE, "sc_attack", argv);
    if (pid <= 0)
        return EIO;
    attack_rcvid = rcvid;                          /* replied from reap() */
    attack_pid = pid;
    attack_deadline = sc_now_ns() + 10000000000ull;
    return 0;
}

static void serve(name_attach_t *att)
{
    uint64_t last_refusal_log = 0;
    while (!terminate) {
        union {
            struct _pulse pulse;
            uint16_t      type;
            sc_ld_msg_t   req;
            char          raw[128];
        } buf;
        struct _msg_info info;
        uint64_t to = 200000000ull;
        TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_RECEIVE, NULL, &to, NULL);
        rcvid_t rcvid = MsgReceive(att->chid, &buf, sizeof buf, &info);
        reap();
        if (rcvid == -1)
            continue;
        if (rcvid == 0) {
            if (buf.pulse.code == _PULSE_CODE_DISCONNECT)
                ConnectDetach(buf.pulse.scoid);
            continue;
        }
        if (buf.type == _IO_CONNECT) {
            MsgReply(rcvid, EOK, NULL, 0);
            continue;
        }
        if (info.msglen < (long)sizeof(sc_ld_msg_t) || buf.type < SC_LD_STATUS ||
            buf.type > SC_LD_ATTACK) {
            MsgError(rcvid, ENOSYS);
            continue;
        }
        struct _client_info *ci = NULL;
        uid_t euid = (uid_t)-1;
        if (ConnectClientInfoExt(info.scoid, &ci, 0) == EOK && ci != NULL) {
            euid = ci->cred.euid;
            free(ci);
        }
        int is_operator = euid == operator_uid;
        sc_ld_reply_t rep = { 0, 0 };
        sc_ld_msg_t m = buf.req;

        switch (m.type) {
        case SC_LD_STATUS:
            rep.value = privileged;
            break;
        case SC_LD_START:
            if (is_operator) {
                rep.status = start_all(m.flags, m.crash_after);
                lg("START flags=0x%x crash=%d: %s", m.flags, m.crash_after, strerror(rep.status));
            } else {
                rep.status = EPERM;
            }
            break;
        case SC_LD_STOP:
            if (is_operator)
                stop_all();
            else
                rep.status = EPERM;
            break;
        case SC_LD_RESET_AUDIT:
            rep.status = is_operator ? reset_audit() : EPERM;
            break;
        case SC_LD_REGISTER:
            if (!is_operator || (m.node != SC_NODE_OPERATOR && m.node != SC_NODE_BENCH))
                rep.status = EPERM;
            else
                reg_set((sc_node_t)m.node, info.pid, euid);
            break;
        case SC_LD_KILL:
            /* Only the running response manager: its kernel pid AND its uid. */
            rep.status = (reg[SC_NODE_RESP].pid > 0 && info.pid == reg[SC_NODE_RESP].pid &&
                          euid == node_uid(SC_NODE_RESP))
                       ? broker_kill((sc_node_t)m.node, m.pid) : EPERM;
            break;
        case SC_LD_ATTACK:
            if (!is_operator) {
                rep.status = EPERM;
            } else if ((rep.status = start_attack(rcvid)) == 0) {
                continue;                          /* reply deferred until the probe exits */
            }
            break;
        default:
            rep.status = ENOSYS;
        }
        /* refusals are rate-limited in the log: a node cannot flood the disk */
        if (rep.status == EPERM && sc_now_ns() - last_refusal_log > 1000000000ull) {
            lg("request 0x%x from pid %d uid %d refused", m.type, info.pid, (int)euid);
            last_refusal_log = sc_now_ns();
        }
        MsgReply(rcvid, EOK, &rep, sizeof rep);
    }
    lg("terminating: stopping all nodes");
    stop_all();
}

static void on_term(int sig)
{
    (void)sig;
    terminate = 1;
}

/* The launcher itself must not be replaceable by the operator, and the deploy
 * tree must be the operator's and not writable by anyone else. */
static int check_tree(const char *self)
{
    struct stat st;
    if (fstat(dirfd_, &st) == -1 || !S_ISDIR(st.st_mode))
        return -1;
    operator_uid = st.st_uid;
    operator_gid = st.st_gid;
    if (!privileged)
        return 0;
    if (operator_uid == 0 || (st.st_mode & (S_IWGRP | S_IWOTH))) {
        lg("deploy directory %s must be owned by the operator, not group/other writable", dir);
        return -1;
    }
    /* the state directory: root-owned, not writable by others */
    statefd = open(SC_STATE_DIR, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    struct stat ss;
    if (statefd == -1 || fstat(statefd, &ss) == -1 || ss.st_uid != 0 ||
        (ss.st_mode & (S_IWGRP | S_IWOTH))) {
        lg("refusing: %s must exist, root-owned, mode 755", SC_STATE_DIR);
        return -1;
    }
    /* our own executable and its directory: root-owned, not writable by others */
    char selfdir[PATH_MAX];
    snprintf(selfdir, sizeof selfdir, "%s", self);
    char *slash = strrchr(selfdir, '/');
    if (slash != NULL)
        *slash = '\0';
    struct stat se, sd;
    if (stat(self, &se) == -1 || stat(selfdir, &sd) == -1 || se.st_uid != 0 || sd.st_uid != 0 ||
        (se.st_mode & (S_IWGRP | S_IWOTH)) || (sd.st_mode & (S_IWGRP | S_IWOTH))) {
        lg("refusing: %s must be installed in a root-owned directory, root-owned, mode 755", self);
        return -1;
    }
    const char *bins[] = { "sc_resp_mgr", "sc_brake_rm", "sc_steer_rm", "sc_modem_rm", "sc_aeb",
                           "sc_ecall", "sc_ids", "sc_sensor_sim", "sc_tcu_app",
                           "sc_infotainment", "sc_attack" };
    for (unsigned i = 0; i < sizeof bins / sizeof bins[0]; i++) {
        if (fstatat(dirfd_, bins[i], &st, AT_SYMLINK_NOFOLLOW) == -1 || !S_ISREG(st.st_mode) ||
            (st.st_uid != operator_uid && st.st_uid != 0) || (st.st_mode & (S_IWGRP | S_IWOTH))) {
            lg("refusing: %s/%s missing, not a plain file, foreign-owned or writable by others",
               dir, bins[i]);
            return -1;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    int foreground = 0;
    const char *deploy = NULL;
    int opt;
    while ((opt = getopt(argc, argv, "fLd:")) != -1) {
        if (opt == 'f')
            foreground = 1;
        else if (opt == 'L')
            learning = 1;
        else if (opt == 'd')
            deploy = optarg;
        else
            break;
    }
    char self[PATH_MAX];
    if (deploy == NULL || realpath(argv[0], self) == NULL) {
        fprintf(stderr, "usage: sc_launchd -d <deploy directory> [-f] [-L]\n");
        return 2;
    }
    if (deploy[0] != '/' || strlen(deploy) >= sizeof dir) {
        fprintf(stderr, "sc_launchd: -d needs an absolute path shorter than %zu\n", sizeof dir);
        return 2;
    }
    memcpy(dir, deploy, strlen(deploy) + 1);
    privileged = geteuid() == 0;
    if (learning && !sc_secpol_active()) {
        fprintf(stderr, "sc_launchd: -L is only for a policy-learning image (no policy in force)\n");
        return 2;
    }
    dirfd_ = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (dirfd_ == -1 || fchdir(dirfd_) == -1) {
        fprintf(stderr, "sc_launchd: cannot open %s: %s\n", dir, strerror(errno));
        return 1;
    }
    umask(022);
    if (check_tree(self) != 0) {
        fprintf(stderr, "sc_launchd: refusing to start (see message above)\n");
        return 1;
    }
    if (become(operator_uid, operator_gid) != 0)
        return 1;
    mkdirat(dirfd_, "logs", 0755);                 /* the operator's directory */
    restore();

    if (!foreground) {
        pid_t p = fork();
        if (p < 0)
            return 1;
        if (p > 0) {
            printf("sc_launchd started (pid %d, %s), log: %s/logs/sc_launchd.log\n", p,
                   privileged ? "privileged" : "UNPRIVILEGED test mode", dir);
            return 0;
        }
        setsid();
        int fd = open_log("sc_launchd");
        int nul = open("/dev/null", O_RDONLY);
        if (fd >= 0) {
            dup2(fd, STDOUT_FILENO);
            dup2(fd, STDERR_FILENO);
            close(fd);
        }
        if (nul >= 0)
            dup2(nul, STDIN_FILENO);
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_term;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);

    /* Claim the name first: a second instance must not wipe the registry. */
    name_attach_t *att = name_attach(NULL, SC_LAUNCHD_NAME, 0);
    if (att == NULL) {
        lg("name_attach %s: %s (already running?)", SC_LAUNCHD_NAME, strerror(errno));
        return 1;
    }
    if (init_registry() != 0)
        return 1;
    if (learning)
        lg("LEARNING MODE (-L): this image grants every ability on purpose; the "
           "root-regain self-check is skipped. Never use -L on a real system.");
    lg("ready (%s), operator uid %d, directory %s, security policy %s",
       privileged ? "privileged" : "UNPRIVILEGED", (int)operator_uid, dir,
       sc_secpol_active() ? "in force" : "not in force");
    serve(att);
    return 0;
}
