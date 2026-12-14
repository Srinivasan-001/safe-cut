/*
 * sc_uidprobe - verify, as root, the QNX 8.0 behaviours the SAFE-CUT
 * separate-uid hardening relies on. Creates only /sc_probe_* shm objects and
 * its own child processes, and removes / reaps all of them.
 *
 *   su root -c /data/home/qnxuser/safecut/sc_uidprobe
 *
 * Prints PASS / FAIL for expectations and INFO for facts we only record.
 */
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <sys/dispatch.h>
#include <sys/procmgr.h>
#include <sys/stat.h>
#include <sys/wait.h>

#define UID_RESP   2001
#define UID_VICTIM 2004
#define UID_ATTACK 2009
#define SHM_NAME   "/sc_probe_tab"

static int fails;
static void expect(int ok, const char *what)
{
    printf("%s: %s\n", ok ? "PASS" : "FAIL", what);
    fflush(stdout);
    if (!ok)
        fails++;
}

/* Drop to a numeric uid/gid that has no passwd entry; optionally deny
 * PUBLIC_CHANNEL; lock every root-domain ability. Returns 0 on success. */
static int drop(uid_t uid, int deny_public_channel)
{
    if (deny_public_channel &&
        procmgr_ability(0, PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK |
                               PROCMGR_AID_PUBLIC_CHANNEL, PROCMGR_AID_EOL) != EOK)
        return -1;
    if (setgroups(0, NULL) == -1 || setgid((gid_t)uid) == -1 || setuid(uid) == -1)
        return -1;
    return getuid() == uid && geteuid() == uid ? 0 : -1;
}

/* Victim: uid 2004, attaches a public name and serves one message, reporting
 * the sender's credentials as seen by ConnectClientInfo. */
static void victim(int ready_fd)
{
    if (drop(UID_VICTIM, 0) != 0)
        _exit(10);
    name_attach_t *att = name_attach(NULL, "sc_probe_srv", 0);
    char c = att ? 'y' : 'n';
    write(ready_fd, &c, 1);
    if (att == NULL)
        _exit(11);
    for (;;) {
        struct { uint16_t type; char pad[62]; } msg;
        struct _msg_info mi;
        int rcvid = MsgReceive(att->chid, &msg, sizeof msg, &mi);
        if (rcvid <= 0)
            continue;
        struct _client_info *ci = NULL;
        int euid = -1;
        if (ConnectClientInfoExt(mi.scoid, &ci, 0) == 0 && ci != NULL) {
            euid = (int)ci->cred.euid;
            free(ci);
        }
        MsgReply(rcvid, EOK, &euid, sizeof euid);
    }
}

int main(void)
{
    if (geteuid() != 0) {
        fprintf(stderr, "run as root: su root -c %s\n", "sc_uidprobe");
        return 2;
    }
    shm_unlink(SHM_NAME);

    /* 1. root creates an object, hands it to the response manager's uid */
    int fd = shm_open(SHM_NAME, O_CREAT | O_EXCL | O_RDWR, 0600);
    expect(fd >= 0, "root creates shm with O_CREAT|O_EXCL");
    if (fd < 0)
        return 1;
    ftruncate(fd, 4096);
    int r1 = fchown(fd, UID_RESP, UID_RESP), r2 = fchmod(fd, 0644);
    struct stat st;
    fstat(fd, &st);
    expect(r1 == 0 && r2 == 0 && st.st_uid == UID_RESP && (st.st_mode & 0777) == 0644,
           "fchown/fchmod on shm sets owner 2001 mode 0644");
    close(fd);

    /* 2. victim server under uid 2004 */
    int pfd[2];
    pipe(pfd);
    pid_t vpid = fork();
    if (vpid == 0) {
        close(pfd[0]);
        victim(pfd[1]);
    }
    close(pfd[1]);
    char c = 0;
    read(pfd[0], &c, 1);
    expect(c == 'y', "non-root uid 2004 (no passwd entry) can name_attach by default");

    /* 3. attacker under uid 2009 */
    pid_t apid = fork();
    if (apid == 0) {
        if (drop(UID_ATTACK, 1) != 0) {
            printf("FAIL: drop to numeric uid 2009 (%s)\n", strerror(errno));
            _exit(1);
        }
        printf("PASS: numeric setuid 2009 without passwd entry (ruid=%d euid=%d)\n",
               (int)getuid(), (int)geteuid());
        int f = shm_open(SHM_NAME, O_RDWR, 0);
        printf("%s: attacker O_RDWR on 2001-owned 0644 shm refused (%s)\n",
               f < 0 && errno == EACCES ? "PASS" : "FAIL", f < 0 ? strerror(errno) : "opened");
        f = shm_open(SHM_NAME, O_RDONLY, 0);
        printf("%s: attacker O_RDONLY allowed\n", f >= 0 ? "PASS" : "FAIL");
        if (f >= 0) {
            void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0);
            printf("%s: PROT_WRITE mapping of read-only fd refused\n",
                   p == MAP_FAILED ? "PASS" : "FAIL");
            void *q = mmap(NULL, 4096, PROT_READ, MAP_SHARED, f, 0);
            if (q != MAP_FAILED)
                printf("%s: mprotect upgrade to write refused\n",
                       mprotect(q, 4096, PROT_READ | PROT_WRITE) == -1 ? "PASS" : "FAIL");
        }
        printf("%s: attacker cannot shm_unlink it\n", shm_unlink(SHM_NAME) == -1 ? "PASS" : "FAIL");
        int k0 = kill(vpid, 0), e0 = errno;
        int ks = kill(vpid, SIGSTOP), es = errno;
        printf("INFO: kill(victim,0) -> %d (%s)\n", k0, k0 ? strerror(e0) : "ok");
        printf("%s: SIGSTOP of another uid refused (%s)\n", ks == -1 && es == EPERM ? "PASS" : "FAIL",
               ks ? strerror(es) : "delivered");
        printf("%s: setuid(0) refused\n", setuid(0) == -1 ? "PASS" : "FAIL");
        printf("%s: name_attach refused when PUBLIC_CHANNEL denied\n",
               name_attach(NULL, "sc_probe_fake", 0) == NULL ? "PASS" : "FAIL");
        int coid = name_open("sc_probe_srv", 0);
        int euid = -2;
        uint16_t m[32] = { 0x1001 };
        if (coid >= 0)
            MsgSend(coid, m, sizeof m, &euid, sizeof euid);
        printf("INFO: attacker can still connect to another uid's public channel: %s\n",
               coid >= 0 ? "yes" : "no");
        printf("%s: server sees sender euid via ConnectClientInfo (%d)\n",
               euid == UID_ATTACK ? "PASS" : "FAIL", euid);
        pid_t sid = getsid(vpid);
        printf("INFO: getsid(other uid) -> %d (%s)\n", (int)sid, sid == -1 ? strerror(errno) : "ok");
        int fd2 = open("/proc/self/as", O_RDONLY);
        printf("INFO: open own /proc/self/as -> %s\n", fd2 >= 0 ? "ok" : strerror(errno));
        _exit(0);
    }
    int status;
    waitpid(apid, &status, 0);

    /* 4. response manager: kill a helper of another uid, with and without SIGNAL ability */
    pid_t helper = fork();
    if (helper == 0) {
        drop(UID_ATTACK, 0);
        for (;;)
            pause();
    }
    pid_t rpid = fork();
    if (rpid == 0) {
        if (drop(UID_RESP, 0) != 0)
            _exit(1);
        int k = kill(helper, SIGKILL);
        printf("%s: without SIGNAL ability resp cannot kill uid 2009 (%s)\n",
               k == -1 ? "PASS" : "FAIL", k ? strerror(errno) : "killed");
        _exit(0);
    }
    waitpid(rpid, &status, 0);
    rpid = fork();
    if (rpid == 0) {
        int a = procmgr_ability(0, PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AOP_SUBRANGE |
                                       PROCMGR_AOP_LOCK | PROCMGR_AID_SIGNAL,
                                (uint64_t)SIGKILL, (uint64_t)SIGKILL, PROCMGR_AID_EOL);
        if (drop(UID_RESP, 0) != 0)
            _exit(1);
        int k = kill(helper, SIGKILL);
        printf("%s: with SIGNAL[SIGKILL] ability resp kills uid 2009 helper (ability rc=%d, %s)\n",
               k == 0 ? "PASS" : "FAIL", a, k ? strerror(errno) : "killed");
        int ks = kill(vpid, SIGSTOP);
        printf("%s: ...but still cannot SIGSTOP (subrange limited) (%s)\n",
               ks == -1 ? "PASS" : "FAIL", ks ? strerror(errno) : "delivered");
        _exit(0);
    }
    waitpid(rpid, &status, 0);

    /* 5. reaping with WNOWAIT keeps the pid reserved until the real reap */
    siginfo_t si;
    memset(&si, 0, sizeof si);
    int w = waitid(P_PID, helper, &si, WEXITED | WNOWAIT);
    printf("%s: waitid(WNOWAIT) observes exit before reaping (pid %d)\n",
           w == 0 && si.si_pid == helper ? "PASS" : "FAIL", (int)si.si_pid);
    if (w == 0 && si.si_pid == helper)
        printf("%s: pid still reserved (kill(pid,0) does not say ESRCH)\n",
               kill(helper, 0) == 0 || errno != ESRCH ? "PASS" : "FAIL");
    else
        kill(helper, SIGKILL);
    waitpid(helper, &status, 0);

    kill(vpid, SIGKILL);
    waitpid(vpid, &status, 0);
    shm_unlink(SHM_NAME);
    printf("probe done, %d expectation(s) failed in the parent\n", fails);
    return 0;
}
