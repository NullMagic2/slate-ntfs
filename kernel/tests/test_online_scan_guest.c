/* Module: kernel.tests.online_scan_guest
 * Purpose: Verify mounted scan locking and freeze-helper lifetime.
 * Created: 2026-11-26
 * Architecture: Runs only in the disposable scan VM; the real checker and
 * kernel own audit, freeze, repair and queue publication. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/fs.h>
#include <linux/major.h>
#include <signal.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "../scan_snapshot.h"

static const char *checker = "/bin/ntfs-chkdsk";
static const char *ready_path = "/run/b19-frozen";
static const char *guard_wrapper = "/bin/b19-freeze-guard";
static const unsigned int poll_us = 10000;
static const unsigned int timeout_polls = 2000;
static const unsigned int blocked_polls = 20;
static const mode_t private_mode = 0600;
enum { WORKLOAD_BYTES = 16384, PATH_BYTES = 4096, FREEZE_LINE_BYTES = 32, SCAN_REPETITIONS = 3, BOOT_BYTES = 512 };
static const unsigned int workload_rounds = 40;
static const int signal_exit_base = 128;
static const uid_t ordinary_uid = 1000;
static const gid_t ordinary_gid = 1000;
static const unsigned int boot_serial_offset = 72;
static const size_t snapshot_read_bytes = 65536;
static const uint64_t maximum_fixture_bytes = 64ULL << 20;

static void require(int condition, const char *message)
{
    if (!condition) {
        perror(message);
        exit(EXIT_FAILURE);
    }
}

static int completed(pid_t pid)
{
    int status;
    for (unsigned int i = 0; i < timeout_polls; i++) {
        pid_t result = waitpid(pid, &status, WNOHANG);
        if (result == pid)
            return WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS;
        require(result >= 0, "waitpid");
        usleep(poll_us);
    }
    kill(pid, SIGKILL);
    waitpid(pid, &status, 0);
    return 0;
}

static int guard(int argc, char **argv)
{
    int output[2];
    require(argc == 5 && pipe(output) == 0, "guard arguments");
    pid_t child = fork();
    require(child >= 0, "guard fork");
    if (!child) {
        dup2(output[1], STDOUT_FILENO);
        close(output[0]);
        close(output[1]);
        execl(checker, checker, argv[2], argv[3], argv[4], NULL);
        _exit(EXIT_FAILURE);
    }
    close(output[1]);
    FILE *stream = fdopen(output[0], "r");
    char line[FREEZE_LINE_BYTES];
    require(stream && fgets(line, sizeof(line), stream) && !strcmp(line, "frozen\n"), "real freeze");
    fclose(stream);
    int marker = open(ready_path, O_WRONLY | O_CREAT | O_TRUNC, private_mode);
    require(marker >= 0 && close(marker) == 0, "freeze marker");
    const char *mode = getenv("B19_GUARD_MODE");
    require(mode != NULL, "guard mode");
    if (strcmp(mode, "gate")) {
        puts(!strcmp(mode, "invalid") ? "invalid" : "frozen");
        fflush(stdout);
    }
    require(completed(child), "real thaw");
    return !strcmp(mode, "failure") ? EXIT_FAILURE : EXIT_SUCCESS;
}

static pid_t scanner(const char *mount, const char *device, const char *mode)
{
    unlink(ready_path);
    pid_t pid = fork();
    require(pid >= 0, "scanner fork");
    if (!pid) {
        require(setsid() >= 0, "scanner session");
        if (mode) {
            setenv("SLATE_NTFS_FREEZE_GUARD", guard_wrapper, 1);
            setenv("B19_GUARD_MODE", mode, 1);
        }
        execl(checker, checker, "--online-check", mount, device, NULL);
        _exit(EXIT_FAILURE);
    }
    return pid;
}

static pid_t writer(const char *mount, unsigned int rounds)
{
    pid_t pid = fork();
    require(pid >= 0, "writer fork");
    if (!pid) {
        char path[PATH_BYTES];
        require(snprintf(path, sizeof(path), "%s/b19-live.bin", mount) < (int)sizeof(path), "writer path");
        unsigned char bytes[WORKLOAD_BYTES];
        memset(bytes, 'W', sizeof(bytes));
        for (unsigned int i = 0; i < rounds; i++) {
            int fd = open(path, O_RDWR | O_CREAT, private_mode);
            require(fd >= 0 && pwrite(fd, bytes, sizeof(bytes), 0) == (ssize_t)sizeof(bytes), "concurrent write");
            require(fsync(fd) == 0 && close(fd) == 0, "concurrent sync");
        }
        _exit(EXIT_SUCCESS);
    }
    return pid;
}

static void await_frozen(void)
{
    for (unsigned int i = 0; i < timeout_polls; i++) {
        if (access(ready_path, F_OK) == 0)
            return;
        usleep(poll_us);
    }
    require(0, "freeze timeout");
}

static void verify_payloads(const char *root)
{
    const char *names[] = { "left", "right", "owned", "ea" };
    char path[PATH_BYTES];
    unsigned char bytes[WORKLOAD_BYTES], tail;
    for (unsigned int i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        require(snprintf(path, sizeof(path), "%s/b19-%s.bin", root, names[i]) < (int)sizeof(path), "payload path");
        int fd = open(path, O_RDONLY);
        require(fd >= 0, "open payload");
        const size_t expected = !strcmp(names[i], "ea") ? 0 : sizeof(bytes);
        size_t used = 0;
        while (used < expected) {
            ssize_t count = read(fd, bytes + used, expected - used);
            require(count > 0, "read payload");
            used += count;
        }
        const unsigned char value = !strcmp(names[i], "owned") ? 'E' : 'Z';
        for (size_t at = 0; at < used; at++)
            require(bytes[at] == value, "preserved payload byte");
        require(read(fd, &tail, sizeof(tail)) == 0 && close(fd) == 0, "payload length");
    }
    puts("B19_PAYLOAD_PASS");
}

static void verify_isolation(const char *root)
{
    char path[PATH_BYTES];
    require(snprintf(path, sizeof(path), "%s/b19-right.bin", root) < (int)sizeof(path), "right path");
    int right = open(path, O_RDWR);
    require(right >= 0 && pwrite(right, "X", 1, 0) == 1 && fsync(right) == 0, "write repaired extent");
    require(snprintf(path, sizeof(path), "%s/b19-left.bin", root) < (int)sizeof(path), "left path");
    int left = open(path, O_RDONLY);
    char byte;
    require(left >= 0 && pread(left, &byte, sizeof(byte), 0) == sizeof(byte) && byte == 'Z', "independent owner");
    require(pread(right, &byte, sizeof(byte), 0) == sizeof(byte) && byte == 'X', "repaired owner");
    require(pwrite(right, "Z", 1, 0) == 1 && fsync(right) == 0 && close(right) == 0 && close(left) == 0,
            "restore repaired payload");
    puts("B19_ISOLATION_PASS");
}

static void overwrite_payload(const char *root, const char *name, unsigned char byte, int direct, int mapped)
{
    char path[PATH_BYTES];
    void *buffer;
    int fd;

    require(snprintf(path, sizeof(path), "%s/%s", root, name) < (int)sizeof(path), "snapshot payload path");
    fd = open(path, O_RDWR | (direct ? O_DIRECT : 0));
    require(fd >= 0, "snapshot payload open");
    if (mapped) {
        buffer = mmap(NULL, WORKLOAD_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        require(buffer != MAP_FAILED, "snapshot mapped payload");
    } else {
        require(posix_memalign(&buffer, (size_t)sysconf(_SC_PAGESIZE), WORKLOAD_BYTES) == 0, "aligned payload");
    }
    memset(buffer, byte, WORKLOAD_BYTES);
    if (mapped) {
        require(msync(buffer, WORKLOAD_BYTES, MS_SYNC) == 0 && munmap(buffer, WORKLOAD_BYTES) == 0,
                "snapshot mapped writeback");
    } else {
        require(pwrite(fd, buffer, WORKLOAD_BYTES, 0) == WORKLOAD_BYTES, "snapshot payload write");
        free(buffer);
    }
    require(fsync(fd) == 0 && close(fd) == 0, "snapshot payload durable");
}

enum { PROGRESS_COUNT, PROGRESS_STOP, PROGRESS_WORDS };

static unsigned int *writer_progress(void)
{
    unsigned int *progress = mmap(NULL, PROGRESS_WORDS * sizeof(*progress), PROT_READ | PROT_WRITE,
                                 MAP_SHARED | MAP_ANONYMOUS, -1, 0);

    require(progress != MAP_FAILED, "writer progress storage");
    return progress;
}

static pid_t progressing_writer(const char *root, unsigned int *progress)
{
    pid_t child = fork();

    require(child >= 0, "progressing writer fork");
    if (!child) {
        while (!__atomic_load_n(&progress[PROGRESS_STOP], __ATOMIC_ACQUIRE)) {
            overwrite_payload(root, "b19-owned.bin", 'E', 0, 0);
            __atomic_add_fetch(&progress[PROGRESS_COUNT], 1, __ATOMIC_RELEASE);
        }
        _exit(EXIT_SUCCESS);
    }
    for (unsigned int i = 0; i < timeout_polls; i++) {
        if (__atomic_load_n(&progress[PROGRESS_COUNT], __ATOMIC_ACQUIRE))
            return child;
        usleep(poll_us);
    }
    require(0, "writer startup timed out");
    return child;
}

static void stop_progressing_writer(pid_t child, unsigned int *progress)
{
    __atomic_store_n(&progress[PROGRESS_STOP], 1, __ATOMIC_RELEASE);
    require(completed(child), "progressing writer completed");
    require(munmap(progress, PROGRESS_WORDS * sizeof(*progress)) == 0, "release progress storage");
}

static void verify_concurrent_scan(const char *root, const char *device)
{
    unsigned int *progress = writer_progress();
    pid_t workload = progressing_writer(root, progress);
    unsigned int before = __atomic_load_n(&progress[PROGRESS_COUNT], __ATOMIC_ACQUIRE);

    for (unsigned int i = 0; i < SCAN_REPETITIONS; i++) {
        pid_t child = fork();

        require(child >= 0, "snapshot scan fork");
        if (!child) {
            execl(checker, checker, "--defer-repairs", "--online-scan", root, device, "/state/concurrent.queue", NULL);
            _exit(EXIT_FAILURE);
        }
        require(completed(child), "production snapshot scan during writes");
    }
    unsigned int after = __atomic_load_n(&progress[PROGRESS_COUNT], __ATOMIC_ACQUIRE);
    require(after > before, "writer progressed during production scans");
    printf("B19_SNAPSHOT_SCAN_PROGRESS before=%u after=%u\n", before, after);
    stop_progressing_writer(workload, progress);
}

static void verify_snapshot(const char *root, const char *device)
{
    int origin = open(root, O_RDONLY | O_DIRECTORY);
    int raw = open(device, O_RDONLY);
    unsigned char boot[BOOT_BYTES], *before, *buffer;
    uint64_t length, status_length;
    long page_bytes = sysconf(_SC_PAGESIZE);
    struct ntfs_rs_scan_request request;
    struct fstrim_range trim;
    int snapshot;

    require(origin >= 0 && raw >= 0 && pread(raw, boot, sizeof(boot), 0) == sizeof(boot), "snapshot devices");
    require(ioctl(raw, BLKGETSIZE64, &length) == 0 && length <= maximum_fixture_bytes, "private snapshot size");
    memcpy(&request.serial, boot + boot_serial_offset, sizeof(request.serial));
    request.limit_bytes = length;
    require(ioctl(origin, NTFS_RS_IOC_SCAN_SNAPSHOT, &request) == -1 && errno == EBUSY,
            "snapshot needs a checkpoint freeze");
    pid_t ordinary = fork();
    require(ordinary >= 0, "unprivileged snapshot fork");
    if (!ordinary) {
        require(setgroups(0, NULL) == 0 && setgid(ordinary_gid) == 0 && setuid(ordinary_uid) == 0,
                "drop snapshot privileges");
        require(ioctl(origin, NTFS_RS_IOC_SCAN_SNAPSHOT, &request) == -1 && errno == EPERM,
                "snapshot administrator gate");
        _exit(EXIT_SUCCESS);
    }
    require(completed(ordinary), "unprivileged snapshot refused");
    require(ioctl(origin, FIFREEZE, 0) == 0, "snapshot freeze");
    request.serial++;
    require(ioctl(origin, NTFS_RS_IOC_SCAN_SNAPSHOT, &request) == -1 && errno == ESTALE, "snapshot serial gate");
    request.serial--;
    request.limit_bytes = 0;
    require(ioctl(origin, NTFS_RS_IOC_SCAN_SNAPSHOT, &request) == -1 && errno == EINVAL, "snapshot minimum limit");
    request.limit_bytes = NTFS_RS_SCAN_MAX_BYTES + 1;
    require(ioctl(origin, NTFS_RS_IOC_SCAN_SNAPSHOT, &request) == -1 && errno == EINVAL, "snapshot maximum limit");
    request.limit_bytes = length;
    before = malloc(length);
    buffer = malloc(snapshot_read_bytes);
    require(before && buffer && pread(raw, before, length, 0) == (ssize_t)length, "checkpoint baseline");
    snapshot = ioctl(origin, NTFS_RS_IOC_SCAN_SNAPSHOT, &request);
    require(snapshot >= 0, "snapshot descriptor");
    require(ioctl(origin, NTFS_RS_IOC_SCAN_SNAPSHOT, &request) == -1 && errno == EBUSY, "competing snapshot");
    require(write(snapshot, "x", 1) == -1 && errno == EBADF, "snapshot read-only descriptor");
    require(fcntl(snapshot, F_GETFD) & FD_CLOEXEC, "snapshot close on exec");
    require(ioctl(origin, FITHAW, 0) == 0 && close(origin) == 0, "thaw before snapshot reads");
    overwrite_payload(root, "b19-left.bin", 'D', 1, 0);
    overwrite_payload(root, "b19-right.bin", 'M', 0, 1);
    overwrite_payload(root, "b19-owned.bin", 'B', 0, 0);
    pid_t workload = writer(root, workload_rounds);
    require(completed(workload), "writes complete while snapshot is held");
    origin = open(root, O_RDONLY | O_DIRECTORY);
    trim = (struct fstrim_range) { .start = 0, .len = length, .minlen = 0 };
    require(origin >= 0 && ioctl(origin, FITRIM, &trim) == 0 && trim.len > 0, "snapshot discard preservation");
    require(close(origin) == 0 && close(raw) == 0, "release ordinary device handles");
    unsigned int *progress = writer_progress();
    workload = progressing_writer(root, progress);
    unsigned int progress_before = __atomic_load_n(&progress[PROGRESS_COUNT], __ATOMIC_ACQUIRE);
    for (uint64_t offset = 0; offset < length; offset += snapshot_read_bytes) {
        size_t amount = length - offset < snapshot_read_bytes ? length - offset : snapshot_read_bytes;
        require(pread(snapshot, buffer, amount, offset) == (ssize_t)amount && !memcmp(before + offset, buffer, amount),
                "complete snapshot unchanged after buffered, direct, mapped and discard writes");
    }
    unsigned int progress_after = __atomic_load_n(&progress[PROGRESS_COUNT], __ATOMIC_ACQUIRE);
    require(progress_after > progress_before, "writer progressed during snapshot reads");
    printf("B19_SNAPSHOT_READ_PROGRESS before=%u after=%u\n", progress_before, progress_after);
    stop_progressing_writer(workload, progress);
    require(ioctl(snapshot, NTFS_RS_IOC_SCAN_STATUS, &status_length) == 0 && status_length == length,
            "snapshot final status");
    require(umount(root) == -1 && errno == EBUSY, "snapshot pins its mounted origin");
    require(close(snapshot) == 0, "snapshot close");
    free(buffer);
    free(before);
    puts("B19_SNAPSHOT_BYTES_PASS");

    origin = open(root, O_RDONLY | O_DIRECTORY);
    require(origin >= 0 && ioctl(origin, FIFREEZE, 0) == 0, "exhaustion freeze");
    request.limit_bytes = page_bytes;
    snapshot = ioctl(origin, NTFS_RS_IOC_SCAN_SNAPSHOT, &request);
    require(snapshot >= 0 && ioctl(origin, FITHAW, 0) == 0, "limited snapshot");
    overwrite_payload(root, "b19-owned.bin", 'E', 0, 0);
    require(ioctl(snapshot, NTFS_RS_IOC_SCAN_STATUS, &status_length) == -1 && errno == ENOSPC,
            "snapshot exhaustion latched");
    require(pread(snapshot, boot, sizeof(boot), 0) == -1 && errno == ENOSPC, "failed snapshot refuses reads");
    require(close(snapshot) == 0, "release failed snapshot");
    puts("B19_SNAPSHOT_EXHAUSTION_PASS");

    int ready[2];
    require(pipe(ready) == 0 && ioctl(origin, FIFREEZE, 0) == 0, "snapshot holder freeze");
    pid_t holder = fork();
    require(holder >= 0, "snapshot holder fork");
    if (!holder) {
        close(ready[0]);
        require(ioctl(origin, NTFS_RS_IOC_SCAN_SNAPSHOT, &request) >= 0, "child snapshot");
        require(write(ready[1], "r", 1) == 1, "child snapshot ready");
        for (;;)
            pause();
    }
    close(ready[1]);
    require(read(ready[0], boot, 1) == 1 && close(ready[0]) == 0, "snapshot holder ready");
    require(ioctl(origin, FITHAW, 0) == 0 && kill(holder, SIGKILL) == 0, "terminate snapshot holder");
    int child_status;
    require(waitpid(holder, &child_status, 0) == holder && WIFSIGNALED(child_status), "snapshot holder reaped");
    require(ioctl(origin, FIFREEZE, 0) == 0, "reopen snapshot freeze");
    snapshot = ioctl(origin, NTFS_RS_IOC_SCAN_SNAPSHOT, &request);
    require(snapshot >= 0 && close(snapshot) == 0 && ioctl(origin, FITHAW, 0) == 0, "snapshot released on kill");
    require(close(origin) == 0, "snapshot origin close");
    overwrite_payload(root, "b19-left.bin", 'Z', 0, 0);
    overwrite_payload(root, "b19-right.bin", 'Z', 0, 0);
    puts("B19_SNAPSHOT_LIFETIME_PASS");
}

static void refused_claim(const char *device, const char *journal)
{
    pid_t child = fork();

    require(child >= 0, "claim refusal fork");
    if (!child) {
        execl(checker, checker, "--spotfix", device, "/state/renumber.queue", journal, NULL);
        _exit(EXIT_FAILURE);
    }
    require(!completed(child), "exclusive or read-only target refused");
    require(access(journal, F_OK) == -1 && errno == ENOENT, "refused claim creates no journal");
}

static void verify_claims(const char *device)
{
    struct stat identity;
    int readonly = 1;
    int holder;

    require(stat(device, &identity) == 0 && S_ISBLK(identity.st_mode) && major(identity.st_rdev) == LOOP_MAJOR,
            "private loop target");
    holder = open(device, O_RDWR | O_EXCL | O_CLOEXEC);
    require(holder >= 0, "competing exclusive claim");
    refused_claim(device, "/state/competing-refused.journal");
    require(close(holder) == 0, "release competing claim");
    holder = open(device, O_RDONLY | O_CLOEXEC);
    require(holder >= 0 && ioctl(holder, BLKROSET, &readonly) == 0 && close(holder) == 0, "read-only loop target");
    refused_claim(device, "/state/readonly-refused.journal");
    holder = open(device, O_RDONLY | O_CLOEXEC);
    readonly = 0;
    require(holder >= 0 && ioctl(holder, BLKROSET, &readonly) == 0 && close(holder) == 0, "restore loop writability");
    puts("B20_CLAIM_REFUSALS_PASS");
}

int main(int argc, char **argv)
{
    require(argc >= 2, "arguments");
    if (!strcmp(argv[1], "guard"))
        return guard(argc, argv);
    require(argc == 4, "mount/device arguments");
    const char *root = argv[2], *device = argv[3];
    if (!strcmp(argv[1], "claim")) {
        verify_claims(device);
        return EXIT_SUCCESS;
    }
    if (!strcmp(argv[1], "snapshot")) {
        verify_snapshot(root, device);
        return EXIT_SUCCESS;
    }
    if (!strcmp(argv[1], "snapshot-concurrent")) {
        verify_concurrent_scan(root, device);
        return EXIT_SUCCESS;
    }
    if (!strcmp(argv[1], "isolation")) {
        verify_isolation(root);
        return EXIT_SUCCESS;
    }
    if (!strcmp(argv[1], "verify")) {
        verify_payloads(root);
        return EXIT_SUCCESS;
    }
    if (!strcmp(argv[1], "view")) {
        char options[PATH_BYTES];
        require(snprintf(options, sizeof(options), "view=%s,compatibility=ntfs", root) < (int)sizeof(options),
                "view options");
        require(mount(NULL, device, "ntfsrs", 0, options) == 0, "delegated view mount");
        int view = open(device, O_RDONLY | O_DIRECTORY);
        struct ntfs_rs_scan_request request = { 0 };
        require(view >= 0 && ioctl(view, NTFS_RS_IOC_SCAN_SNAPSHOT, &request) == -1 && errno == EOPNOTSUPP,
                "delegated snapshot gate");
        require(close(view) == 0, "delegated snapshot descriptor close");
        return EXIT_SUCCESS;
    }
    if (!strcmp(argv[1], "unprivileged")) {
        pid_t child = fork();
        require(child >= 0, "unprivileged fork");
        if (!child) {
            require(setgroups(0, NULL) == 0 && setgid(ordinary_gid) == 0 && setuid(ordinary_uid) == 0,
                    "drop repair privileges");
            execl(checker, checker, "--online-repair-allocation", root, "0", NULL);
            _exit(EXIT_FAILURE);
        }
        require(!completed(child), "ordinary user cannot submit a repair");
        puts("B19_UNPRIVILEGED_PASS");
        return EXIT_SUCCESS;
    }
    if (!strcmp(argv[1], "concurrent")) {
        pid_t workload = writer(root, workload_rounds);
        for (unsigned int i = 0; i < SCAN_REPETITIONS; i++)
            require(completed(scanner(root, device, NULL)), "scan during concurrent writes");
        require(completed(workload), "concurrent workload completion");
        puts("B19_CONCURRENT_PASS");
        return EXIT_SUCCESS;
    }
    require(!strcmp(argv[1], "lifetime"), "test mode");
    const int signals[] = { SIGKILL, SIGTERM, SIGINT };
    for (unsigned int i = 0; i < sizeof(signals) / sizeof(signals[0]); i++) {
        pid_t scan = scanner(root, device, "gate");
        await_frozen();
        pid_t blocked = writer(root, 1);
        if (!i)
            require(!completed(scanner(root, device, NULL)), "second freeze must fail without thawing first");
        for (unsigned int poll = 0; poll < blocked_polls; poll++) {
            int status;
            require(waitpid(blocked, &status, WNOHANG) == 0, "writer escaped frozen volume");
            usleep(poll_us);
        }
        require(kill(scan, signals[i]) == 0, "stop scanner");
        int status;
        require(waitpid(scan, &status, 0) == scan, "scanner termination");
        require(i ? WIFEXITED(status) && WEXITSTATUS(status) == signal_exit_base + signals[i] :
                WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
                "scanner cancellation status");
        require(completed(blocked), "writer resumed after scanner exit");
    }
    for (unsigned int i = 0; i < 2; i++) {
        require(!completed(scanner(root, device, i ? "failure" : "invalid")), "guard failure must reach caller");
        require(completed(writer(root, 1)), "writer resumed after helper failure");
    }
    puts("B19_LIFETIME_PASS");
    return EXIT_SUCCESS;
}
