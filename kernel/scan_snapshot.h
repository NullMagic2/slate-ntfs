/* Module: kernel.scan_snapshot_api
 * Purpose: Bound the mounted scanner's read-only point-in-time device view.
 * Created: 2026-11-26
 * Architecture: The VFS bridge checkpoints before creation and preserves pages
 * through these hooks before buffered writes, direct writes and discard. */
#ifndef NTFS_RS_SCAN_SNAPSHOT_H
#define NTFS_RS_SCAN_SNAPSHOT_H

#include <linux/ioctl.h>
#include <linux/types.h>

struct ntfs_rs_scan_request {
    __u64 serial;
    __u64 limit_bytes;
};

#define NTFS_RS_IOC_SCAN_SNAPSHOT _IOW('N', 0xe7, struct ntfs_rs_scan_request)
#define NTFS_RS_IOC_SCAN_STATUS _IOR('N', 0xe8, __u64)
#define NTFS_RS_SCAN_MAX_BYTES (128ULL << 20)

#ifdef __KERNEL__
#include <linux/fs.h>
#include <linux/rwsem.h>

struct ntfs_rs_scan_snapshot;

typedef int (*ntfs_rs_scan_read_t)(void *, u64, unsigned char *, size_t);

/* All hooks run under the bridge's exclusive device I/O lock. */
int ntfs_rs_scan_begin(struct file *origin, struct rw_semaphore *lock,
    struct ntfs_rs_scan_snapshot **slot, ntfs_rs_scan_read_t read,
    u64 length, u64 limit_bytes);
void ntfs_rs_scan_preserve(struct ntfs_rs_scan_snapshot *snapshot, u64 offset, u64 length);

#endif

#endif
