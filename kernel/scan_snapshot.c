// SPDX-License-Identifier: MIT OR GPL-2.0-only
/* Module: kernel.scan_snapshot
 * Purpose: Preserve overwritten device pages for a bounded, read-only scan.
 * Created: 2026-11-26
 * Architecture: The bridge owns checkpointing and device serialization. This
 * descriptor pins its mount and discards all preimages on final close. */

#include <linux/anon_inodes.h>
#include <linux/compat.h>
#include <linux/file.h>
#include <linux/module.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/xarray.h>
#include "scan_snapshot.h"

#define NTFS_RS_SCAN_READ_BYTES (64U << 10)

struct ntfs_rs_scan_snapshot {
    struct file *origin;
    struct rw_semaphore *lock;
    struct ntfs_rs_scan_snapshot **slot;
    ntfs_rs_scan_read_t read;
    struct xarray pages;
    u64 length;
    u64 limit_pages;
    u64 saved_pages;
    int error;
};

/* Snapshot failure never makes an otherwise valid filesystem write fail.
 * Every later read and the scanner's final status check report that failure. */
void ntfs_rs_scan_preserve(struct ntfs_rs_scan_snapshot *snapshot, u64 offset, u64 length)
{
    u64 first, last, at;

    if (!snapshot || snapshot->error || !length)
        return;
    if (offset > snapshot->length || length > snapshot->length - offset) {
        snapshot->error = -EIO;
        return;
    }
    first = offset >> PAGE_SHIFT;
    last = (offset + length - 1) >> PAGE_SHIFT;
    for (at = first; at <= last; at++) {
        unsigned char *page;
        size_t amount;
        int error;

        if (xa_load(&snapshot->pages, at))
            continue;
        if (snapshot->saved_pages == snapshot->limit_pages) {
            snapshot->error = -ENOSPC;
            return;
        }
        page = kmalloc(PAGE_SIZE, GFP_NOFS | __GFP_NOWARN | __GFP_NORETRY);
        if (!page) {
            snapshot->error = -ENOMEM;
            return;
        }
        amount = min_t(u64, PAGE_SIZE, snapshot->length - (at << PAGE_SHIFT));
        error = snapshot->read(file_inode(snapshot->origin)->i_sb, at << PAGE_SHIFT, page, amount);
        if (!error)
            error = xa_err(xa_store(&snapshot->pages, at, page, GFP_NOFS | __GFP_NOWARN | __GFP_NORETRY));
        if (error) {
            kfree(page);
            snapshot->error = error;
            return;
        }
        snapshot->saved_pages++;
    }
}

static int ntfs_rs_scan_copy(struct ntfs_rs_scan_snapshot *snapshot, u64 offset,
    unsigned char *output, size_t length)
{
    while (length) {
        size_t within = offset_in_page(offset);
        size_t amount = min_t(size_t, length, PAGE_SIZE - within);
        const unsigned char *page = xa_load(&snapshot->pages, offset >> PAGE_SHIFT);
        int error;

        if (page) {
            memcpy(output, page + within, amount);
        } else {
            error = snapshot->read(file_inode(snapshot->origin)->i_sb, offset, output, amount);
            if (error)
                return error;
        }
        offset += amount;
        output += amount;
        length -= amount;
    }
    return 0;
}

static ssize_t ntfs_rs_scan_read(struct file *file, char __user *output, size_t length, loff_t *position)
{
    struct ntfs_rs_scan_snapshot *snapshot = file->private_data;
    unsigned char *buffer;
    size_t done = 0;
    int error = 0;

    if (*position < 0)
        return -EINVAL;
    if (*position >= snapshot->length || !length)
        return 0;
    length = min_t(u64, length, snapshot->length - *position);
    buffer = kmalloc(min_t(size_t, length, NTFS_RS_SCAN_READ_BYTES), GFP_KERNEL);
    if (!buffer)
        return -ENOMEM;
    while (done < length) {
        size_t amount = min_t(size_t, length - done, NTFS_RS_SCAN_READ_BYTES);

        down_read(snapshot->lock);
        error = snapshot->error;
        if (!error)
            error = ntfs_rs_scan_copy(snapshot, *position, buffer, amount);
        up_read(snapshot->lock);
        if (error)
            break;
        /* A fault may touch this filesystem. Never copy under its I/O lock. */
        if (copy_to_user(output + done, buffer, amount)) {
            error = -EFAULT;
            break;
        }
        done += amount;
        *position += amount;
    }
    kfree(buffer);
    return done ? done : error;
}

static loff_t ntfs_rs_scan_seek(struct file *file, loff_t offset, int whence)
{
    struct ntfs_rs_scan_snapshot *snapshot = file->private_data;

    return fixed_size_llseek(file, offset, whence, snapshot->length);
}

static long ntfs_rs_scan_status(struct file *file, unsigned int command, unsigned long arg)
{
    struct ntfs_rs_scan_snapshot *snapshot = file->private_data;
    int error;

    if (command != NTFS_RS_IOC_SCAN_STATUS)
        return -ENOTTY;
    down_read(snapshot->lock);
    error = snapshot->error;
    up_read(snapshot->lock);
    if (error)
        return error;
    return put_user(snapshot->length, (__u64 __user *)arg);
}

static int ntfs_rs_scan_release(struct inode *inode, struct file *file)
{
    struct ntfs_rs_scan_snapshot *snapshot = file->private_data;
    unsigned long index;
    void *page;

    down_write(snapshot->lock);
    *snapshot->slot = NULL;
    up_write(snapshot->lock);
    xa_for_each(&snapshot->pages, index, page)
        kfree(page);
    xa_destroy(&snapshot->pages);
    fput(snapshot->origin);
    kfree(snapshot);
    return 0;
}

static const struct file_operations ntfs_rs_scan_ops = {
    .owner = THIS_MODULE,
    .read = ntfs_rs_scan_read,
    .llseek = ntfs_rs_scan_seek,
    .unlocked_ioctl = ntfs_rs_scan_status,
    .compat_ioctl = compat_ptr_ioctl,
    .release = ntfs_rs_scan_release,
};

int ntfs_rs_scan_begin(struct file *origin, struct rw_semaphore *lock,
    struct ntfs_rs_scan_snapshot **slot, ntfs_rs_scan_read_t read, u64 length, u64 limit_bytes)
{
    struct ntfs_rs_scan_snapshot *snapshot;
    struct file *file;
    int fd;

    if (*slot)
        return -EBUSY;
    if (limit_bytes < PAGE_SIZE || limit_bytes > NTFS_RS_SCAN_MAX_BYTES)
        return -EINVAL;
    if (!length || length > MAX_LFS_FILESIZE)
        return -EOVERFLOW;
    fd = get_unused_fd_flags(O_CLOEXEC);
    if (fd < 0)
        return fd;
    snapshot = kzalloc(sizeof(*snapshot), GFP_NOFS);
    if (!snapshot) {
        put_unused_fd(fd);
        return -ENOMEM;
    }
    file = anon_inode_getfile("slate-ntfs-scan", &ntfs_rs_scan_ops, snapshot, O_RDONLY);
    if (IS_ERR(file)) {
        kfree(snapshot);
        put_unused_fd(fd);
        return PTR_ERR(file);
    }
    snapshot->origin = get_file(origin);
    snapshot->lock = lock;
    snapshot->slot = slot;
    snapshot->read = read;
    snapshot->length = length;
    snapshot->limit_pages = limit_bytes >> PAGE_SHIFT;
    xa_init(&snapshot->pages);
    file->f_mode |= FMODE_PREAD;
    *slot = snapshot;
    fd_install(fd, file);
    return fd;
}
