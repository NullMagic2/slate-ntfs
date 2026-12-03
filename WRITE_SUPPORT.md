<!--
Module: documentation.write_support
Purpose: Track implemented writing operations, evidence and release limits.
Created: 2026-10-01
Architecture: This tracker connects core and VFS behavior to validation evidence.
-->

# Write support implementation tracker
## VFS feature status

Linux and native views share the writer, canonical page cache and native ACL
authorization. The shared engine passes the writer lifecycle and crash suites;
the mounted VFS paths below compile for Ubuntu 22.04/5.15 and WSL 6.18 but need
runtime, crash and Windows validation. In-place user-data overwrites and partial
punch-hole edge zeroing can tear.

Run `ntfs-chkdsk --recovery-status DEVICE` to see the active volume flags. The
[volume flag table](ARCHITECTURE.md#volume-flags) lists all 16 bits and their effect on writable mounts.

| Feature | Implemented in source | Remaining |
| --- | --- | --- |
| Directories / attribute lists | mkdir/rmdir, checked resident and nonresident lists, external index attributes, family assembly and journaled publication. Parent lookup validates all filename parent references through the same resolver. | Bounded record/list/index capacity; runtime and crash validation of external layouts. |
| NTFS change journal | Writes on an active `$UsnJrnl` append file, directory, link, security and EA change reasons. Last close combines outstanding reasons. Volumes with modified-range tracking also receive chunk-aligned V4 extents. The existing journal ID is preserved. | Invalid or unknown journal formats require read-only access or offline inspection. |
| Timestamps / stat | Creation/birth time, mtime, ctime and atime at 100 ns precision; statx birth-time mask, allocated blocks and compression/encryption attributes. Explicit time changes and writeback persist through Rust. Alternate-view accesses update canonical atime; truncate, link removal and rename update times. | Runtime persistence and concurrency validation of this merge. |
| Locking / leases | POSIX, flock and OFD operations share canonical files. F_SETLEASE is wired; shared open/write accounting gates leases and opens/truncate/fallocate break conflicting leases across cached views. | Runtime race and lease-break validation; network NFS. |
| Notifications | Cached inode and directory projections receive namespace, data and attribute notifications. The companion WSL patch routes path/range events and permission denials across live mounted views, reconstructing uncached paths below each receiving root. Namespace events carry the actual child identity. Self events do not notify parents as child events. | Companion WSL patch required for cross-view mount/path events, including permissions; runtime concurrency and namespace teardown validation pending. |
| Symlinks | Resident/nonresident reparse storage, creation and target resolution, including targets up to 4096 bytes. | Windows interoperability and crash validation of nonresident storage. |
| Hard links | Filename extension records; complete family name-count checks; special-file links and transactional temporary-file publication with data sizes. | Transaction/list capacity bounds; symbolic-link hard links remain unsupported. |
| Special files | Linux-mode FIFOs, sockets and devices; WSL eight-byte LXDEV creation and recognized WSL special reparse tags. | Native-mode creation is refused; broader interoperability validation. |
| O_TMPFILE / orphans | Nameless marked records, publication, failed-creation cleanup, final eviction and mount-time orphan reclamation. | Expanded interruption and security validation. |
| Rename | Replacement, exchange and atomic WHITEOUT (Linux view, CAP_MKNOD, character device 0:0); replaced open files retain durable orphan state. | Complete crash matrix; whiteouts retain standard NTFS records/EAs. |
| mmap / writeback | Adjacent dirty pages share a bounded write through the journaled writer. Each batch respects the flush range, clean gaps and EOF. Failed writes are reported and redirtied for retry. | Linux 7.0 verified concurrent fsync, page migration and retry after ENOSPC. Large folios are disabled. |
| Direct / nonblocking I/O | O_DIRECT uses owned bounce buffers and synchronous bios, ordered against file and block caches. NOWAIT supports an already-dirty, uptodate cached-page overwrite with trylocks and fault-disabled copying; other paths return EAGAIN. | Direct reads return up to 256 KiB per call; writes retain the 1 MiB transaction bound. Old kernels without kiocb_modified conservatively require cached NOSEC before NOWAIT. Mixed I/O and fault/race validation pending. |
| Allocation / truncate | Ordinary/KEEP_SIZE, punch, zero, aligned collapse/insert and unshare range operations; sparse FIEMAP, copy/splice; split DATA supported within bounds. | Reflink/dedupe is intentionally unsupported to preserve Windows/ntfs-3g ownership semantics; larger plans; sparse-range crash validation. |
| Permissions / ACLs | Explicit SID mapping, native rights, chown, Linux modes, POSIX access/default ACL get/set/list, atomic inheritance, chmod-mask adjustment, parent set-GID inheritance and VFS privilege removal before writes/mmap/range edits. | Runtime ACL/set-ID validation; broader Windows policy. |
| Linux security xattrs | `security.*` get/set/remove/list uses standard NTFS EAs, including `security.capability` and `security.selinux`. VFS/LSM authorization remains authoritative. LSM creation labels join inherited ACLs in the create transaction, including temporary files and whiteouts. Security labels remain active in both Slate views. Capability changes invalidate cached privilege checks across views; NOWAIT refuses cold checks. | Compiled for Ubuntu 22.04 / 5.15 and custom WSL 6.18; capability execution/stripping, enforcing SELinux transitions, cross-view relabel races, remount persistence and crash validation have not run for this revision. Windows does not enforce Linux labels/capabilities. |
| NFS export | Sequence-checked handles, d_splice_alias lookup, checked parent reconstruction and metadata commit. | Real nfsd/client testing. |
| Superblock lifecycle | write_inode, sync_fs, freeze/thaw, clean rw-to-ro writer finish, full-sync shutdown on file or directory descriptors. | Writable remount reuses admission only under continuous kernel protection of the same whole device. Other remounts run full admission. Poisoned sessions remain refused. |
| Names / views | Native case folding, exact Linux names, shared identity/cache and per-view restrictions. | Full Steam/Proton workloads and Windows interoperability. |

## Hibernation override policy

`hibernation::write_gate` blocks writes for an active or ambiguous saved
Windows session. An override (`ntfs-write-lab --override-hibernation`) may only
apply to a recognized active image and yields `DiscardRequired`, not write
permission; short or unknown headers, interrupted resumes and inspection
failures still block. This is stricter than NTFS-3G's `remove_hiberfile`,
which only rejects `HIBR`/`hibr` signatures and still refuses a log with
Windows cached metadata.

A discard must re-read the file identity, links, attributes, index entries and
allocation after an exclusive offline open, then delete through the ordinary
journaled unlink path and verify absence before clearing the gate. Until that
exists the override refuses active images without creating a copy. The
copy-only `ntfs-hiber-discard-lab` prototype handles only a narrow
uninitialized-log layout and is not the production path. Windows 11 leaves a
`WAKE` header after resume; see tests/windows/VDI_CASE_2022.md.

## Implemented and selectively exercised

- Initial rw mounts on supported clean volumes, without CONFIG_RUST or a
  loop-device-only mount restriction. Fault injection remains loop-only.
- VFS resident/nonresident writes, growth, truncation, append and zero-filled
  holes; initialized nonresident overwrites write in place, and growth appends runs.
- Regular-file creation and closed-file unlink through the shared B-tree editor.
  File/namespace/allocation changes share one native transaction. MFT capacity
  growth is a preceding durable transaction, so failed creation can leave free capacity.
- Native hard links are no longer constrained to `$FILE_NAME` attributes that fit
  in the base FILE record. Long/many names spill into validated extension records,
  the resident or nonresident `$ATTRIBUTE_LIST` is rebuilt in the same transaction, and empty
  extension records are reclaimed as links are removed. Direct coverage forces
  multiple extensions and mounted coverage uses twelve long links. Unlink of a
  nonfinal name leaves data and handles intact; last-link VFS removal creates a
  durable marked orphan. Final canonical inode eviction queues it for a
  background worker that frees it in bounded transactions, settling the device
  cache and releasing io_lock between them; unmount, remount read-only and
  freeze wait for that queue. The next writable mount reclaims any orphan left
  by a crash or a non-I/O reclaim failure. If reclamation needs space to replace
  a nonresident attribute list, offline journal completion can reuse that
  list’s existing allocation when the shorter list fits.
- MFT data growth, initialization of newly exposed records, slot reuse and
  mirror publication. Inode cache identity includes the MFT sequence number.
- Creation/deletion and rename support splitting multi-level directory indexes.
- File/directory rename across directories, case-only rename, index splits,
  root push-down/collapse, destination replacement and `RENAME_EXCHANGE`. A
  replaced last-link destination is orphaned atomically with the move. The ancestry
  check follows parent filenames across MFT extension records and rejects
  moves into the directory’s own subtree.
- Journaled MFT bitmap/data growth and recovery through MFT extension mappings.
- Native descriptor xattr and chown, SDS dedupe/append, SII/SDH updates and
  immediate RCU descriptor-cache publication; explicit native security/restore/
  take-ownership grants. Default root/Administrators have no implicit grants.
- Linux/native mount policies in Rust, C, Python and ntfs-mount. Default Linux mode
  adds persistent ordinary chmod/execute bits through `$LXMOD`, preserving native ACLs.
- Exact-case POSIX names, shared writable/private mmap, page-cache dirty/writeback,
  native hard links, advisory locking, notifications, real free-space reporting and
  directory fsync. Allocation/KEEP_SIZE, punch, zero, collapse/insert and unshare
  fallocate modes, FIEMAP, copy-file-range and
  explicit splice read/write paths are wired through the mounted VFS. The bridge
  selects 5.15 page `writepage`/`writepages` and legacy lock APIs or newer folio/lease APIs from the
  target headers.
- Truncate through `setattr` is exercised with filename extension records actually
  present: the regression forces a resident `$ATTRIBUTE_LIST`, then shrinks, grows,
  writes and shrinks again through hard-linked names and verifies the result after
  remount in earlier tests. Current source also handles bounded split/external
  DATA layouts; this merged revision has not run that matrix.
- NFS export operations are wired through `s_export_op`: sequence-bearing 48-bit
  MFT references form stable file handles, connectable handles carry the parent,
  stale sequences return `ESTALE`, positive lookup uses `d_splice_alias`, and
  `get_parent` follows checked filename attribute-list extensions. Local exportfs
  handle round trips are covered; end-to-end nfsd/client testing remains open.
- Superblock lifecycle hooks are explicit: `write_inode` journals inode times,
  `sync_fs` checkpoints, freeze/thaw is wired, and rw->ro reconfiguration performs
  full VFS writeback followed by a clean `Writer::finish`. A full-sync shutdown
  ioctl on files or directories deliberately keeps the dirty marker and rejects
  subsequent writes with I/O error. A later writable remount refuses a
  poisoned writer.
- Linux-mode FIFO/device/socket `mknod` and `O_TMPFILE` creation/publication, plus
  POSIX access/default ACL get/set/list and chmod mask updates. Native mode keeps
  refusing Unix special nodes and chmod.
- Native write/create/delete authorization and basic ACE inheritance, with
  creator SID substitution and ordered allow/deny preservation.
- Verified empty-journal reopening and journaled mount/unmount flag transitions,
  including offline recovery when only the primary or mirror was written.
- Copy-only LFS 1.1/2.0 discovery, tail/group/spanning records and nonempty
  checkpoint tables; repeated updates, global undo ordering, transaction-ID
  reuse, compensation and completed top-level actions in supported histories.
- DeleteDirtyClusters invalidation and HotFix redirection during analysis.
- Metadata replay primitives and target resolution for MFT/attributes/runlists,
  bitmap/index changes, including MFT growth dependencies in tested histories.

Tests run only through selected test.sh targets, never during builds.

## Compressed and encrypted files

Slate reads and writes LZNT1 compression units. Sparse units retain their holes.
Incompressible units occupy ordinary allocated clusters.

Slate reads and writes RSA-protected EFS files that use AES-256, 3DES or DESX.
New files use AES-256 and a fresh file key. An encrypted directory passes
encryption to new files and subdirectories. Mounted creation uses the
creator's most recently imported certificate. Creation fails if the selected
key is unavailable. Ordinary file permissions still apply.

```sh
ntfs-efs import-key --key user.pfx
ntfs-efs forget-key FINGERPRINT
```

The import prints the certificate fingerprint and links the private key into
the current user's Linux keyring. A matching recipient or recovery key grants
access to an existing file. Withdrawing it prevents new reads and mappings
that rely on that key. An existing authorized mapping keeps its access,
including writeback of shared changes. Private mappings use copy-on-write.

For offline work, supply a PKCS#12 bundle and a regular NTFS image. An
encrypted bundle prompts for its password or accepts `--password-fd FD`.
Writes read replacement bytes from standard input and publish a separate
output image on success. Use `--stream NAME` to select a named data stream.
Omitting it selects the default stream. A new named stream uses the file's
existing key. Creation checks names with the volume's case-folding rules.

```sh
ntfs-efs read --key user.pfx --image volume.img /documents/file > document
ntfs-efs write --key user.pfx --image volume.img --output-image updated.img /documents/file < replacement
ntfs-efs create-directory --key user.pfx --image volume.img --output-image dir.img /private
ntfs-efs create-file --key user.pfx --image dir.img --output-image file.img /private/note < note
ntfs-efs create-stream --key user.pfx --image file.img --output-image added.img --stream attachment /private/note < attachment
```

New files record the creating recipient. Windows domain recovery-policy
enrollment is administered separately. Named-stream selection is available
through the offline tool.

## File deletion and Trash

Deletion reclaims physical runs from supported compressed, sparse and encrypted
streams. Bounded compressed orphan cleanup retains whole compression units,
and mapping edits preserve the compression header and physical allocation size.
The native rename path shares unlink's read-only-file permission check.

Before allocating an entirely zero, bitmap-free initialized MFT slot, the
writer formats and flushes a valid unused record as the transaction's undo
image. Nonzero malformed records remain refused. When the volume enables 8.3 generation, file creation,
directory creation and primary-link rename assign a short name in the destination
directory. An 8.3 spelling can serve both namespaces. Longer names receive a
separate DOS entry, removed with its long name in the same transaction.
Secondary hard links and volumes with generation disabled use standalone names.

Host core, kernel adapter, writer lifecycle and C permission callback checks
pass, including compression boundaries and zero-slot flush failure. The mounted
regression is available through `bash test.sh kernel:file-deletion`; its optional
`--windows-source` fixture supplies compressed files and paired DOS names.
The ignored writer case uses `SLATE_WINDOWS_DELETE_SOURCE`. These mounted and
Windows-specific cases require separate execution; the host checks do not
establish live GIO behavior or all compressed-reclamation crash boundaries.

## Still required for general production writes/recovery

- Larger namespace shapes beyond the bounded filename-extension/transaction
  capacity and unsupported rename modes such as `RENAME_WHITEOUT`.
- Larger allocation plans and attribute-list expansion beyond current bounded
  records/transactions. Creation is now connected to expanded MFT growth.
- Recovery across arbitrary Windows histories, unresolved prepared transactions,
  deleted or extensively remapped streams and all metadata dependencies.
- Windows interoperability validation for these new allocation/namespace
  operations; current interruption fixtures and NTFS-3G readback do not prove it.
- Richer inherited policy, audit/MIC enforcement and security
  policies beyond the supported attribute-family capacity. Unsupported policy
  is refused, not discarded.
- Broader geometries, read-only -> writable remount and
  in-place repair. rw->ro clean shutdown is implemented. Writeback still needs a wider memory-pressure and
  crash-interruption matrix.
- Transactional hibernation discard and complete recovery integration before
  dirty Windows volumes may be mounted writable.

The earlier same-size resident overwrite subset passed Windows 11 replay and
read-only chkdsk comparison; see tests/windows/NATIVE_RECOVERY_RESULTS.md.
That evidence does not extend automatically to the new operations.

Both compatibility views support the `dosdevices/c:` and `dosdevices/z:`
symlinks used by Wine and Proton. A prefix that needs Linux naming rules, such
as components ending in a dot or a space, can use a per-application Linux
view through `ntfs-run --compatibility=linux`.

Wine Staging and Proton Experimental created prefixes and ran Win32 file I/O
on disposable Slate NTFS volumes. Both prefixes reopened after remount and
through the per-application Linux view. Steam client and game testing remains
open.

The `kernel:parallel-crash-vm` test selector runs concurrent creation and
recovery in a disposable QEMU guest with 256 MiB RAM. Use
`bash test.sh kernel:parallel-crash-vm --help` for the kernel, module, checker
and source-image arguments. The source image is copied before every power cut.

The writing checks have independent selectors. Use `writing:access-vm --help`
to build a mounted inheritance, overwrite/truncation and WSL metadata fixture
from a disposable source image. Its Windows manifest is consumed by
`writing:windows --qmp SOCKET --agent SOCKET --manifest FILE --output NEW_DIR`.
The Windows judge checks inherited allow/deny access with privileges disabled,
mapped owner/group identities, file hashes and the mode/custom EAs through
native APIs, then runs read-only CHKDSK.

`writing:compaction --help` captures every write and flush of MFT tail compaction,
including a live record in the relocated tail, and requires successful replay
validation and a complete audit of every recovered output. Supplying the QMP
and guest-agent sockets also runs the Windows content and CHKDSK judge on private
copies. An empty redo/undo schedule still converges differing restart copies;
the selected validated checkpoint is retained instead of advancing it again.

`writing:report --output DIR` regenerates the existing writing matrix and linked
recorded evidence in one command. Rendering does not run tests. Physical timing
uses `python3 kernel/tests/benchmark_physical.py MOUNT --output NEW_FILE`; it
creates and removes only its temporary files on an explicitly selected writable
mount. Normal device unmounts and module replacement require separate host
coordination and are not performed by that benchmark.

`writing:prefix --help` runs the shared Win32 keyboard/save probe with Wine and
Proton, then reopens each private prefix and verifies its saved content. It uses
a separate Xvfb display and removes only its own temporary directory. An
optional installed Bejeweled 3 copy runs under Wine and emits before/after input
screenshots for review; this does not establish Steam client or arbitrary game
compatibility. Select the desired mount through `ntfs-run` when the workload
needs a private Linux naming view.
