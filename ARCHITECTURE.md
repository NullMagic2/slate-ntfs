<!--
Module: slate_ntfs::architecture
Purpose: Describe module boundaries, implementation status and style conventions.
Created: 2026-09-30
Architecture: Guides changes across the Rust core, offline tools and Linux VFS bridge.
-->

# slate-ntfs architecture

## Goal

Build a Rust-first NTFS filesystem for Linux with checked on-disk parsing, writable VFS operations, and Windows-compatible crash recovery. Linux is the sole product target, including userspace recovery tools. Windows fixtures check NTFS interoperability; they do not define another product target. Rust owns NTFS interpretation, transactions, ordering, and flush decisions; the C bridge supplies Linux VFS callbacks and block I/O.

Source formatting, module headers, comments and documentation creation follow
[STYLE_GUIDE.md](STYLE_GUIDE.md).

The allocation-free `bytes` module owns checked little-endian reads and writes.
Record editors keep their public writer names as reexports, and metadata replay
and BitLocker parsing use the same bounded accessors. `filename_metadata` owns
borrowed FILE_NAME views, layout constants and transactional cache refresh, shared
by index readers, namespace editors and offline repair. Exact attribute framing
and prefix index-key framing remain separate operations. Callers retain empty-name,
namespace and character policies; parsing preserves cached metadata without
deciding whether it needs a refresh. The facade exposes `filename` as an alias
of this single implementation, and `index::FileName` remains a reexport.
The permissions `i18n` module likewise owns its private catalogs and lookup
logic, keeping each translation key and its consumers in one implementation.

The checks belong to these boundaries:

| Check | Responsibility |
| --- | --- |
| `automount:unit` | User-manager execution, direct invocation and process credential dropping |
| `permissions:unit` | Policy conversion, write intent, remount outcomes, state verification and translations |
| `kernel:permission-callback` | Real C callbacks with kernel API test doubles: granted/denied read, execute and directory probes; internal-open credential scope and error unwind in all three open API variants; public mmap identity, noexec and shared-write gates |
| `kernel:desktop-permissions` | Disposable mounted image: GIO capabilities, create/write/rename/delete, group rights, read-only transitions and attribute notifications |
| `kernel:hidden-moves` / `kernel:hidden-chooser` | Disposable mount: complete GIO moves, default display hiding and GTK show-hidden toggles |
| `kernel:file-deletion` | Disposable mounted image: GIO Trash, permanent deletion, DOS aliases, compressed streams and subsequent writes |
| `kernel:hard-link-deletion DIR` | Disposable mounted image: cross-parent hard links, surviving content, last-link removal and retained Windows witnesses |
| `kernel:legacy-name-deletion DIR` | Disposable legacy-name fixture: deletion, rename, exchange, replacement and canonical/legacy collision precedence |
| `kernel:deletion-matrix-vm` | Private mounted image: nonempty/open directories, open unlink, Trash, native EFS/ADS/sparse/reparse retirement, DELETE/DELETE_CHILD ACLs, groups, sticky/immutable/append flags and read-only refusal |
| `kernel:boot-repair-vm` | Scheduled checks, mounted-volume fences, fsck/mount ordering, durable resume and pre-mount NTFS root repair |
| `kernel:shutdown-vm` | Private systemd/logind guest: logout with open deletion orphans, reboot, USB removal, recovered mounts and surviving content |
| `kernel:reclaim-vm` | Private guest: concurrent creators/readers/deleters with fsync; trace entry/return proves uncached lookups progress during bounded reclamation |
| `writer:lifecycle` | Real NTFS image creation/deletion and writer durability behavior |

The ignored writer lifecycle case
`scattered_orphan_reclamation_exceeds_one_bitmap_transaction` takes a fresh
1 GiB image through `SLATE_LIFECYCLE_LARGE_SOURCE`. It checks cleanup across
20 bitmap sectors, preallocated attribute-list storage and an orphan marker
in an extension record. Reclamation retains the marker until final deletion
and limits each tail release to the transaction's remaining bitmap capacity.

The live desktop test requires a matching module, root and loop devices on a
test host with no Slate module already loaded. It refuses to replace an active
driver or touch existing mounts. Callback tests and build checks do not replace
this live validation. Builds do not run tests automatically.

The shutdown guest takes explicit kernel, module, checker, fixture and output
paths. It attaches only a fresh copy of a regular image, with no host device or
network access. The bridge counts open, queued and actively reclaimed orphans;
idle parking and clean remount wait for that count to reach zero. Writeback and
flush errors poison the session. The shutdown hook remounts surviving writable
Slate mounts read-only, including data mounts with escaped names. Offline journal
completion can stage cleanup of marked, zero-link deletion orphans through the
same core reclaimer. A complete audit before cleanup must find no other class of
error, and the final audit and writable admission still precede external journal
publication. Unmarked lost files require separate structural repair.

The reclaim guest reuses the shutdown runner with a workload-specific helper and
controller. It registers guest-only kprobes and trace markers, measures lookup
and last-close latency, and checks durable surviving bytes. The ignored lifecycle
test `concurrent_reclaim::allocated_retirement_matches_after_concurrent_reclaim`
takes `SLATE_RECLAIM_SOURCE`, `SLATE_RECLAIM_RESULT` and `SLATE_RECLAIM_REFERENCE`;
it checks every retired family record and requires a validated new owner for any
old data or attribute-list cluster reused by the concurrent workload.

The deletion matrix runner accepts `--repository-fixture DIR`, where DIR holds
`tree/.git/HEAD` and `repository-manifest.json` with a HEAD identity, file hashes
and a read-only loose-object path. The guest reuses the GIO tree walker to move
the repository from NTFS to RAM and back, permanently remove another copy, and
check Git integrity, bytes, source cleanup and subsequent writes as an ordinary
user. Native HIDDEN/SYSTEM and read-only flags are set explicitly; desktop mount
masks alone do not import these DOS attributes from a RAM fixture.

Shared security descriptor reads resolve the complete checked $Secure family,
including named SDS runs and indexes in extension records. The permission reader
and descriptor writer reuse that resolver and its bounded caller workspace;
foreign or stale extension ownership remains an error.

Security repair reuses the core SII/SDH entry encoder and validates packed ID
keys as well as hash keys. Header recovery requires agreeing complete indexes
and an intact hash-valid permission payload. Cleanup accepts deleted SDS slots
and runs for copy, direct device, fsck and scheduled repairs. Referenced IDs and
permission bytes survive unchanged. Cleanup journals bind the selected operation,
so a resume cannot silently drop that choice. Lost shared or inline permissions
receive restricted SYSTEM/Administrators defaults; unresolved per-file IDs become
modern zero-ID defaults through the same core encoder. Valid permission bytes,
including opaque or padded inline values, are preserved. Conflicting valid copies,
ambiguous families and device read errors still refuse. A changed descriptor size
uses the existing disk-backed stream publisher before rebuilding its indexes. Run
`SLATE_LIFECYCLE_SOURCE=IMAGE ./test.sh writer:lifecycle security_family::`
for the descriptor growth, replacement and foreign-owner regression.

Existing resident index roots may exceed the writer's growth target, including
roots stored in extension records. Metadata refresh and shrinking deletions retain
that room; growth beyond it still uses the normal split path. Select
`geometry::imported_large_root_allows_metadata_refresh_and_deletion` with
`SLATE_LIFECYCLE_SOURCE` to check stale filename caches, both root locations and
immediate or deferred reclamation on a private image.

Journal open-attribute slots remain unique throughout the retained history.
The writer resets their bounded offset counter only after a durable checkpoint,
and checkpoints before the native 16-bit slot space is exhausted. This prevents
a later OPEN from suppressing earlier redo during native recovery. The writer
lifecycle selector `open_attribute_slots_checkpoint_before_u16_exhaustion` uses
`SLATE_LIFECYCLE_LARGE_SOURCE`; the crash selector also rejects duplicate slots.

The native sparse continuation control creates a Windows fixture with
`kernel/tests/test_sparse_family_windows.ps1 -Drive X:` on a disposable data
volume. Select `native_storage::sparse_continuations_release_all_family_storage`
with `SLATE_NATIVE_SPARSE_FAMILY_SOURCE` and optional
`SLATE_NATIVE_SPARSE_FAMILY_RESULT`. It requires more than twenty family records,
checks real holes, and accounts for every retired record and allocated cluster.
The mounted deletion runner also removes that fixture when present.

## Human-readable files and module headers

[STYLE_GUIDE.md](STYLE_GUIDE.md) owns formatting, module headers, creation-date
provenance, reusable types, named constants and comment conventions. Module headers
explain local responsibilities and callers; this document records how modules work
together and their directory layout. Update both when merging or moving code.

## Current state

Current package and kernel-module version: **0.7.8**. The kernel module is `slate-ntfs.ko`, loaded as `slate_ntfs`; before 0.7.1 it was `ntfs_rs`. The filesystem type stays `ntfsrs`. Both names register that type, so the package and `mount.ntfs` unload a loaded `ntfs_rs` before loading `slate_ntfs`, and the package deletes leftover `ntfs_rs.ko` builds.

BitLocker metadata parsing and protector unlock run in userspace. `ntfs-mount` builds a dm-crypt mapping for XTS, CBC or CBC-plus-diffuser sectors and a dm-linear view for the relocated NTFS boot region and reserved FVE areas, then mounts that view with the ordinary NTFS kernel driver. Fully encrypted idle volumes may be written; volumes still converting mount read-only. Direct `bitlocker_key=` mounts and the kernel AES bridge are removed. TPM-only unlock and BitLocker creation/removal remain open. Retained synthetic-image mounts and the Ubuntu 22.04 module build pass; real Windows BitLocker image, crash and interoperability validation remain open.

The shared `no_std` Rust core serves the library and experimental Linux module on x86_64 and little-endian ARM64. Rust owns transactions, ordering and durability; the C bridge provides VFS callbacks and block I/O. Checking, offline repair and recovery live in a separate tools crate. Mounted writes require supported volume geometry, a clean volume and an explicit SID map. General dirty-history recovery remains an offline operation. ARM64 has compile coverage only; its mounted and boot behavior remains unvalidated.

The C bridge now reads and stages boot/metadata bytes through the block-device page cache using page or folio mapping helpers, without direct `buffer_head` calls. Rust still controls checkpoint and flush ordering; the bridge still runs `sync_blockdev` before the device cache flush. Direct data I/O continues through bios. This is a build-checked I/O change; mounted crash behavior and performance have not been measured yet. A regular file reads ahead at least 4 MiB (`NTFS_RS_MIN_READAHEAD_BYTES`), widened from Slate's `readahead` callback: a device that reports no optimal I/O size otherwise gets the kernel's 128 KiB, one batch in flight. File readahead and `read_folio` map each batch of up to 256 KiB through Rust (`ntfs_rs_map_file`) and submit asynchronous bios straight into page-cache pages that lie wholly inside an initialized extent below EOF. Holes, resident and partially initialized pages, EOF tails and, on writable mounts, extents with dirty block-cache pages or held metadata images still go through the synchronous Rust reader. Buffered `write_iter` calls start asynchronous block-cache writeback each time a writer crosses a 1 MiB file offset, so drains find little left to write. The custom buffered file path remains in place; iomap, large file folios and delayed allocation have not been adopted. `statfs` counts `$Bitmap` once per write session and then applies `Writer::allocated_delta`, the net clusters that committed and pending transactions have allocated, taken from the `$Bitmap` sectors each transaction patches; a changed volume is recounted after `NTFS_RS_SPACE_RECOUNT_MS` in case a change bypassed the writer. A count reads all of `$Bitmap` under `io_lock`, about 130 ms on a 1 TB volume, and Wine asks for free space hundreds of times while a game starts. Dentries carry their folder's namespace epoch; after a change in that folder, revalidation looks a positive name up again and keeps the dentry when it still names the same file. Declaring it stale would make the VFS run `d_invalidate`, which unmounts everything beneath it, such as the Steam runtime container's bind mount of a game folder.

Ubuntu 22.04's initramfs can load the `slate_ntfs` module for `rootfstype=ntfsrs`; the module exports a filesystem alias and the package provides an installer, module hook and early loader. Retained QEMU images boot both a static init and a complete Ubuntu systemd root from NTFS, remount `/` writable, write files and shut down cleanly on consecutive boots. A late systemd shutdown hook remounts the NTFS root read-only. The Ubuntu root also survived QEMU S3 suspend and full hibernation to a separate swap disk: the next boot resumed the saved session, wrote the root and shut down with a clean volume flag. A dirty root remains read-only until offline recovery. Physical power-state transitions and Linux resume from a swap file on NTFS remain unvalidated.

`Volume::read_mft_zero` reads `$MFTMirr` when an interrupted write tore record 0, and replay planning takes a torn mirrored record from the mirror and any other torn record from the undo image of the first transaction in the replayed history that rewrote it; fsck's pre-replay assessment reports hibernation as unknown for a torn root folder and checks again on the replayed view. Clean Windows journal handoff validates both restart pages, retains them while removing obsolete log pages, and publishes a new standard LFS checkpoint before metadata writes. Explicit Linux-flag snapshots live in the ordinary hidden/system `.slate-metadata/linux-flags` file. Restoration checks volume serial, full MFT reference and creation time, preserves existing EAs, and prunes deleted/replaced identities; it never restores by pathname or runs automatically at mount.

The writer batches bounded metadata edits, separates the live log head from the checkpoint, and packs small standard LFS transactions into a fixup-protected page. Committed metadata stays in memory until checkpoint or retention-capacity spill; spill writes already-committed targets without advancing the checkpoint or adding a flush. Larger transactions preserve the update-before-commit barrier. A transaction may take up a structure that a pending one changed, such as an index block a deletion freed; a fresh target read through its protected hold is compared with the protected form of the pending image. Idle fsync adds no flush; checkpoints retain metadata, checkpoint record, secondary restart, then primary restart ordering. A drain that only makes room for a crowded batch (`Writer::make_room`, called by the kernel before each operation) journals the batch without the post-commit flush and records `log_unflushed`; the next commit's barrier, a spill or checkpoint (`settle_log`), fsync, or the periodic drain makes it durable before any of its targets goes home, so committed transactions stay a durable prefix of the log. A batch that freed clusters still drains durably, as its quarantine ends with the drain. Retained targets spill after the next commit's own barrier rather than before it. Together these halve the device flushes of namespace-heavy work such as the Steam runtime's hard-link tree; `room_drains_keep_commit_order_durable` interrupts such a history at every write and flush. In-place initialized overwrites do not set exposure_dirty. fdatasync skips timestamp-only write_inode work while retaining data writeback and journal drain. Disposable-image interruption checks pass for extension names, fragmented append, checkpoint wrapping and truncation; Clean Windows journal handoff passes its fixture-backed crash controls; namespace and retention-capacity controls use independently populated fixtures. Restart copies at the same checkpoint may differ only in the clean-shutdown flag after an interrupted publication; assessment retains the dirty classification and offline replay validates that checkpoint before publishing a converged pair. Conflicting client/checkpoint fields and torn copies remain refused by assessment.

The checker implements supported boot/MFT/family reconstruction, directory rebuilding and invalid-parent reconnection, physical DATA/metadata cross-link cloning, duplicate security-descriptor restoration, EA/reparse framing repairs, and allocation reconciliation. It can rebuild supported `$Secure` indexes from validated `$SDS` descriptors and repair supported reserved metadata families. The merged repair planner adds extension-family publication, reserved-file repair, fragmented relocation, semantic repair checks, and relative-index replay operations. `$BadClus` replacement runs use a disk-backed spool while retaining the merged extension-family repair. Audits and structural plans use disk-backed catalogs, ownership/family queues, patch images and indexes; directory rebuilds stream index pages. Exclusive offline repair streams a durable external preimage/redo journal, revalidates under the device claim and resumes interrupted writes in at most 64 KiB units; the operation remains guarded until final validation. Sector rescue scans the complete source, including allocated and free clusters, and records readable bytes and unresolved EIO ranges externally. A complete archive can be extracted or reintegrated into a new image after identity and sector checks. Native replay spools log pages, records, transaction history, schedules, target descriptors and patch images to private files. Prepared NTFS log transactions retain redo, while active transactions contribute undo chains; checkpoint seeds and reused transaction slots keep that distinction. Equal-length logged attribute updates can cover headers on resident and nonresident streams, with complete record validation before publication. Supported histories use one disk-backed general replay planner. A validated empty LFS 1.1 or 2.0 checkpoint can hand off to the writer; conversion preserves the old checkpoint until its higher-generation replacement is durable. An online scan repairs supported allocation, EA and DATA findings, then queues the remaining worklist externally after a stable snapshot preflight. Mounted checks, scan snapshots and preflight use the selected index policy. The external queue retains that policy; offline spot-fix repeats the same assessment before applying its durable repair journal, and interrupted repair resumes with the same policy. Version 3 queues retain default full checking; versions 4 and 5 preserve the selected policy. General mounted repair and unreadable-byte reconstruction remain open. Mounted typed EA/DATA repair remains narrower than offline repair. The merged semantic and native-replay matrices pass on disposable WSL images; the combined Windows interoperability and crash matrix remains open. This is not a complete CHKDSK replacement.

The CHKDSK checkpoint adds complete-family EA summaries and hard-link counts; per-file and directory duplicate-information checks; nameless-file reconnection with whole-character UTF-16 truncation and retained filename extensions; missing derived `$ObjId`/`$Reparse` creation; and semantic object-ID, quota, USN and reparse audits. Optional object-ID and reparse repairs retain file data and ACLs. Duplicate primary IDs prefer the first retained indexed slot, correcting stale generations, then the first allocated MFT claim. Duplicate index keys and owners retain their first framed row and birth fields. Orphan lookups are dropped without inventing primary IDs. Valid opaque, UNC and volume-GUID reparse payloads are preserved independently of Linux target translation. Generic index values immediately follow their keys; only the complete entry is aligned. Quota recovery retains readable controls from allocated nodes, including disconnected pages. Duplicate owner IDs retain the first framed policy; duplicate SID policies remain preserved under explicit rescan state. Missing controls inherit defaults only when no readable policy survives. Surviving lookup identities repair damaged SIDs without discarding their readable custom limits. Unprovable billing identities are cleared from derived counters for rescan; DATA and ACLs remain intact. Standard `$AttrDef` entries are rebuilt while retaining valid private definitions from damaged tables. Unrecognized live attribute types are removed while ordinary DATA and ACLs survive; intact unused private definitions remain preserved. `$UpCase` retains trusted version-specific mappings; damaged or missing tables use a fixed complete recovery profile, followed by directory rebuilding and an atomic information-checksum update. Table readers resolve extension families. Fixed-size filename and standard-information edits preserve physical attribute IDs and family-list ownership. Change-journal repair validates bounded 4 KiB records across sparse and fragmented storage, preserving valid history and parameter tails. Invalid history advances to a sparse boundary beyond retained file sequence numbers; impossible sequence ranges reset the counters and generation. Deletion clears counters across complete families, restoring standard information to its required base record when necessary. Derived system indexes and compacted SDS streams can allocate fragmented runs and split mapping descriptors across extension records. Optional copy-repair maintenance rescans old bad-cluster declarations only after every source byte is read, and compacts unused shared descriptors while retaining referenced IDs and ACL bytes. Recovery-copy and exclusive offline recovery also accept bad-cluster reassessment: the latest authenticated outcomes from a complete surface read free readable old reservations and retain currently failing clusters, while preserving error history and explicit file-loss accounting. Saved payload receives uncached verification; successful retries can release earlier failures. A complete ownership audit makes unowned released reservations available before relocation; incomplete evidence withholds early reuse. In-place journals bind the reassessment policy and preserve preimages across interruption and resume; older journals retain their original retirement policy. A read-only surface scan reports unreadable physical ranges. Selected assessment and repair outputs pass Windows checks; broader corruption, maintenance and replay comparisons remain unverified. Full CHKDSK parity remains open.

Directory repair reconciles complete filename families, cancels identical stored
pairs within their base/continuation placement class, then merges surviving
parent/text identities without treating cached metadata as name identity.
Canonical system-name collisions preserve the validated system family and
reconnect only the conflicting ordinary claim; unrelated links and DATA remain.
Strong physical family ownership permits rebuilding unusable or duplicate I30
roots after every retained critical key is checked. List membership is refreshed
before metadata summaries are resolved, and temporary empty roots retain proven
directory identity until the complete filename index is published.
Run the image suites with SLATE_NTFS_CHECKER set to the built binary:
`bash test.sh checker:directories IMAGE OUTPUT`,
`bash test.sh checker:directory-membership IMAGE OUTPUT --all`, and
`bash test.sh checker:reserved-collisions IMAGE OUTPUT --all`.
These suites check source preservation, retained DATA/attribute identities,
full and quick audits, refusal of conflicting critical ownership, and repeat
repair convergence on disposable images.

Directory enumeration always includes ordinary HIDDEN/SYSTEM files; display
preferences never decide which children recursive copy or deletion can see.
The C bridge supplies a lookup-only, read-only .hidden stream whose names are
derived by the existing Rust index walker. GIO uses this stream for display,
including on read-only mounts. It is neither stored nor enumerated, and a real
.hidden file takes precedence. The stream pins its parent and view policy,
checks the caller's directory access and refuses metadata/namespace mutation.
Protected NTFS metadata remains controlled by its separate visibility flag. Desktop deletion and rename
follow parent-directory permissions even for ordinary read-only files; strict
native Windows mode retains read-only deletion refusal. Content writes remain
protected in either policy.

The VFS implements mkdir/rmdir, reparse symlinks, Linux special files, temporary files, replacement/exchange/whiteout rename, durable orphans, buffered writes and shared writable mmap. Timestamp persistence, FIEMAP, copy/splice, export handles, leases, cross-view notifications, freeze, bidirectional read-only/writable remount and full-sync shutdown are wired.

The current source adds split DATA and external directory-index assembly/publication, resident and nonresident attribute lists, and nonresident reparse storage for symlink targets up to 4096 bytes. Admitted 1 KiB or 4 KiB MFT records remain on disk; a bounded 16 KiB logical image is used only in scratch. Family publication shares the existing transaction engine. Fallocate supports ordinary/KEEP_SIZE allocation, PUNCH_HOLE with KEEP_SIZE, ZERO_RANGE with optional KEEP_SIZE, aligned COLLAPSE_RANGE and INSERT_RANGE, and UNSHARE_RANGE with optional KEEP_SIZE. Parent resolution for exported handles includes extension records; A Rust-backed index scan supplies exportfs name lookup without opening directories.

The writer reaches every journal page through a map of the journal's pieces on the device (`LogMap`), so a journal Windows left fragmented, as it does after growing one on a full volume, is written, wrapped and recovered like a contiguous one. The pieces live in storage the mount lends for the session, sized for as many mapping pairs as the journal's file record can hold, so the map has no limit of its own; only a journal with a hole is refused. A journal may be as large as its format allows, just under 4 GiB (`MAX_LOG_BYTES`), which is also the largest size Windows accepts; the one-time erase of a journal last used by Windows is written in spans of up to 1 MiB. Windows itself declines to grow a journal into free space fragmented below about a megabyte per run.

The writer takes its sizes from the boot sector (`BootSector::writable_geometry`): clusters of 512 bytes to 2 MiB, 4 KiB index blocks and 1 KiB or 4 KiB file records, on sectors of any size. Fixups always stride 512 bytes, so a 4 KiB sector may hold four records and the sector size itself changes nothing in the engine; the C bridge writes metadata through the block cache, which aligns device requests. Where a cluster is larger than an index block, index VCNs count 512-byte units (`index_vcn_bytes`), and a journal record names its target by cluster with the offset inside it in 512-byte units, as Windows writes them. `$MFTMirr` holds four records or one cluster if that is more; the writer keeps the records below the first user record current there (`mirrored_bytes`), as Windows does, and the checker compares the four that Windows verifies. Allocation steps retain byte ceilings and also respect the bitmap-sector capacity at the volume's cluster size; a capacity refusal leaves the allocation plan unchanged before a smaller retry. File records and index blocks may span nonadjacent clusters. Their complete decoded images retain bounded LCN maps through transactions and batches; journal records name the actual clusters, while protected home writes and cache holds follow each physical piece. Index growth prefers contiguous clusters and can allocate separate clusters when free space is scattered. Journal maps retain byte ranges within each extent, so restart and record pages may also span nonadjacent clusters; the complete page receives fixups before its fragments are published.

Kernel stacks are 16 KiB, and a metadata operation ends in the block layer and the device's driver, which need several of them. The writer is therefore built in the mount's own storage (`Writer::prepare_in` fills a copy of `Writer::BLANK`) and never passes through a stack frame; a transaction carries a few-word copy of the journal map, which views every piece in the lent storage; a drain reads the batch's entries in place; and the kernel adapter drains a crowded batch at the top of each operation (`ntfs_rs_make_room`), before that operation's frames are on the stack. Measured with the kernel's stack tracer on a USB-attached copy of a real volume: 7 KiB at mount and 11 KiB under parallel load.

A directory listing states each entry's file type from the index entry alone: directory or file from the duplicated attributes, link or special file from the duplicated reparse tag; a system-flagged file, which may be an older-style link, is left unknown for the caller to stat. Programs rely on this: GLib's trash code crashes on a listing that leaves types unknown.

Both views accept the characters Windows forbids in a name (`" * : < > ? \ |` and control characters) by escaping them: each is stored as the private-use character U+F000 plus its code, the convention WSL uses, so the on-disk name stays legal for Windows and its checker, and a mounted view shows the original character again. `linux_names` owns this encoding. Lookup and namespace mutation recognize names stored unescaped before that convention, including names in extension records. A canonical exact spelling wins over its legacy spelling; exact spellings win before native case folding, and ambiguous best matches are refused. Removal uses the selected stored filename and index key; new names retain the current encoding policy. The NTFS view keeps refusing what escaping cannot express for new names: a trailing dot or space and the reserved device names.

The 2026-09-29 merge adds WSL special-file/device metadata, temporary-file publication fixes, ACL callback wiring, export alias splicing and clean rw-to-ro writer finish. Stat exposes all four timestamps and allocated blocks; alternate-view atime changes reach the canonical inode. Leases share open/write accounting and cross-view break checks. Cached peer notifications cover namespace, data, access and attribute changes.

The subsequent VFS update adds atomic default-ACL inheritance, parent set-GID inheritance, VFS set-ID removal before content changes, atomic RENAME_WHITEOUT using ordinary WSL device metadata, and fresh writer validation for read-only-to-writable remount. Direct I/O bypasses file and block data caches using synchronous bios; resident data continues through journaled MFT publication. NOWAIT overwrites can copy without faults into an already-dirty cached page, with EAGAIN for paths needing I/O, metadata work or waiting. Reflink/dedupe remains unsupported to preserve Windows/ntfs-3g writable compatibility.

Full path-based cross-view fanotify routing uses the companion patch for the 6.18.33.2 WSL kernel. It snapshots live mounts, reconstructs paths beneath each receiving view root, preserves permission-event denials and range payloads, and avoids recursive delivery and superblock-only duplicate events. Ordinary unmodified kernels retain inode-based peer notifications. No on-disk format or recovery rules were changed by these VFS additions.

The core, tools, utility library and module build against Mint 22.3/22.1/21.3 kernel headers (6.14/6.8/5.15) and Debian 13/12/11 headers (6.12/6.1/5.10). Header probes select supported writeback, time and freeze APIs. The matching 6.18.33.2 WSL module has mounted and passed retained Ubuntu root boot, suspend and hibernate checks; the distribution builds are compile checks only. ARM64 userspace, freestanding Rust and the complete module cross-build against Ubuntu 6.14 ARM64 4 KiB and 64 KiB page headers pass; ARM64 runtime mount and boot remain unvalidated. Earlier VFS crash results and performance measurements do not validate every subsequent update. Network NFS remains untested.

Bounds remain explicit: 16 records per mounted transaction, 16 KiB logical record/list buffers and bounded log/bitmap/index arenas. A hard link loads only the records it changes (`load_namespace_family`) and puts the new name in the base record, the newest extension record holding names, or a new one, so a file keeps thousands of names; readers that do not need every name use the name-free projections (`resolve_record_attributes`, `resolve_record_streams`), and record validation checks attribute IDs past its 128-entry stack table by rescanning. Offline `$BadClus` runs spool to disk, but replacement descriptors and rebuilt family lists still grow in RAM; each encoded mapping segment must fit an MFT record, and extension publication needs free MFT slots. The mounted driver reads and writes a split `$MFT` whose extension records lie in the range record 0 maps by itself; it still refuses compression and per-file EFS encryption; full-volume BitLocker is handled below the NTFS parser. Offline mapping and physical relocation cover the validated cases described above. Capacity exhaustion fails the operation. In-place data writes and punch-hole edge zeroing can tear or survive an interrupted metadata operation; user data is not journaled. New layout publication, sparse-range transitions, native Windows replay and physical power loss require validation before use on valuable volumes.

Offline DATA recovery shares one authenticated archive classifier for copy and
in-place publication. In-place recovery claims an unmounted device exclusively,
binds the external archive and loss map to its durable journal, and preserves
readable bytes before retiring failed physical clusters. Resume uses the retained
plan and journal. Sparse and encrypted streams retain their encoding metadata;
encrypted losses are reported as missing encoded storage. Missing compressed
payload invalidates its whole initialized compression unit, which is replaced
with a valid sparse zero unit. The loss map records these affected logical ranges
separately from unreadable physical bytes. Relocation replaces only damaged
physical intervals. A full-volume recovery attempts other owners after allocation
exhaustion, reclaims checked unowned compressed-unit storage, then retries earlier
owners. If space remains unavailable, the archive survives and no partial image
is published. Captured redundant boot sectors and the mirrored MFT prefix can
restore missing fixed metadata on a replacement image; readable target bytes
must agree. Their loss-map rows retain source failure history without inflating
captured-byte totals. In-place repair refuses fixed-position metadata failures;
unmirrored, ambiguous or unattempted metadata also refuses publication. Buffered
metadata reads retry exact aligned device I/O only after EIO, avoiding unrelated
read-ahead failures without hiding genuinely unreadable sectors.

Ordinary and compressed copy/in-place recovery pass injected block-error and
durable-resume checks. Independent decoders verify retained data and zeroed
compression units; repaired outputs pass read-only Windows checks. Opaque
ciphertext transport has a physical-byte control, not an EFS decryption guarantee.
Run scanner controls with bash test.sh checker:surface --release. Image recovery
selectors checker:recovery-copy, checker:recovery-critical and
checker:recovery-encoded require the fixture variables named by their ignored
tests; pass --release -- --ignored --nocapture. Their selectors serialize tests
that inject process-wide publication interruptions.

Filename assessment separates recoverable alias normalization from invalid
content, framing, missing indexed claims and duplicate link identity. Complete
families project normalized alias names into the private audit catalog before
index matching; source values and raw namespace bits are preserved. Duplicate
publication compares the full parent reference and exact UTF-16 spelling,
independently of cached metadata and namespace, while distinguishing base from
continuation placement. Derived I30 list rows must match an allocated physical
record, its complete generation and base ownership, and the exact attribute
identity before they can authorize extension membership. Stale or foreign rows
are filtered through the existing repair spool. Recoverable malformed derived
rows use independently validated physical attributes; index-only extensions
with stale backreferences can transfer to one qualified directory authority.
An extension-held root requires an original framed list row and a genuine full
backreference before it can establish that authority. Mixed-member payloads and
attribute IDs survive derived cleanup, and the shared publisher retires empty
extensions. Namespace-only key differences retain proven path edges while
reporting the key correction. Unreadable critical DATA and equally valid
competing ownership retain their existing refusal gates. These
new classification, duplicate and derived-family paths are compiled but still
require runtime validation.

### Fragmented stream reads and writes

`record_edit::pack_mapping_segment` fills each physical mapping segment by its
encoded byte size. `Tx::pack_runs` uses it to publish ordinary 1 KiB extension
records through the existing journal. A fixed sixteen-run split wastes most of
each record and can exhaust the sixteen-record transaction bound during an
otherwise ordinary file copy. The replacement streams mapping pairs into a
bounded buffer; it retains stream flags, sparse mappings, sizes and absolute
VCNs, and resets signed LCN deltas at each physical segment boundary. Memory
and transaction bounds remain explicit.

`record_edit::append_mapping_segment` assembles continuation mappings for both
the writer and read-only `Volume::resolve_record`. It preflights arithmetic and
capacity, then encodes rebased deltas in one pass. Repeated single-run appends
rescan the existing mapping and make fragmented streams progressively slow.
The shared streaming implementation removes that repeated work while keeping
on-disk fixup, sequence, ownership and attribute-list validation.

`Volume::visit_record_family` validates physical family members one record at a
time. `namespace_family.rs` uses that visitor to load the filename and EA
records a namespace operation changes, while retaining untouched DATA
continuations outside the transaction cache. `Tx::finish_namespace_families`
merges changed descriptors into the checked original list and publishes them
through the existing journal. Namespace changes preserve stream metadata;
content edits retain the ordinary assembly and filename-cache refresh path.

Orphan cleanup retires DATA continuations in bounded transactions, including
list allocation and retirement in the remaining bitmap-sector budget. A
descriptor is located again by its attribute ID after an earlier descriptor
changes length. A compressed unit split across DATA continuations is retired
in one transaction, updating physical allocation and the head sizes together.
The transaction budgets cover all sixteen cluster-sized segments of a unit,
its separate head and orphan metadata. The kernel obtains its retained-image
capacity from the same Rust transaction bound, so pending and committed images
can coexist without overflowing the hold cache. Lookup, security and orphan
projections validate all family members while omitting unused DATA descriptors;
their workspaces cover an imported 256 KiB list and its membership table.

Fragmented list storage remains owned by a uniquely named ordinary DATA stream
when freeing it with the current unit would exceed the bitmap budget. The new
list and retained owner are journaled together; later bounded cleanup frees that
stream. Resident and empty DATA heads are removed individually, so final cleanup
does not assemble every named stream in one logical record. The orphan marker
survives until the last storage and physical records are released.

The writer lifecycle family regression includes one-, two- and eight-segment
compressed units, restarts between steps and a tail before its head in one record.
The compressed_completion tests cover maximum imported lists, hundreds of named
streams and independent list/DATA bitmap dispersion. SLATE_D20_COMPLETION_FIXTURES
retains their disposable source, orphan, first-step and completed images.
Export a split-unit orphan with SLATE_COMPRESSED_ORPHAN_EXPORT; the recovery
regression reads it through SLATE_COMPRESSED_ORPHAN_SOURCE. The fragmented-list
transfer recovery test uses SLATE_COMPRESSED_UNLINK_SOURCE to check ownership at
every surviving, lost and torn write prefix.
Unlink orphans any file whose runs exceed one transaction's bitmap budget, and
an empty index keeps its allocation when releasing it would exceed that budget.
Index collapse budgets the allocation and its nonresident bitmap together.
Retiring both streams discards pending edits to the retired bitmap; retaining
the storage preserves those edits so the cleared block bits are published.
Eviction hands an orphan to a background reclaim worker, so unlink and close
return at once; the worker frees it one transaction at a time, flushing the
device before taking io_lock so lookups keep running. The periodic drain and
sync_fs settle the device the same way. Only EIO poisons the writer.

`Volume::load_mft` is the one way to read `$MFT`'s record. When the table's
attributes are spread over several records it assembles them into one logical
record whose unnamed DATA maps every extent, so every lookup that follows works
for a split table and an unsplit one alike. It first chains the map: each
later DATA segment is read through the segments before it and appended, so an
extension record may lie anywhere those segments reach, not only among the
records 16 to 23 that NTFS reserves for them. The family is then checked
through the chained map. The attribute list may be resident or not and up to
8 KiB long; the assembled map holds 16 KiB.
Legacy records without a physical identity field are bound to a known mapped
slot by rereading and comparing that record. Complete list references, sequence
numbers and base references still prove family ownership; USA words never
supply an identity. Recovery can reconstruct a missing continuation map or a
zero sequence from that independent authority, while conflicting owners,
distinct nonzero sequences and unframed free slots remain refused.

The writer keeps the table in record 0 while its map fits there. When it no
longer fits, `pack_family` keeps the first map segment in record 0, sized to
the room left after the other attributes and a resident attribute list, and
puts later segments into the reserved records, which it formats first where the
formatter left them blank. Once those are taken, a segment goes to the first
free record that the segments before it map, and the list moves from record 0
to clusters of its own when it outgrows the room kept there. The mount's kept
copy of the map is voided explicitly after such a change (`drop_table`), since
those records lie outside the range whose writes void it. The writer reads the table through the same kept map, so an operation on a table in hundreds of segments does not chain them again. A map that fills
its 16 records or 16 KiB ends growth with a lack of space. Automatic growth adds an
eighth of the table (at most 16 MiB) beyond the request, first directly behind
the final extent, then anywhere, then in smaller steps, and leaves the data
allocation cursor where it was, so file data does not settle behind the new
extent. Each growth writes the table's records home with a checkpoint, and the
kernel adapter starts a growth from a shallow frame before create, link and
rename. Should no record have room for another extent, the writer gathers the
table's final extents into one extent.

The write path avoids device work that buys nothing. Preallocated clusters and
append windows lie past a stream's initialized size, where every reader returns
zero, so they are not zeroed on disk; bytes a write publishes are durable
before the commit that publishes them. Appends to a file of at least 64 KiB
allocate a window that grows with the file up to 2 MiB; a smaller file gets
exactly its clusters. A plain preallocation runs in 64 MiB steps and releases
the volume lock between them. Timestamps written back for an inode join the
pending journal batch; the caller that needs them durable (sync, fsync,
commit_metadata) supplies the barrier, so sync(2) costs one flush sequence and
not one per dirty inode. A write to a file with an empty page cache skips the
write-back, unmap and invalidation walks. Writable admission and the orphan
scan read the journal, the file table and its bitmap in 64 KiB spans through
`Volume::scan_mft_records`, and blank file-record slots are formatted 256 at a
time under one flush. The allocation cursor makes the next search start where
the previous allocation ended, which serves as the free-space cache.

An idle writable session parks. When a drain tick sees no journaled change
since the previous tick, nothing pending, no file open for writing and no queued
reclaim, the writer runs its unmount sequence: checkpoint, clean volume flag,
clean restart pages. An unplugged idle volume therefore needs no recovery. The
kernel adapter resumes the session, with the mount sequence that marks the
volume dirty again, before any operation that may change it. Background
writeback of an access time alone does not wake a parked session. Volume flags:
a completed full check clears the check requests 0x0020, 0x0100, 0x0200 and
0x4000 with the dirty bit; 0x0080 and the informational 0x8000 are preserved
and allow writes; 0x0004, 0x0008 and unknown bits are refused. The work
requests 0x0002 and 0x0010 block writes until `ntfs-chkdsk --repair` answers
them. For 0x0010 the structural repair retires the change journal's records
and zeroes every file's journal sequence number; the directory and allocation
phases then drop its `$Extend` entry and free its clusters. For 0x0002 the
journal keeps its size when that lies between 2 MiB and 4 GiB and the stream is
contiguous, as Windows' checker leaves it; otherwise it is rebuilt at the
default size.

One structural repair plan replays pending journal transactions first, so every
later phase sees the volume as a Windows mount would leave it. `offline_check`
sequences the steps for both `ntfs-chkdsk --repair` and `fsck.ntfsrs`; it
holds `/run/slate-ntfs/offline-MAJOR:MINOR.lock` for its whole run and the mount
helper takes the same lock, so an automounter cannot claim the device between
two repair steps.

`boot_repair` persists explicitly requested offline checks in protected per-volume
jobs. `--schedule-repair`, `--schedule-status` and `--cancel-scheduled-repair` share
that state with fsck, the mount helper and a systemd generator. `--schedule-if-busy`
defers only an exclusively busy device; `--unmount` authorizes an ordinary unmount
of a non-root writable mount. Read-only checks never schedule implicitly.
The generator orders the job before fstab mounts and their fsck services, while
the mount helper fences desktop automount. Journals live on a separate persistent
ext2/3/4 or XFS filesystem selected by `--repair-storage`; an NTFS root requires
that store before mounting root and the initramfs pre-mount hook. The protected
job binds a random request identity, volume serial, byte length and external-store
UUID. Only that active job permits a journal's device number to change across
boots; checksum and preimage verification remain mandatory. Ordinary journal
resume retains its strict device-number check. Failed jobs retain journals and
block mounting; cancellation refuses once publication has an unfinished journal.
Version-two jobs also bind surface recovery/reassessment, index/cache policy and
requested log size. Version-three jobs additionally bind security cleanup while
older job records retain their original byte representation and meaning. An immutable canonical intent copy must match before each
publication; durable stages resume the same operation and revalidate completed
journals before advancing. Version-one jobs retain their fixed ordinary-repair
meaning. Cycle skipping is preserved in checks, repairs, online queues, scheduled
jobs and interrupted publication. Surface recovery retains full index checking
but may skip directory cycles. Unsupported combinations are refused before
scheduling. `--recover-data`, `--rescan-bad` and `--repair-log-size=SIZE` select
specialized repair, and `--schedule-if-busy` retains those choices when deferred.
`boot:scheduled` exercises record guards; `kernel:boot-repair-vm` runs disposable
systemd and NTFS-root boots with interruption, renumbering and content checks.
Its `--cases` option selects ordered specialized-intent, tampering and completed-
publication resume controls; test evidence records the exact selected phases.

`filename_metadata::duplicated_information` encodes the cached metadata shared
by each file's filename attributes and its parents' directory entries.
`Tx::refresh_file_names` updates both copies inside the content transaction,
before family packing and journal publication. The index editor checks the
file reference and changes the payload without changing collation or child
pointers. It synchronizes resident roots as well as external index blocks.
The offline checker uses this same encoding for ordinary files; reserved
metafiles can retain stale filename summaries when their internal streams grow.

`MetadataTx::commit_now` reserves space for loser-transaction compensation
records and a recovery checkpoint before admitting a journal transaction.
Recovery treats raw bitmap sectors separately from pages with an LSN. A later
durable sector is accepted only when all its bytes, stream identity, offset
and checked physical mapping match a later validated journal image. Replay
reconstructs it in a private plan and retains the original disk preimage for
publication; unrelated or unlogged changes still fail preimage validation.

A record that runs past the end of the journal file ends in the first record
pages, in the next sequence generation; the position after it belongs to that
generation too. One journal write can log a base record before the new
extension record its attribute list names, with an update located through that
extension in between: replay therefore notes every extension record the redo
schedule initializes and may locate an update through such a later image. A
location found this way is still checked against the clusters the update
logged.

`writer:lifecycle` checks fragmented copying, complete reads after checkpoint
and restart, sparse-hole reads and subsequent writes. The tools' writer crash
suite interrupts a split-stream append at every I/O boundary and checks real
recovery with omitted, reordered and torn writes. These checks exercise the
shared engine; a matching installed module and mounted file-manager test are
also required before claiming the complete desktop path is validated.

`kernel/core_fingerprint.sh` generates a header containing a stable digest of
the Rust core and kernel adapter. The C bridge includes this tracked Kbuild
dependency, so `srcversion` changes for Rust-only fixes as well as C edits.
Without it, package and mount helpers can mistake an old loaded Rust writer
for the installed replacement. The digest is also exposed through the module's
`slate_core_hash` metadata. Active mounts still prevent automatic replacement;
a clean unmount or reboot activates the new driver.
The loaded module exposes that compiled digest through the read-only
`/sys/module/slate_ntfs/parameters/core_hash` attribute, which has no setter.
Mounted validation checks it before creating temporary files.

Offline recovery resolves split MFT mappings, combines complementary mirror
sectors with matching generation evidence, restores missing critical attributes
from a consistent intact copy, reconciles missing family members and allocates
external attribute lists. Boot, mirror, split-family and legacy repairs have
focused image, Windows and journal interruption checks. Directory rebuilding
can allocate index storage and MFT extension slots, including external I30
families. Physical extent relocation preserves sparse holes and encoded bytes.
Native replay handles fragmented log-page publication, partial index values and
longer histories; unknown operations, unresolved damage and incompatible
geometry remain refused. Wider combined crash coverage remains separate from
these focused checks.

## Directory structure

`recovery.rs` groups related planners in
private namespaces and owns reusable types: `RecordStore` and
`RecordDescriptor` for scratch payloads, `ReplayPlan` and `RepairPlan` for
proposed edits, `RepairStorage` for named backing files, `PlannedImage` for
source-first overlays, and `ReplayState` for page LSNs or raw-sector evidence.
Family publication shares `RepairFamily`, `RepairSpace` and `StreamChange`.
`recovery_lifetimes.rs` proves range retirement from complete logged FILE
before/after images. Transaction analysis supplies commit membership; dirty
mapping analysis excludes obsolete redo while refusing retirement needed by
an active undo chain. Split attribute families and incomplete images do not
authorize retirement. The metadata writer streams released volume bitmap ranges
into DeleteDirtyClusters records after commit. Their publication is durable before
quarantine ends; retired target images are removed from the retained cache.
This prevents checkpoint writeback and recovery redo from reaching a later owner
without forcing a checkpoint for every deallocation. Reservations compute journal
slots on demand, retaining space for rollback and checkpoint even for fragmented
range records.
`recovery_io.rs` coordinates these planners with admission, external journals
and durable writes. The public `recovery_io` and `recovery_journal` paths stay
compatible; journal selection is reexported from the shared owner. Planner
regression fixtures and test-only helpers live in `src/tests/recovery/`.
`bash test.sh recovery:unit --list` lists selective unit suites; a named domain
and optional test-name filter select only that scope. Modules reference external
test files and contain no embedded test implementations.

Checked log publication has two wire forms in the shared logfile module: a
four-byte primary signature retaining restart protection and historical fields,
and two 16-byte prefixes carrying the same explicit LSN. Recognition requires
both restart pages to validate. Signature-only state is accepted only at the
primary copy beside a regular secondary; dirty signature-only volumes remain
under review. A partial or conflicting sequence-bearing pair cannot authorize
writes. The writer retains restart authority while clearing obsolete history,
then publishes a checkpoint above the surviving restart and live MFT LSNs.
The external logfile tests compare complete captured publication windows;
writer:checked-markers exercises clean restart and every initialization write
and flush boundary. checker:checked-markers verifies dirty and partial states.

Full directory-index checking is the default. Use --quick-repair for repair
with reduced index checking and suspect-target fallback. Use --quick-check for
read-only checking with that policy, or --quick before --schedule-repair to
retain it for a scheduled repair.
Generated boot and repair commands retain their recorded checking policy.
Surface recovery continues to require full checking.

The log-size commands share the `log_resize` planner in `recovery.rs` for geometry, retained
extent planning, byte initialization and ownership audits. Copy resizing
publishes a validated new image without replacing a destination. In-place
resizing uses `recovery_io.rs` to claim an offline Linux device and persist an
external preimage/redo journal before writes. It clears the mirror dirty flag
before the primary flag, after validating the proposed clean result. Resize
journals record the requested size or policy and use a distinct format
identifier, so a generic repair resume cannot consume a resize journal.
The shared request parser accepts `auto` to retain an in-range size or choose
the volume-based default, and `default` to select that default explicitly.
Fragmentation alone does not trigger automatic resizing. Offline repair
resumes the retained request rather than recomputing a different target.
Log attributes are consolidated into the base record and validated empty
extensions are retired. A mapping that cannot fit that record is refused
before publication; log resizing never introduces an attribute list.

`test_log_resize.py` independently checks complete disposable layouts.
`log_resize_journal.rs` exercises the journal engine on disposable file
descriptors. Run them with checker:log-resize and checker:log-resize-journal;
ignored journal cases require an inactive disposable source image.
Isolated Linux guests validate public device claims, exact-request resume,
I/O errors and a full journal store. Six read-only Windows checks pass,
including consolidated families, fragmented logs and 64 KiB clusters.
Physical power-loss behavior remains outside these tests. Windows may
normalize a size that is not a multiple of its allocation cluster.

Mounted checks keep a separate freeze helper alive until the audit finishes.
Online scans instead establish a checkpoint and open a driver snapshot while
briefly frozen, then thaw before auditing and preflight. Both paths poll startup
cancellation; a lost caller closes its lease and the helper thaws.
The snapshot descriptor pins its mount and permits reads and seeks only. The
bridge preserves original device pages before buffered writes, direct writes
and discard under its existing I/O lock. Snapshot reads share that lock and copy
to userspace after releasing it. One snapshot may exist per volume; administrator
privilege, the expected volume serial and a complete freeze gate creation.
Its page payload allowance takes one eighth of the available index-cache budget,
bounded to 1–64MiB, and is deducted from that cache. Pages and their bounded
xarray index are allocated on demand. Exhaustion or a preimage-read failure
invalidates the snapshot while ordinary writes continue. A final status check
also rejects failure hidden by read-ahead. Final close, including caller death,
releases its storage and mount pin. Scans require a matching driver.
Host NTFS presentation inodes use canonical repair locks and page mappings.
Delegated policies, read-only mounts/bind mounts and callers without initial
namespace administrator authority cannot issue repairs. Every remaining error
is queued even when preflight refuses its layout; the refusal remains visible,
and offline spotfix validates the current findings before planning any write.
New queues use SLTSPT05: serial, complete boot geometry and the exact fresh
findings bind the selected volume, so a reconnect may change its device number.
SLTSPT03/04 retain strict device-number identity and their original index policy.
Spotfix first claims an offline writable block device, then captures a validated
owner-private queue copy into an unlinked scratch file. FIFO/symlink input,
malformed command frames, invalid record numbers and inconsistent error counts
are refused. Replacing or modifying the supplied queue cannot alter the copy
used for repair. Device claims remain held until the durable operation returns.
External scan queues and exported command streams authorize a general
structural repair: the input is validated first, but it does not narrow the
reconstruction phases. Complete audits and the general pre-finalization
validation remain mandatory there. The allocation-free corruption decoder
validates all twenty version-1 command payloads and every trailing context.
Exported record streams use the same owner-private capture rules as scan queues.
Inspection is read-only; repair requires an exclusive device claim and an
explicit volume serial, since exported records lack one. Metadata and full-check
requests use complete structural repair. No-op and scan-only streams cannot
authorize metadata changes; unknown commands and surface-recovery requests
refuse without publication. Durable journals resume interrupted repairs, and
exported inputs are retained.

The two-argument --spotfix form follows Windows CHKDSK /spotfix on the native
$Repair:$Corrupt log (untfs.dll NTFS_SA::SpotFixVerify and SpotFixCommandLoop).
The decoder checks CRCs, alternating checkpoints, generation rollover and
wrapped records. Windows' ntfs.sys discards the whole log when it mounts a volume
whose dirty bit is clear, so a clean volume has no requests (status reports the
log as discarded; native_spotfix_stored_status still shows the stored bytes).
spot_repair.rs runs the pending records in log order. Each handler re-verifies
its own targets (FrsVerify/IndexVerify semantics: a stale or foreign target is
nothing to do) and stages edits for those objects only; no MFT-wide or
volume-wide pass runs, so offline time follows the logged defects (milliseconds
per record on the test volumes, against about half a second for full repair).
Each completed record is acknowledged in ring order. The first record that
cannot be completed stops the run: the remaining records stay pending and the
volume flags become dirty plus full-check-required (ForceFullChkdsk, 0x0101),
published through the same journal guards. Publication rests on scoped checks
of every touched family and index plus the fixed system records
(EnsureSystemFilesInUse); a failed check forces a full check with nothing
published. An unusable log (unknown command, malformed record, unverifiable
checkpoint) also forces a full check and is kept.
Handlers: spot_repair_namespace.rs (Connect with file%08X.chk/dir_%08X.chk
naming and $O/$R reconnection, BreakCycle, OrphanChildFrs), spot_repair_index.rs
(IndexAttribute, IndexSubtree, IndexOffset, IndexEntry, IndexOrder, IndexSort,
IndexCycle; the single index editor rebuilds one named index, $I30 or a view
index with $Quota:$O under COLLATION_NTOFS_SID, recreating a lost $INDEX_ROOT
and growing the allocation when the entries need it) and spot_repair_records.rs
(BadRecord, AllocateRecord, CrossLink, SecurityEntry, InvalidSecurityId,
BadClusters, BadFreeClusters). Family edits go through spot_repair_family.rs,
which follows untfs.dll's NTFS_FILE_RECORD_SEGMENT. An attribute a handler adds
(canned descriptor, empty $DATA, index root, bitmap or allocation, a reconnected
FILE_NAME) goes to the base when it fits, else to the first set-up extension
with room, else to a new extension record (InsertExternalAttributeRecord).
AllocateFileRecordSegment picks that record: the lowest free MFT record is held
while one is taken from a hint of one cluster's worth of records (later the
last record taken), so the new extension is the second free record from there;
NTFS_FILE_RECORD_SEGMENT::Create gives it sequence number = record number.
When only the held record is free, the MFT grows as NTFS_MASTER_FILE_TABLE::
Extend grows it: $MFT's $DATA gains eight records (NTFS_EXTENT_LIST::Resize
takes clusters from just after its last one, else halves the request), the
new space is zeroed (Fill), the record is taken from the grown part, and the
run's end-of-run flush (NTFS_MFT_FILE::Flush) stores the bitmap (resized to the
next quad-word; its valid length follows in the next flush, after Windows'
log file), the $DATA (InsertMftDataIntoFile) and $MFT's names, whose
duplicated sizes change in record 0 and in the root index. $MFT's own family
follows InsertExternalAttributeRecord's $MFT rules: a $DATA piece goes only to
an empty extension already mapped by the pieces before it (record 15 first),
other attributes never to record 15 or an extension holding $DATA; the first
$DATA piece is sized to the base's free space less 0xB8 bytes, and when no
record can take a piece Windows' fallbacks run (list made nonresident, bitmap
made nonresident, bitmap evicted from the base). An emptied record 11-15 is
reinitialized as a generic system record, not freed. Flushing a family
refreshes its FILE_NAMEs' duplicated information as NTFS_FILE_RECORD_SEGMENT::
Flush does (QueryDuplicatedInformation, UpdateFileNames: $STANDARD_INFORMATION
times and attributes, EA sizes or reparse tag, and the sizes of the unnamed
$DATA's first record, whose compressed-size field is the allocated size of a
compressed or sparse stream); the parent's index entry is left as it is. At
the end of every run SpotFixVerify's NTFS_MFT_FILE::Flush is reproduced: three
passes store $MFT's bitmap again (resized to one bit per record rounded to 8
bytes, clusters past it freed), its $DATA and its list; $MFT's names and its
root index entry take its duplicated information, and the root's own names
are refreshed. Windows does this in every run (its attribute ids 20/21 come
back as 26/27); here nothing is written when only ids would change, while a
crowded base can see its bitmap move to an extension once the list is saved
there, as in Windows. When a record $MFT's own flush takes finds only the
record AllocateFileRecordSegment holds free, the MFT grows again (Extend) and
the flush runs again with the new size, as NTFS_MFT_FILE::Flush loops until
$MFT's $DATA keeps its size. A resident $MFT bitmap is read and changed in
the record that holds it, as the run's earlier edits left that record: new
records are taken from its bits, and a grown MFT's bitmap stays resident,
one quad-word longer. Windows overwrites record 15 for $MFT's $DATA whatever
it holds; when another file uses it, that file keeps it here and the piece
goes where Windows puts it once record 15 is already $MFT's (the lowest free
record). Windows runs (2026-11-30, b20-newpaths): with a resident $MFT bitmap
(plain, and on a full MFT) Windows gives the same new record, $MFT mapping
and bitmap bytes, its bitmap staying resident (one more bit for Windows'
SpotFix log file); Windows' NTFS driver mounts such a volume neither before
nor after either repair, and Windows' read-only check finds no problems in
our results. With record 15 another file's extension, Windows stores the
second $MFT piece over it, and its own read-only check then reports that
file's attribute list corrupt; ours keeps the extension, stores the piece in
record 16, and passes that check. The MFT growing again during its own flush
is reached only by a family edit taking seven of the eight grown records,
which no logged command does, and is tested on synthetic volumes. An attribute list allocated at exactly 256 KiB keeps
that allocation when it is resized (NTFS_ATTRIBUTE::Resize). Clusters a family edit
takes come from the volume bitmap's cursor as NTFS_BITMAP::AllocateClusters
keeps it (MakeNonresident asks with no hint; a growing stream asks from its
last cluster). A
list-less family gets an attribute list (CreateAttributeList) whose entries keep
AddEntry's order (type, $UpCase name, lowest VCN; a new entry goes before its
equal). SaveAttributeList stores the list resident in the base when it fits,
else makes it nonresident (one run of clusters) and then moves the base's
largest attribute other than $STANDARD_INFORMATION to an extension until the
nonresident list's record fits. A nonresident list is read, edited and written
in its clusters, which grow or shrink with it. A nonresident stream whose
mapping changes is rewritten in place when it is one piece whose mapping still
fits its record (BadClusters always stores it again, as Windows calls
InsertIntoFile after Hotfix); otherwise it is purged and stored again as
NTFS_ATTRIBUTE::InsertIntoFile does: PartitionExtentList cuts the mapping into
pieces whose mapping pairs fit an empty record (after the first piece, one
run fewer when the rest starts with a mapped run: the extent list PartitionExtentList
reads starts with a hole up to the rest's first VCN), every piece carries the
stream's sizes and goes wherever it fits (never beside another piece of its
stream), and an extension left empty is freed (Flush). Runs that continue on
disk are one extent, as in Windows' MCB, also when a cross-link is matched
across pieces. Compressed and sparse streams are cut the same way, each piece
with the compressed header and the clusters it maps as its compressed size
(CreateNonresidentRecord), except that the first piece carries the whole
stream's total: Windows writes per-piece sizes there too and its own full
check then reports the first piece's total allocated size as incorrect. That covers $SDS and
index allocations split across records, a CrossLink or BadClusters remap
across pieces or past its record's room, and a grown stream that no longer
fits. Windows runs (2026-11-30, b20-newpaths: a full list-less base, a full
listed family, a nonresident list, $SDS split in two pieces and $SDS
fragmented past one record) give the same new record numbers, sequence
numbers, extension contents, list placement (resident or nonresident, same
clusters), list entry order and piece boundaries; only attribute ids differ,
and Windows' read-only check finds no problems in our results. Windows runs
(2026-11-30, b20-newpaths: a full MFT, a full MFT whose next cluster is taken
and whose base record is crowded, and $SDS fragmented past two records) give
the same grown $MFT mapping, sizes, zeroed records and bitmap bytes, the same
extension record and list clusters, the same record 15 piece and $MFT
attribute list, the same $MFT names in record 0 and the root index, and the
same three $SDS pieces (boundaries at VCNs 221 and 441). The remaining
differences come from Windows writing its SpotFix log file into the next
free record (here 513, so $MFT's moved bitmap lands one record later there)
and from the NTFS driver at mount (it allocates $MFT's attribute list to
256 KiB, and adds a $SDS descriptor); Windows' read-only check finds no
problems in our results. A compressed stream in four pieces with one
unreadable cluster (BadClusters; the guest's disk returns EIO for it through
QEMU blkdebug) gives the same hotfix and the same three new pieces as Windows
(records 21-23 from VCNs 0, 2817 and 5649: same runs and compressed headers,
same compressed sizes in the later pieces, same $BadClus entry); Windows'
read-only check flags its own result there (the first piece's total), and
finds no problems in ours. For a
compressed stream cross-linked with $Boot, Windows reports the cross-link
fixed but leaves the stream mapped onto $Boot and writes a zero compressed
size into its first piece; the copy is kept here. An unreadable MFT record
(the guest's disk returns EIO for it) is hotfixed by Windows only when the
command logged it with sequence 0: HotFixFrsEntry passes the file reference
where HotfixMftData expects a record number, so for any other sequence the
$MFT VCN it looks up is out of range and Windows reports unexpected
corruption and forces a full check (its SpotFix log: "cannot get the LCN in
the data attribute for VCN 0x40000000006e of the MFT"); here the record the
reference names is hotfixed whatever its sequence, as with sequence 0. With sequence 0 (Windows runs 2026-12-01: plain, a crowded base that
splits the mapping into record 15, and a base crowded by $MFT's own resident
list) the hotfix gives the same $MFT mapping, the same new cluster, copied
neighbours, emptied record and $BadClus entry, the same record 15 piece and
list placement, and the same move of $MFT's bitmap to an extension. Before
running chkdsk the Windows guest mounts the volume, and the NTFS driver then
makes $MFT's resident attribute list nonresident at 256 KiB; those cases are
compared from the mounted volume.
GenerateUsedNotFoundEntries may open a new 512 KiB $SDS block and grow the
stream's allocation, as Windows' attribute write does; clusters that continue
the last run join it. An exact duplicate name loses its twin as
DeleteDuplicateFileNames does and the link count is recounted; Windows' BadFRS
first runs NTFS_FRS_STRUCTURE::Sort, which deletes both of two identical
indexed attributes, so the file loses every name (and then its data,
AssureHasDataAttribute) while the parent keeps its index entry and Windows'
own read-only check fails; that is not reproduced. CrossLink and BadClusters handle system streams too; one that
cannot move ($MFT, $MFTMirr, $Bitmap, $Boot, $BadClus) keeps its clusters and
the other side takes the copy. Windows runs (2026-11-29) give the same result
for the $Quota:$O order, the $SDS growth (block, offset and run), the
canned descriptor in an attribute-list family and the $LogFile cross-link
(where Windows empties $LogFile and the volume no longer mounts; the copy is
kept here), and Windows' read-only check finds nothing in our results beyond
what a source already had. Windows
writes a rebuilt index, a rewritten attribute list and the $DATA it re-adds
under new attribute ids; the ids are kept here. Windows hangs on a user file
cross-linked onto $Boot. Every handler but BadRecord verifies its records as
FrsVerify does without the fix flag: after the header, fixups and family, the
read-only record checks whose findings count there (Sort's deletions of
same-named attributes, the system-record and base-record rules of
VerifyAndFix, LoneFrsAllocationCheck2, VerifyAndFixFrsSd, ValidateReparsePoint,
ValidateEa, member MFT bits) make the record corrupt and the command fail, as
"unexpected corruption" does in the Windows runs of AllocateRecord and
CrossLink on a damaged record. VerifyAndFixFileNames findings and Sort's swaps
do not count (a Windows run with FILE_NAMEs out of value order found no
corruption). Salvage liveness probes and parent lookups that Windows makes
without FrsVerify keep the structural check only (frs_structure).
Still forcing a full check: header damage, unreadable records and name damage
in system records 0-15 (Windows' spot action there frees or empties the system
file), a resident $MFT $DATA that would have to grow (no formatter in use
creates one), a flush of $MFT whose mapping finds no record even after
Windows' fallbacks (list and bitmap made nonresident, bitmap moved out), a $SDS stop where Windows
itself revalidates the whole stream and fails, and a $SDS shrink that would
discard readable descriptors after a damaged entry. Deliberate deviations from Windows, each documented at its
handler: an unreadable record logged with its sequence number is hotfixed
(Windows' HotFixFrsEntry fails there); record 15 another file uses is left to
that file (Windows overwrites it); where Windows discards readable data (CrossLink deletes the second
stream; IndexOffset truncates and IndexAttribute purges an index) the second
stream receives a copy of the shared clusters and damaged indexes are rebuilt
from every entry that still parses and matches a live FILE_NAME; leaked
clusters are never left behind; and cases Windows would leave inconsistent
(for example a name-less directory after BreakCycle) force a full check instead.
Windows also replaces a file's unnamed $DATA with an empty stream after any
record fix (AssureHasDataAttribute) and empties resident $DATA when it rewrites
$STANDARD_INFORMATION; both lose readable data and are not reproduced. One
command publishes part of its work before failing: an unreadable in-use MFT
record is hotfixed (its $MFT cluster remapped, readable
neighbours copied, the old clusters added to $BadClus) and then forces a full
check, because finding the lost file's clusters and names needs a volume
scan. Every other failed
command publishes nothing.
Like Windows /F (NTFS_SA::VerifyAndFix -> ClearVerifyCorruptStreams), a
completed full repair resets the log by writing "Jack" over the start of
$Repair:$Verify and $Repair:$Corrupt. A clean volume whose log holds no requests
is left unwritten. Reset markers from a completed full check invalidate stale
commands. A dedicated journal identity selects native validation again through
--resume-repair. Persistent surface failures can also use the existing archive
recovery and loss-map path, which acknowledges only after relocation and
complete validation under the same durable journal.
Test fixtures must be dirty volumes: GPT-built controls are clean, so the suites
use copies whose $Volume flags word (in $MFT and $MFTMirr) has the dirty bit
set. checker:spotfix-plan runs the three handler suites; checker:spotfix-native
covers log framing, unusable logs, acknowledgement at every publication boundary
and the Windows corpus (SLATE_SPOTFIX_CORPUS: case directories holding
logged/windows.img written by Windows itself; ours/spot.img is produced for
side-by-side checks with Windows' own /spotfix result).
The checker:spotfix-commands selector checks exported-stream framing and, with
--ignored, takes SLATE_SPOTFIX_COMMANDS, SLATE_SPOTFIX_FIXTURES,
SLATE_SPOTFIX_CLEAN, SLATE_SPOTFIX_EXPECTED and SLATE_SPOTFIX_OUTPUT. It verifies
all command routes, unchanged refusals, clean no-ops and every full-repair resume
boundary. The private online-scan guest also accepts --command-fixtures with an
ea.img, hexadecimal serial file and commands directory for public API checks.
The checker:spotfix-native selector checks log framing and, with --ignored,
takes SLATE_NATIVE_CORRUPT_LOG, SLATE_NATIVE_CORRUPT_ACK,
SLATE_NATIVE_SPOTFIX_SOURCE, SLATE_NATIVE_SPOTFIX_CONTROLS and
SLATE_SPOTFIX_OUTPUT. It compares a native acknowledgement, resets unusable
logs and checks every publication boundary, including a torn checkpoint.
The private guest accepts --native-fixture and --native-payload-sha256 for
mounted refusal, interrupted repair, resume and subsequent writes.
Confirmed damage also journals dirty/full-check flags in both volume copies.
Those requests survive idle parking, resumed writes and clean unmount. Queue
publication failure still attempts to retain the request. Only a successful
complete offline repair clears it; a clean scan does not mark a healthy volume.
`kernel:online-scan-vm` takes explicit kernel, module, checker, fixtures and output
paths. Its fixture directory contains base, online, deferred and blocked images;
the private guest tests freeze lifetime, concurrent writers, three typed repairs,
queue failure, stale findings and clean offline completion. It compares every
snapshot byte after buffered, direct, mapped and discard writes, checks resource
exhaustion and killed-holder cleanup, and observes writers progressing during
snapshot reads and production scans.

`checker.rs` resolves balanced or high resource budgets per online
snapshot from available memory and ancestor cgroup limits. Unreadable cgroup
pressure data disables optional caches; missing host memory information uses
conservative fallback limits. Read-ahead grows only for consecutive reads and
is subtracted from the working budget; zero cache budgets use streaming.
Read-ahead belongs to a single snapshot and is discarded before any
mounted repair. The selected budget reaches full-index cache partitioning
separately from AuditOptions; it changes execution resources, not checking
coverage or the policy stored in a repair queue. Text and JSON report the budgets.
Balanced scans may override the working percentage with 1–100 or select a
calling-thread best-effort I/O priority. The high profile bypasses those
balanced overrides. The priority guard saves and restores the exact inherited
class and level; a real-time setting must be restorable before it is replaced.
Successful scans confirm restoration before queue publication. These resource
options stay separate from repair authorization and the stored index policy.

Stable snapshot repair preflight receives the same component budget. Its primary
RepairPlan uses bounded 128KiB pending-payload views backed by the existing
scratch file; nested plans keep uncached payloads. Updates replace cached bytes
coherently, and eviction writes the complete valid view before removal. A failed
spill retains the pending view and aborts preflight. Read and write-view limits
are deducted before every full-index audit in that plan. The write-view override
accepts 1280KiB..128MiB in either resource profile and is bounded by headroom;
unknown host memory disables these optional views. Cache settings and counters
remain separate from durable queue policy and device publication. Completed
preflights report measured payload allocation, hits and spills; a blocked
preflight reports those measurements as unavailable.

`consistency.rs` checks structural indexes before passing validated entries to
`consistency_index.rs`. The latter spools entries by target reference, performs
full validation with bounded cache partitions, or reconciles reduced-mode counts
and fully rechecks depleted targets. It supplies validated graph edges and bounded
repair-directory marks; consistency owns cycle and reachability decisions.
Cached FILE_NAME and directory-key metadata can legitimately differ from live
file metadata. Freshness reporting does not set repair-directory marks, and
per-file repair preserves valid caches. Directory reconstruction compares
parent, full target generation, namespace and exact name while retaining the
ordinary index framing and ordering checks. The planner still runs its repair
phases and validates their projected result; it has no clean-audit shortcut.
Recovery retains unmarked reduced-mode directories without reconstructing their
entries. A selected-mode repair journal records the checking policy separately
from the existing default repair format; resume checks that policy before writes.

`index_check.rs` tests count reconciliation, fallback and cache equivalence;
`test_index_check.py` checks eight independently mutated disposable images and
sixteen repaired copies, plus a malformed file-parent diagnostic.
`index_repair_journal.rs` compares all nine synthetic-fixture and twenty-one
Windows-created-fixture interrupted resumes with the exact copy-repair result.
These descriptor tests do not establish
public block-device claim behavior or physical power-loss behavior.

`tools/semantic_duplication_tools/` contains development-only similarity search.
It uses the supplied CodeGraph library to extract functions, types and call
evidence, then ranks related symbols and proposes groups for manual refactoring.
The offline LSA backend and optional local embedding models are separate from
the filesystem runtime. Usage and selective tests are documented in its README.txt.

Each file in the main source tree is listed below. `src/format.rs` exposes only the on-disk, engine, and operation modules to the kernel. The tools crate depends on that core; the core does not depend on the tools.

~~~text
src/
├── format.rs                   Core module map and shared error/result types
├── lib.rs                      Public no_std library root
├── crypto/
│   ├── aes.rs                  Portable constant-time bitsliced AES and key schedule
│   ├── aesni.rs                Userspace AES-NI blocks for offline operations
│   ├── ccm.rs                  Authenticated VMK/FVEK unwrap
│   ├── sector.rs               XTS/CBC/Elephant sector transforms
│   └── sha256.rs               Password/recovery protector stretching
├── ondisk/
│   ├── attrlist.rs             Parse attribute lists and extension-record references
│   ├── bitlocker.rs            FVE headers, protectors, unlock and logical sector view
│   ├── boot.rs                 Parse boot sector and validate volume geometry
│   ├── bytes.rs                Checked endian readers/writers and byte-range helpers
│   ├── corruption.rs           Validate typed corruption commands and trailing contexts
│   ├── hibernation.rs          Classify hiberfil.sys header state
│   ├── index.rs                Parse NTFS index roots, blocks, and entries
│   ├── logfile.rs              Parse and encode $LogFile restart/record pages and fixups
│   ├── mft.rs                  Parse MFT records and attributes; apply fixups
│   ├── reparse.rs              Read/build resident or nonresident symlink and junction reparse data
│   ├── runlist.rs              Decode nonresident mapping pairs
│   ├── security.rs             Parse self-relative security descriptors, ACLs, and ACEs
│   ├── security_store.rs       Resolve descriptors in $Secure and its indexes
│   ├── std_info.rs             Handle $STANDARD_INFORMATION times and attributes
│   ├── upcase.rs               NTFS case folding and name comparison table
│   ├── volume.rs               Resolve attribute families and read MFT, streams and directory indexes
│   └── volume_info.rs          Parse $Volume version and dirty flags
├── engine/
│   ├── allocation.rs           Checked cluster and MFT bitmap reservations
│   ├── batch.rs                Pending/committed images with physical maps and freed-range quarantine
│   ├── journal.rs              Circular log slot and LSN reservations
│   ├── metadata_tx.rs          Actual-LCN journaling, mapped publication, and checkpoint ordering
│   ├── namespace_family.rs     Preserve DATA continuations during namespace edits and bounded cleanup
│   ├── mft_growth.rs           Grow $MFT data and bitmap through transactions
│   ├── record_edit.rs          Edit/merge logical attributes and sparse mapping pairs
│   ├── replay.rs               Shared log-window and metadata replay primitives
│   ├── resident_writer.rs      Writer session, journal initialization, and clean finish
│   ├── stream_writer.rs        Writes, append windows, resizing and sparse fallocate ranges
│   ├── tx.rs                   Assemble/pack record families and stage multi-structure transactions
│   └── write_plan.rs           Checked stream spans and bounded physical metadata maps
├── ops/
│   ├── ea.rs                   Native NTFS extended attributes and Linux xattrs
│   ├── file_lifecycle.rs       Create, link, unlink, and reclaim namespace objects
│   ├── filename_metadata.rs    FILE_NAME views, layout and transactional cache updates
│   ├── identity.rs             Explicit Linux UID/GID to Windows SID mapping
│   ├── index_tree.rs           Transactional $I30, $SII, and $SDH B-tree edits
│   ├── linux_names.rs          Reversible Linux byte names and NTFS UTF-16 names
│   ├── namespace_writer.rs     Journaled rename and move operations
│   ├── security_create.rs      Inherit native descriptors for new objects
│   ├── security_writer.rs      Journal descriptor changes and $Secure index updates
│   ├── unix_metadata.rs        Linux mode and metadata in NTFS EAs
│   └── visibility.rs           Shared desktop display hints and metadata visibility flags
├── tools/                      Separate slate-ntfs-tools Cargo crate
│   ├── Cargo.toml              Package targets and dependency on the shared core
│   ├── Cargo.lock              Reproducible tools dependency resolution
│   ├── lib.rs                  Exports the offline tool modules to its binaries
│   ├── linux.rs                Linux ioctl numbers, device size and mount identity helpers
│   ├── boot_repair.rs          Durable per-volume jobs, boot ordering and authorized resume
│   ├── bitlocker_cli.rs        Secret input, protector unlock and FVE geometry
│   ├── cancellation.rs         Terminal confirmation, deferred cancellation and worker supervision
│   ├── checker.rs              Device checks/JSON reports; freeze supervision; typed repair requests
│   ├── consistency.rs          Disk-backed MFT, ownership, directory and security audits
│   ├── consistency_index.rs    Full/reduced entry checks, bounded caches and suspect fallback
│   ├── delete_plan.rs          Read-only hiberfil.sys deletion preflight
│   ├── metadata_lab.rs         Run kernel metadata writer on disposable image copies
│   ├── metadata_replay.rs      Checked metadata redo/undo operations
│   ├── offline_check.rs        One-command check and repair sequence shared by ntfs-chkdsk and fsck
│   ├── progress_display.rs     Progress bar and plain progress lines for backend steps
│   ├── recovery.rs             Shared recovery models, replay and metadata planners
│   ├── recovery_io.rs          Recovery orchestration, durable resume, sector rescue and publication
│   ├── recovery_lifetimes.rs   Validated FILE-image evidence for stream mapping retirement
│   ├── write_io.rs             Create journaled writes on disposable image copies
│   ├── slate-flags.py          Snapshot, restore and prune identity-bound Linux flags
│   └── bin/
│       ├── ntfs-bitlocker.rs   Inspect metadata and verify BitLocker protectors
│       ├── fsck_ntfsrs.rs      fsck options and repair prompt over offline_check
│       ├── ntfs-checkfs.rs     Lightweight check/status command
│       ├── ntfs-chkdsk.rs      Check, offline repair/replay, online audit and typed repair CLI
│       ├── ntfs-hiber-discard-lab.rs  Copy-only hiberfil deletion experiment
│       ├── ntfs-inspect.rs     Read-only volume and file inspection CLI
│       └── ntfs-write-lab.rs   Disposable-image data and metadata write CLI
└── tests/                      Core and tools integration-test sources
    ├── bitlocker/test_image.py Independent disposable clear-key unlock fixture
    ├── core/                   Core unit tests (log framing, replay, runlist, allocation, ...)
    ├── checker/
    │   ├── consistency_tests.rs  Consistency audit and inventory unit tests
    │   ├── scan_resources.rs     Online scan budget selection
    │   ├── log_size_arguments.rs ntfs-chkdsk log-size argument parsing
    │   ├── test_checked_markers.py Checked-state authority and dirty/partial controls
    │   ├── critical_file_recovery.rs Redundant fixed metadata and incomplete authority
    │   ├── encoded_file_recovery.rs Compression, opaque ciphertext and allocation exhaustion
    │   ├── in_place_recovery.rs    Exclusive claims and durable repair/recovery publication checks
    │   ├── index_check.rs         Reduced entry, fallback, cache and bounds checks
    │   ├── index_repair_journal.rs Checking policy binding and interrupted-resume checks
    │   ├── test_index_check.py    Independent damaged-index checking and copy repairs
    │   ├── test_filename_cache.py Cache preservation, empty plans and allocation repair
    │   ├── test_readonly_assessment.py Immutable whole-volume assessment comparisons
    │   ├── test_fsck.py         Read-only policy, dirty recovery and repair admission controls
    │   ├── log_resize_journal.rs    Durable resize and existing-journal resume checks
    │   ├── test_log_resize.py       Log layouts, ownership and interruption checks
    │   ├── test_repair_expansion.py  Rescue/$Secure publication and repair interruption matrix
    │   └── verify_repair_interop.sh  Read-only ntfs-3g staged-image checks
    └── writer/
        ├── lifecycle.rs        Real writer lifecycle and I/O-failure checks
        ├── checked_markers.rs  Checked-log handoff and initialization interruptions
        ├── compressed_completion.rs Native-limit families and scattered list/DATA retirement
        ├── compressed_crash.rs Split-unit retirement, list ownership and interrupted replay
        └── crash.rs            Loss, reordering, tearing, wrap, and protected-span checks

kernel/
├── freestanding.rs             no_std kernel static-library root
├── ntfs_parser.rs              Read-side Rust/C ABI and shared core inclusion
├── writer.rs                   Write-side Rust/C ABI and persistent Writer session
├── vfs_bridge.c                Linux VFS callbacks and block-layer I/O
├── scan_snapshot.c / .h        Bounded read-only device snapshots and their ioctl contract
├── Makefile                    Kbuild module assembly and kernel API probes
├── patches/
│   └── wsl-6.18-cross-view-fanotify.patch  Mount snapshots and projected fanotify paths
├── rust/                       Freestanding Rust crate manifest
└── tests/                      Kernel adapter, mount, and crash test sources
    ├── root_boot_init           Minimal Linux init stored on a reusable NTFS root image
    ├── test_boot_repair_vm.py   Scheduled data/root repair, interruption and stable-identity controls
    ├── test_root_boot.sh        Two QEMU boots through Ubuntu initramfs, with clean shutdown checks
    ├── test_ubuntu_root_boot.sh Two boots of a retained Ubuntu systemd root image
    ├── power_boot_guest         Root-write probe across suspend and hibernation
    ├── power_boot_guest.service Start the power probe after local filesystems mount
    ├── test_power_boot.py       Reuse Ubuntu root and swap images for S3 and hibernation checks
    ├── test_kernel_vfs.py      Disposable mounted VFS, extension, mmap and view checks
    ├── test_permission_callback.py  Real C access-probe regression without root
    ├── test_desktop_permissions.py  Live GIO capabilities and permission remounts
    ├── test_hidden_moves.c          GIO display hints and complete recursive moves
    ├── test_hidden_chooser.c        Real GTK 3 hidden-file display toggles
    ├── test_file_deletion.py      Live GIO Trash and permanent deletion on private images
    ├── test_kernel_shutdown.py Full-sync shutdown and post-shutdown error checks
    └── test_kernel_preallocation.py  Last-close append-window reclamation check

boot/
├── install-initramfs.sh         Install the matching module and rebuild Ubuntu initramfs
├── systemd/system-generators/slate-ntfs-repair-generator  Order scheduled repairs before mounts and fsck
├── systemd/system-shutdown/ntfsrs  Remount NTFS root read-only late in shutdown
└── initramfs-tools/
    ├── hooks/ntfsrs             Copy slate_ntfs into the boot initramfs
    ├── scripts/local-premount/ntfsrs-repair  Repair a scheduled root using an external store
    └── scripts/local-top/ntfsrs Load slate_ntfs before mounting an NTFS root

ntfs_utils/
├── src/
│   ├── admin.rs                Explicit privileged administration operations
│   ├── application.rs          Per-application namespace views
│   ├── ffi.rs                  C ABI for read-only device snapshots
│   ├── format_backend.rs       NTFS 3.1 image creation and validation
│   ├── format_tables.rs        NTFS case-mapping tables
│   ├── lib.rs                  Userspace library root and device information
│   ├── mount.rs                Explicit mount policy and invocation
│   └── bin/                    ntfs-format, ntfs-mount, ntfs-permissions, ntfs-run
└── python/                     Python bindings for the userspace library

permissions/rust/               GTK permissions manager and privileged policy backend
└── src/
    ├── lib.rs                  Shared policy/UI library module root
    ├── core.rs                 Policies, accounts, SID maps and save/apply workflow
    ├── mount.rs                Live mount inspection, safe remount and verification
    ├── label.rs                Journaled volume-label updates
    ├── i18n.rs                 Language selection, translation lookup and private catalogs
    └── bin/
        ├── slate-ntfs-policy.rs Administrator backend and mount-option CLI
        └── slate-ntfs-permissions/
            ├── main.rs         GTK application entry point
            ├── model.rs        Saved selections, pending edits and live mount state
            ├── window.rs       Permission controls, mount warnings and retry action
            ├── session.rs      Authenticated administrator-helper session
            └── icons.rs        Interface icon and avatar loading

tests/                         Integration support, Windows cases, and saved results
└── windows/verify_repair_interop.ps1  Read-only staged-VHD and native CHKDSK checks
examples/                      Benchmarks and example drivers
~~~

`build.sh` builds the core, tools, and userspace library, plus the kernel module when `KDIR` is set. Tool binaries remain under the repository's `target/release/` for existing scripts.
