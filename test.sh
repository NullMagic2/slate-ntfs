#!/usr/bin/env bash
# Module: tests.selector
# Purpose: run one explicitly selected implementation or integration suite.
# Created: 2026-10-01
# Architecture: dispatches to Rust crate tests and kernel test scripts; each
# suite retains its own host requirements and device isolation checks.

set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

usage() {
    cat <<'USAGE'
Usage: bash test.sh SELECTOR [test arguments]
No selector (or --list) lists choices without running tests. No implicit all.

  unit:MODULE          Shared Rust module, e.g. unit:logfile or unit:security
  utils:lib            ntfs_utils device/discovery unit tests
                       Rust selectors accept an optional test-name filter.
  core:robustness       Malformed parser input
  recovery:metadata    MFT/attribute/runlist/index replay primitives
  recovery:unit DOMAIN [TEST_NAME] [--offline]
                       One recovery namespace; no DOMAIN lists choices only
  recovery:native      Native resident replay images
  recovery:bitmap      Bitmap replay images
  recovery:advanced    LFS 1.1/2.0, spanning/tail/checkpoint/rollback images
  checker:consistency  Allocation/graph/security/mirror diagnostics
  checker:broader      Attribute-list ownership, collation and security inventory
  checker:repair       Copy-only allocation repair and interrupted publication
  checker:plan-progress --image IMAGE [--pending-image IMAGE] Check/plan progress and quick-repair dispatch
  checker:filename-cache Cached filename preservation and genuine bitmap repair
  checker:semantic     Quota/object-ID repair and reserved bitmap reconstruction
  checker:objects --all|--cases CASE[,CASE]  Object-ID and reparse repair controls
  checker:quota --all|--cases CASE[,CASE]  Quota policy and rescan recovery controls
  checker:tables --image IMAGE --all|--cases CASE[,CASE]  System-table recovery controls
  checker:usn --image IMAGE --all|--cases CASE[,CASE]  USN history and recovery controls
  checker:directories IMAGE OUTPUT  Directory/filename copy-repair regressions
  checker:directory-membership IMAGE OUTPUT --all  Strong-family index reconstruction
  checker:reserved-collisions IMAGE OUTPUT --all  Canonical system-name collisions
  checker:repair-expansion IMAGE [--stage EMPTY_DIR] [--in-place]
                       Rescue/$Secure interruption matrix on copies of IMAGE
  checker:surface      Physical scanner geometry, retries and read-failure controls
  checker:recovery-copy      Authenticated DATA loss and publication resume
  checker:recovery-critical  Redundant boot/MFT recovery and authority refusal
  checker:recovery-encoded   Compressed loss, opaque ciphertext and low-space continuation
  checker:checked-markers IMAGE OUTPUT  Checked-log authority and partial/dirty controls
  checker:log-resize    Copy log sizing, allocation ownership and interruption controls
  checker:log-resize-journal Durable resize/resume policies (ignored cases need SLATE_NTFS_TEST_BASE_IMAGE)
  checker:online-scan  Snapshot protocol, resource controls and deferred queues
  checker:spotfix-plan Spot-repair handler suites on dirty fixture copies (SLATE_SPOT_*)
  checker:spotfix-commands Exported corruption streams and guarded full-repair dispatch
  checker:spotfix-native Native log framing, acknowledgement and durable publication controls
  checker:spotfix-surface Queued surface checks and archive-backed recovery/resume controls
  checker:cancellation Terminal confirmation and cooperative worker termination
  checker:status       Dirty status and checker CLI
  checker:capture      Read-only recovery-case capture
  boot:scheduled       Protected boot-job records and identity/path controls
  boot:prompt          Optional fsck boot prompt unit tests
  writer:native        Native journaled resident writer
  writer:data          Copy-only data overwrite lab
  writer:checked-markers Checked-log initialization, clean restart and interruption
  writer:offline-check Retained dirty/full-check flags, park/resume and failure boundaries
  writer:current-checkpoint Empty LFS 2.0 checkpoint handoff and interruption
  writer:foreign-checkpoint Nonzero-client checkpoint handoff and interruption
  writer:efs-streams   Verify encrypted file, directory and stream creation on an image
  writer:efs-mapping   Verify mapped I/O on a disposable mount and revoke its test key
  writer:lifecycle     Core creation/deletion on SLATE_LIFECYCLE_SOURCE copy
  writer:metadata [DIR] B-tree rename/move, native ACLs, $MFT growth, crash matrix (root)
  writer:namespace-safety DIR Direct-engine descendant-move refusal
  hibernation:corpus   Synthetic corpus verifier
  utils:bindings       Rust/C/Python device bindings (loop tests need root)
  utils:security       Descriptor resolution through C/Python
  format:admin         Formatter/permission APIs (root, disposable images)
  format:geometry      Formatter geometry matrix
  kernel:probe         FFI tests; set NTFS_RS_TEST_IMAGE for image checks
  kernel:space-vm      Reproduce and prevent statfs panics in a private TCG guest (--help)
  kernel:images        Disposable parser/FFI read images
  kernel:mount         Live read-only module test (root, matching kernel)
  kernel:permissions   Live permission test (root)
  kernel:permission-callback Real C callback regressions (no root)
  kernel:desktop-permissions Live GIO/Files permissions on a disposable image (root)
  kernel:hidden-moves MODE SOURCE [TARGET] GIO display and recursive moves on a disposable mount
  kernel:hidden-chooser DIR GTK display toggles on a disposable mount (DISPLAY required)
  kernel:file-deletion  GIO Trash and deletion, optional Windows fixture (root)
  kernel:hard-link-deletion DIR Hard-link deletion on a disposable mount, retaining witnesses
  kernel:legacy-name-deletion DIR Legacy-name mutation on the disposable writer fixture
  automount:unit       Mount request identity and credential regressions
  permissions:unit     Permissions manager backend unit tests
  kernel:read-errors   Live device-error test (root, dmsetup)
  kernel:writes DIR    Live write/crash test (root, new output directory)
  kernel:streams DIR   Live allocation/growth/truncation test (root, new directory)
  kernel:namespace DIR Live rename and multi-page transaction interruption tests
  kernel:lifecycle DIR Live file creation/deletion and allocation reuse tests
  kernel:lifecycle-crashes DIR Creation/MFT-growth/deletion interruption recovery
  kernel:parallel-crash-vm Private VM parallel creation, power cuts and low-memory recovery (--help)
  writing:report --output DIR Regenerate the writing matrix and linked recorded evidence
  writing:windows --help Native Windows fixture checks through an existing guest agent
  writing:access-vm --help Build mounted ACL and WSL metadata fixtures in a private VM
  writing:compaction --help Capture, recover and judge every tail-compaction boundary
  writing:prefix --help Wine/Proton keyboard, save and optional installed-game controls
  kernel:acl DIR       Live system.ntfs_security, chown and rename test (root, new directory)
  kernel:volume-flags DIR Journaled mount/unmount flag interruption and mirror recovery
  kernel:compatibility DIR Linux/native policies, modes, names and tree lifecycle
  kernel:application-views DIR Shared writable views and per-application launcher
  kernel:mapped-writeback  Exercise mapped writes on a disposable mount and verify after remount
  kernel:vfs           Full mounted VFS regression (root, disposable image)
  kernel:shutdown      write_inode/freeze/remount-ro/full-sync shutdown lifecycle
  kernel:geometry-vm   Geometry, scattered metadata and full-volume deletion (--help)
  kernel:deletion-matrix-vm  Private VM: namespace, ACL, open-file and native storage deletion
  kernel:boot-repair-vm Scheduled repair, interruption/resume and NTFS root ordering
  kernel:online-scan-vm Mounted snapshots, queued repair and block claims on private disks
  kernel:shutdown-vm   Isolated systemd logout/reboot/USB removal (--help for paths)
  kernel:reclaim-vm    Concurrent fsync/deletion and traced reclaim latency (--help)
  kernel:privileges DIR Explicit SACL/restore grants and default refusal
  kernel:benchmark DIR NTFS-3G comparison (root, new output directory)
  style                Rust formatting check only

Build binaries first with bash build.sh. Tests do not run during a build.
Integration tests use disposable images; live kernel tests need matching KDIR.
USAGE
}

recovery_units() {
    cat <<'DOMAINS'
Recovery unit domains:
  storage plan log transactions dirty lifetimes replay family growth log_resize
  relocation reserved semantic metadata completion summaries widths
  planner mirror_reconstruction_checks semantic_view_checks
  mft_list_growth_checks split_mft_growth_checks unrecoverable_evidence_checks

Usage: bash test.sh recovery:unit DOMAIN [TEST_NAME] [Cargo options]
       bash test.sh recovery:unit recovery_io::QUALIFIED_FILTER [Cargo options]
The optional test name narrows the selected domain. --offline reaches Cargo.
No domain, --list or --help lists choices without running tests.
DOMAINS
}

selector=${1:---list}
[[ $# == 0 ]] || shift
case "$selector" in
    --list|--help|-h) usage ;;
    unit:*|utils:*)
        # Named integration suites are handled below, rather than as modules.
        case "$selector" in utils:bindings|utils:security) ;;
        *)
            module=${selector#*:}
            [[ "$module" =~ ^[a-z][a-z0-9_]*$ ]] || { echo 'Invalid module name' >&2; exit 2; }
            if [[ "$selector" == unit:* ]]; then
                # Filename views and cache refresh share one physical module.
                [[ "$module" != filename ]] || module=filename_metadata
                source=''
                for group in ondisk engine ops; do
                    if [[ -f "src/$group/$module.rs" ]]; then
                        source="src/$group/$module.rs"
                        break
                    fi
                done
                [[ -n "$source" ]] || { echo "No core module: $module" >&2; exit 2; }
                manifest=Cargo.toml
                filter="format::$module::tests::"
            else
                [[ -f "ntfs_utils/src/$module.rs" ]] || { echo "No utils module: $module" >&2; exit 2; }
                manifest=ntfs_utils/Cargo.toml
                filter="$module::tests::"
                source="ntfs_utils/src/$module.rs"
                [[ "$module" != lib ]] || filter='tests::'
            fi
            grep -Eq '^[[:space:]]*mod tests[[:space:]]*(\{|;)' "$source" || { echo "No unit-test module in $source; use its integration selector from --list" >&2; exit 2; }
            if [[ $# -gt 0 && "$1" != -* ]]; then filter+=$1; shift; fi
            exec cargo test --manifest-path "$manifest" --lib --locked "$filter" "$@"
        esac ;;
esac
case "$selector" in
    --list|--help|-h) exit 0 ;;
    recovery:unit)
        domain=${1:---list}
        [[ $# == 0 ]] || shift
        case "$domain" in
            --list|--help|-h|--offline)
                recovery_units
                exit 0
                ;;
            storage|plan|log|transactions|dirty|lifetimes|replay|family|growth|log_resize|relocation|reserved|semantic|metadata|completion|summaries|widths)
                filter="recovery_io::models::$domain::"
                ;;
            mirror_reconstruction_checks|semantic_view_checks|mft_list_growth_checks|split_mft_growth_checks|unrecoverable_evidence_checks)
                filter="recovery_io::$domain::"
                ;;
            planner) filter='recovery_io::recovery_semantic_checks::' ;;
            recovery_io::*) filter="$domain" ;;
            *)
                echo "Unknown recovery domain: $domain (use recovery:unit --list)" >&2
                exit 2
                ;;
        esac
        if [[ $# -gt 0 && "$1" != -* ]]; then
            test_name=$1
            shift
            # Resolve names inside this domain before running exact matches;
            # nested external test modules need not share one tests namespace.
            cargo_options=()
            for argument in "$@"; do
                [[ "$argument" != -- ]] || break
                cargo_options+=("$argument")
            done
            test_list=$(cargo test --manifest-path src/tools/Cargo.toml \
                --lib --locked "$filter" "${cargo_options[@]}" -- --list)
            matches=()
            while IFS= read -r entry; do
                [[ "$entry" == "$filter"* && "$entry" == *': test' ]] || continue
                name=${entry%: test}
                [[ "$name" != *"$test_name"* ]] || matches+=("$name")
            done <<< "$test_list"
            [[ ${#matches[@]} -gt 0 ]] || {
                echo "No recovery tests match $domain / $test_name" >&2
                exit 2
            }
            test_options=("$@")
            if [[ " ${test_options[*]} " == *' -- '* ]]; then
                test_options+=(--exact)
            else
                test_options+=(-- --exact)
            fi
            for name in "${matches[@]}"; do
                cargo test --manifest-path src/tools/Cargo.toml \
                    --lib --locked "$name" "${test_options[@]}"
            done
            exit 0
        fi
        exec cargo test --manifest-path src/tools/Cargo.toml --lib --locked "$filter" "$@"
        ;;
    core:robustness) exec cargo test --test robustness --locked "$@" ;;
    recovery:metadata) exec cargo test --manifest-path src/tools/Cargo.toml --test metadata_replay --locked "$@" ;;
    recovery:native) exec python3 src/tests/recovery/test_native_replay.py "$@" ;;
    recovery:bitmap) exec python3 src/tests/recovery/test_bitmap_replay.py "$@" ;;
    recovery:advanced) exec python3 src/tests/recovery/test_advanced_replay.py "$@" ;;
    checker:consistency) exec python3 src/tests/checker/test_consistency.py "$@" ;;
    checker:plan-progress) exec python3 src/tests/checker/test_plan_progress.py "$@" ;;
    checker:repair) exec python3 src/tests/checker/test_repair.py "$@" ;;
    checker:filename-cache) exec python3 src/tests/checker/test_filename_cache.py "$@" ;;
    checker:semantic) exec python3 src/tests/checker/test_semantic_repair.py "$@" ;;
    checker:tables)
        exec python3 src/tests/checker/test_system_tables.py "$@"
        ;;
    checker:usn)
        exec python3 src/tests/checker/test_usn_repair.py "$@"
        ;;
    checker:quota)
        exec python3 src/tests/checker/test_quota_repair.py "$@"
        ;;
    checker:objects) exec python3 src/tests/checker/test_object_reparse_repair.py "$@" ;;
    checker:directories) exec python3 src/tests/checker/test_directory_repair.py "$@" ;;
    checker:directory-membership) exec python3 src/tests/checker/test_directory_membership.py "$@" ;;
    checker:reserved-collisions) exec python3 src/tests/checker/test_reserved_collisions.py "$@" ;;
    checker:repair-expansion) exec python3 src/tests/checker/test_repair_expansion.py "$@" ;;
    checker:broader) exec python3 src/tests/checker/test_broader_consistency.py "$@" ;;
    checker:surface|checker:recovery-copy|checker:recovery-critical|checker:recovery-encoded)
        case "$selector" in
            checker:surface) filter='recovery_io::surface_scan_tests::' ;;
            checker:recovery-copy) filter='recovery_io::file_recovery_tests::' ;;
            checker:recovery-critical) filter='recovery_io::critical_file_recovery_tests::' ;;
            checker:recovery-encoded) filter='recovery_io::encoded_file_recovery_tests::' ;;
        esac
        export RUST_TEST_THREADS=1
        exec cargo test --manifest-path src/tools/Cargo.toml --lib --locked "$filter" "$@"
        ;;
    checker:checked-markers) exec python3 src/tests/checker/test_checked_markers.py "$@" ;;
    checker:log-resize) exec python3 src/tests/checker/test_log_resize.py "$@" ;;
    checker:log-resize-journal)
        exec cargo test --manifest-path src/tools/Cargo.toml --lib --locked recovery_io::log_resize_journal_tests:: "$@"
        ;;
    checker:spotfix-commands)
        cargo test --lib --locked corruption:: "$@"
        cargo test --manifest-path src/tools/Cargo.toml --lib --locked exported_ "$@"
        ;;
    checker:spotfix-native)
        cargo test --lib --locked corruption::tests::native_ "$@"
        cargo test --manifest-path src/tools/Cargo.toml --lib --locked recovery_io::index_repair_journal_tests::native_ "$@"
        ;;
    checker:spotfix-surface)
        exec cargo test --manifest-path src/tools/Cargo.toml --lib --locked native_surface_ "$@"
        ;;
    checker:spotfix-plan)
        exec cargo test --manifest-path src/tools/Cargo.toml --lib --locked spot_repair:: -- --ignored --nocapture --test-threads=1 "$@"
        ;;
    checker:online-scan)
        cargo test --manifest-path src/tools/Cargo.toml --lib --locked checker::scan_resource_tests:: "$@"
        exec cargo test --manifest-path src/tools/Cargo.toml --lib --locked forced_offline_queue_tests:: "$@" ;;
    checker:cancellation) exec cargo test --manifest-path src/tools/Cargo.toml --test cancellation --locked "$@" ;;
    checker:status) exec bash src/tests/checker/test_checkfs.sh "$@" ;;
    checker:capture) exec bash src/tests/checker/test_recovery_case.sh "$@" ;;
    boot:scheduled) exec cargo test --manifest-path src/tools/Cargo.toml --lib --locked boot_repair::tests:: "$@" ;;
    boot:prompt) exec cargo test --manifest-path src/tools/Cargo.toml --bin fsck_ntfsrs --locked 'tests::' "$@" ;;
    writer:native) exec python3 src/tests/writer/test_native_writer.py "$@" ;;
    writer:data) exec bash src/tests/writer/test_write_lab.sh "$@" ;;
    writer:foreign-checkpoint) exec cargo test --test writer_lifecycle --locked checked_markers::foreign_client_checkpoint "$@" ;;
    writer:offline-check) exec cargo test --test writer_lifecycle --locked offline_check_request "$@" ;;
    writer:current-checkpoint) exec cargo test --test writer_lifecycle --locked checked_markers::current_lfs_checkpoint "$@" ;;
    writer:checked-markers) exec cargo test --test writer_lifecycle --locked checked_markers::checked_log_handoff "$@" ;;
    writer:efs-mapping) exec /usr/bin/python3 src/tests/writer/test_efs_mapping.py "$@" ;;
    writer:efs-streams) exec /usr/bin/python3 src/tests/writer/test_efs_stream.py "$@" ;;
    writer:lifecycle) exec cargo test --test writer_lifecycle --locked "$@" ;;
    writer:metadata) exec python3 src/tests/writer/test_metadata_writer.py "$@" ;;
    writer:namespace-safety) exec python3 src/tests/writer/test_namespace_safety.py "$@" ;;
    hibernation:corpus) exec python3 src/tests/hibernation/test_hibernation_corpus_tool.py "$@" ;;
    utils:bindings) exec bash ntfs_utils/tests/test_bindings.sh "$@" ;;
    utils:security) exec python3 ntfs_utils/tests/test_security_store.py "$@" ;;
    format:admin) exec python3 ntfs_utils/tests/test_format_admin.py "$@" ;;
    format:geometry) exec python3 ntfs_utils/tests/test_format_geometries.py "$@" ;;
    kernel:probe) exec cargo test --test kernel_probe --locked "$@" ;;
    kernel:space-vm) exec python3 kernel/tests/test_space_vm.py "$@" ;;
    kernel:images) exec bash kernel/tests/test_image_reads.sh "$@" ;;
    kernel:mount) exec bash kernel/tests/test_wsl_module.sh "$@" ;;
    kernel:permissions) exec bash kernel/tests/test_kernel_permissions.sh "$@" ;;
    kernel:permission-callback) exec python3 kernel/tests/test_permission_callback.py "$@" ;;
    kernel:desktop-permissions) exec python3 kernel/tests/test_desktop_permissions.py "$@" ;;
    kernel:hidden-moves|kernel:hidden-chooser)
        binary=$(mktemp)
        trap 'rm -f -- "$binary"' EXIT
        if [[ "$selector" == kernel:hidden-chooser ]]; then
            source=kernel/tests/test_hidden_chooser.c
            dependency=gtk+-3.0
        else
            source=kernel/tests/test_hidden_moves.c
            dependency=gio-2.0
        fi
        cc -Wall -Wextra -Werror "$source" -o "$binary" $(pkg-config --cflags --libs "$dependency")
        "$binary" "$@"
        exit ;;
    kernel:file-deletion) exec python3 kernel/tests/test_file_deletion.py "$@" ;;
    kernel:hard-link-deletion|kernel:legacy-name-deletion)
        binary=$(mktemp)
        trap 'rm -f -- "$binary"' EXIT
        source=kernel/tests/test_hard_link_deletion.c
        if [[ "$selector" == kernel:legacy-name-deletion ]]; then
            source=kernel/tests/test_legacy_name_deletion.c
        fi
        cc -Wall -Wextra -Werror "$source" -o "$binary"
        "$binary" "$@"
        exit ;;
    automount:unit) exec cargo test --manifest-path ntfs_utils/Cargo.toml --bin ntfs-automount --locked "$@" ;;
    permissions:unit) exec cargo test --manifest-path permissions/rust/Cargo.toml --lib --no-default-features --locked "$@" ;;
    kernel:read-errors) exec bash kernel/tests/test_kernel_read_errors.sh "$@" ;;
    kernel:writes) exec python3 kernel/tests/test_kernel_writes.py "$@" ;;
    kernel:streams) exec python3 kernel/tests/test_kernel_streams.py "$@" ;;
    kernel:namespace) exec python3 kernel/tests/test_kernel_namespace.py "$@" ;;
    kernel:lifecycle) exec python3 kernel/tests/test_kernel_lifecycle.py "$@" ;;
    kernel:lifecycle-crashes) exec python3 kernel/tests/test_kernel_lifecycle_crashes.py "$@" ;;
    kernel:parallel-crash-vm) exec python3 kernel/tests/test_parallel_crash_vm.py "$@" ;;
    writing:report) exec python3 tests/writing/report.py "$@" ;;
    writing:windows) exec python3 tests/windows/guest_agent.py "$@" ;;
    writing:access-vm) exec python3 kernel/tests/test_writing_access_vm.py "$@" ;;
    writing:compaction) exec python3 tests/writing/compaction.py "$@" ;;
    writing:prefix) exec python3 kernel/tests/test_wine_prefix.py "$@" ;;
    kernel:acl) exec python3 kernel/tests/test_kernel_acl.py "$@" ;;
    kernel:volume-flags) exec python3 kernel/tests/test_kernel_volume_flags.py "$@" ;;
    kernel:compatibility) exec python3 kernel/tests/test_linux_compatibility.py "$@" ;;
    kernel:application-views) exec python3 kernel/tests/test_application_views.py "$@" ;;
    kernel:mapped-writeback) exec python3 kernel/tests/test_mapped_writeback.py "$@" ;;
    kernel:vfs) exec python3 kernel/tests/test_kernel_vfs.py "$@" ;;
    kernel:shutdown) exec python3 kernel/tests/test_kernel_shutdown.py "$@" ;;
    kernel:geometry-vm) exec python3 kernel/tests/test_geometry_vm.py "$@" ;;
    kernel:deletion-matrix-vm) exec python3 kernel/tests/test_deletion_matrix_vm.py "$@" ;;
    kernel:online-scan-vm) exec python3 kernel/tests/test_online_scan_vm.py "$@" ;;
    kernel:shutdown-vm) exec python3 kernel/tests/test_shutdown_vm.py "$@" ;;
    kernel:boot-repair-vm) exec python3 kernel/tests/test_boot_repair_vm.py "$@" ;;
    kernel:reclaim-vm) exec python3 kernel/tests/test_reclaim_vm.py "$@" ;;
    kernel:privileges) exec python3 kernel/tests/test_security_privileges.py "$@" ;;
    kernel:benchmark) exec bash kernel/tests/benchmark_reads.sh "$@" ;;
    style)
        cargo fmt --all -- --check
        cargo fmt --manifest-path src/tools/Cargo.toml -- --check
        cargo fmt --manifest-path ntfs_utils/Cargo.toml -- --check
        cargo fmt --manifest-path kernel/rust/Cargo.toml -- --check
        cargo fmt --manifest-path permissions/rust/Cargo.toml -- --check
        # Cargo only discovers registered targets and their modules. Also check
        # standalone fixtures and adapter sources, retaining vendor formatting.
        mapfile -d '' -t rust_sources < <(
            find src kernel ntfs_utils permissions examples \
                -type d \( -name target -o -name vendor \) -prune -o \
                -type f -name '*.rs' -print0
        )
        rustfmt --edition 2021 --config skip_children=true --check "${rust_sources[@]}" ;;
    *) echo "Unknown selector: $selector (use --list)" >&2; exit 2 ;;
esac
