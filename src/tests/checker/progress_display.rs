//! Module: progress_display_tests
//! Purpose: Verify the progress line format and what each kind of output shows.
//! Created: 2026-10-04
//! Architecture: Drives the display with an in-memory writer; no process is spawned.

use super::*;

fn report(phase: Phase, done: u64, total: u64) -> RepairProgress {
    RepairProgress::new(phase, done, total)
}

fn shown(live: bool, reports: &[RepairProgress]) -> String {
    let mut display = ProgressDisplay::new(Vec::new(), live);
    for progress in reports {
        display.update(*progress).unwrap();
    }
    String::from_utf8(display.out).unwrap()
}

#[test]
fn written_lines_parse_back_and_other_lines_do_not() {
    for progress in [report(Phase::ScanMft, 512, 2048), report(Phase::Planning, 0, 0), report(Phase::Complete, 7, 7)] {
        let parsed = RepairProgress::parse_line(&progress.to_string()).unwrap();
        assert_eq!(
            (parsed.phase, parsed.completed_sectors, parsed.total_sectors, parsed.sector_bytes, parsed.percentage),
            (
                progress.phase,
                512.min(progress.completed_sectors).max(progress.completed_sectors),
                progress.total_sectors,
                progress.sector_bytes,
                progress.percentage
            )
        );
    }
    assert!(RepairProgress::parse_line("ntfs-chkdsk: repair: Resource busy (os error 16)").is_none());
    assert!(RepairProgress::parse_line("progress phase=x").is_none());
}

#[test]
fn every_phase_code_has_a_name() {
    for code in 0..=Phase::MetadataIndexes as u32 {
        assert_eq!(Phase::from_code(code).unwrap() as u32, code);
        assert!(!Phase::from_code(code).unwrap().label().is_empty());
    }
    assert!(Phase::from_code(Phase::MetadataIndexes as u32 + 1).is_none());
}

#[test]
fn bar_fills_with_the_percentage() {
    assert_eq!(bar(Some(0)), format!("[{}]   0%", "-".repeat(BAR_CELLS)));
    assert_eq!(bar(Some(50)), format!("[{}{}]  50%", "#".repeat(BAR_CELLS / 2), "-".repeat(BAR_CELLS / 2)));
    assert_eq!(bar(Some(100)), format!("[{}] 100%", "#".repeat(BAR_CELLS)));
    assert_eq!(bar(None), format!("[{}]  --%", "-".repeat(BAR_CELLS)));
}

#[test]
fn terminal_redraws_one_line_and_erases_it_when_complete() {
    let text = shown(
        true,
        &[
            report(Phase::ScanMft, 0, 1000),
            report(Phase::ScanMft, 1, 1000),
            report(Phase::ScanMft, 500, 1000),
            report(Phase::Complete, 0, 0),
        ],
    );
    assert!(!text.contains('\n'));
    // The second report shows the same whole percentage and draws nothing.
    assert_eq!(text.matches("scanning file records").count(), 2);
    assert!(text.contains(" 50%"));
    assert!(text.ends_with(ERASE_LINE));
}

#[test]
fn plain_output_writes_every_percentage_point() {
    let reports: Vec<_> = (0..=100).map(|done| report(Phase::Directories, done, 100)).collect();
    let text = shown(false, &reports);
    assert!(!text.contains('\r'));
    assert_eq!(text.lines().count(), (FULL_PERCENT + 1) as usize);
    for percent in 0..=FULL_PERCENT {
        assert!(text.lines().any(|line| line == format!("  checking directories: {percent}%")));
    }
    assert_eq!(text.lines().next().unwrap(), "  checking directories: 0%");
    assert_eq!(shown(false, &[report(Phase::Planning, 0, 0), report(Phase::Planning, 0, 0)]), "  planning\n");
}

#[test]
fn nested_budgets_preserve_phase_counters_and_scale_overall_work() {
    const BOUNDS: &[u32] = &[0, 40, 100];
    let mut reports = Vec::new();
    {
        let mut save = |value| reports.push(value);
        let mut stages = ProgressStages::new(&mut save, BOUNDS);
        stages.report(report(Phase::ScanMft, 50, 100));
        stages.next();
        stages.report(report(Phase::Directories, 25, 100).within(20, 60));
        stages.report(report(Phase::Security, 0, 0));
    }
    assert_eq!(reports[0].percentage, 50.0);
    assert_eq!(reports[0].overall_percentage, 20.0);
    assert_eq!(reports[1].percentage, 25.0);
    assert_eq!(reports[1].overall_percentage, 58.0);
    assert_eq!(reports[2].overall_percentage, 40.0);
    let parsed = RepairProgress::parse_line(&reports[1].to_string()).unwrap();
    assert_eq!(parsed.overall_percentage, 58.0);
}

#[test]
fn overall_progress_does_not_reset_during_repeated_audits() {
    let reports = [
        report(Phase::ScanMft, 75, 100).within(0, 40),
        report(Phase::Directories, 0, 100).within(0, 40),
        report(Phase::Complete, 0, 0).within(0, 40),
        report(Phase::ScanMft, 0, 100).within(40, 80),
        report(Phase::Complete, 0, 0).within(40, 80),
        report(Phase::Verification, 25, 100).within(80, 100),
        report(Phase::Complete, 0, 0).within(0, FULL_PERCENT),
    ];
    let text = shown(false, &reports);
    let percentages: Vec<u32> = text
        .lines()
        .map(|line| line.split_whitespace().nth(2).unwrap().trim_end_matches('%').parse().unwrap())
        .collect();
    assert_eq!(percentages, [30, 30, 40, 40, 80, 85, 100]);
}

#[test]
fn incomplete_or_failed_work_never_claims_overall_completion() {
    let text = shown(
        false,
        &[report(Phase::Complete, 0, 0).within(0, 80), report(Phase::Failed, 0, 0).within(80, FULL_PERCENT)],
    );
    assert!(!text.contains("estimated) 100%"));
    assert!(text.contains("estimated) 80%"));
    let legacy = "progress phase=1 completed_sectors=0 total_sectors=100 sector_bytes=512 percentage=0";
    assert_eq!(RepairProgress::parse_line(legacy).unwrap().overall_percentage, crate::recovery_io::UNKNOWN_PERCENT);
}

#[test]
fn messages_stay_clear_of_the_bar() {
    let mut display = ProgressDisplay::new(Vec::new(), true);
    display.update(report(Phase::Repair, 1, 4)).unwrap();
    display.message("ntfs-chkdsk: note").unwrap();
    display.update(report(Phase::Repair, 1, 4)).unwrap();
    let text = String::from_utf8(display.out).unwrap();
    assert!(text.contains(&format!("{ERASE_LINE}ntfs-chkdsk: note\n{ERASE_LINE}[")));
}
