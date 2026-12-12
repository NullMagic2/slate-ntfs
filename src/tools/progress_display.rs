//! Module: slate_ntfs_tools::progress_display
//! Purpose: Show the progress a repair backend reports to a person.
//! Created: 2026-10-04
//! Architecture: Shared stage budgets carry estimated overall progress through
//! nested checker processes. Terminals redraw a bar; logs show each percentage.

use std::io::{self, BufRead, BufReader, IsTerminal, Write};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Mutex;

use crate::recovery_io::{Phase, RepairProgress, COMPLETE_PERCENT as FULL_PERCENT};

/// Cells in the drawn bar.
const BAR_CELLS: usize = 30;
pub const DELEGATED_PROGRESS_ENV: &str = "SLATE_NTFS_DELEGATED_PROGRESS";
/// Opt in to sampled filenames separately from the stable C progress ABI.
pub const FILE_PROGRESS_ENV: &str = "SLATE_NTFS_PROGRESS_FILES";
pub const FILE_PREFIX: &str = "progress_file ";

/// Sample decoded records without extra reads or logging filenames by default.
pub(crate) struct FileProgress {
    next: Option<u64>,
}

impl FileProgress {
    pub(crate) fn new() -> Self {
        Self { next: std::env::var_os(FILE_PROGRESS_ENV).map(|_| 0) }
    }

    pub(crate) fn record(&mut self, number: u64, record: &ntfs_rs::mft::MftRecord<'_>) {
        if self.next.is_none_or(|next| number < next) {
            return;
        }
        // Show the first names on small volumes too, without flooding the
        // desktop with one event per record on a large drive.
        let interval = crate::checker::consistency::PROGRESS_RECORD_INTERVAL;
        let step = if number < interval { 1 } else { interval };
        self.next = Some(number.saturating_add(step));
        let name = record.attributes().flatten().find_map(|attribute| {
            if attribute.kind != ntfs_rs::mft::ATTR_FILE_NAME {
                return None;
            }
            let parsed = ntfs_rs::filename::FileNameValue::parse(attribute.resident_value().ok()?).ok()?;
            let units = parsed.name.utf16le.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
            Some(
                char::decode_utf16(units)
                    .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
                    .filter(|c| !c.is_control())
                    .collect::<String>(),
            )
        });
        let _ = writeln!(io::stderr(), "{FILE_PREFIX}{number} {}", name.as_deref().unwrap_or_default());
    }
}

/// Return to the line start and erase it.
const ERASE_LINE: &str = "\r\x1b[K";

/// What is currently shown: the phase and its whole percentage, if known.
type Shown = (Phase, Option<u32>, Option<u32>);

/// Explicit stage budgets are estimates of work, independent of elapsed time.
pub(crate) struct ProgressStages<'a> {
    sink: &'a mut dyn FnMut(RepairProgress),
    bounds: &'static [u32],
    stage: usize,
}

impl<'a> ProgressStages<'a> {
    pub(crate) fn new(sink: &'a mut dyn FnMut(RepairProgress), bounds: &'static [u32]) -> Self {
        debug_assert!(bounds.len() > 1 && bounds.windows(2).all(|pair| pair[0] <= pair[1]));
        Self { sink, bounds, stage: 0 }
    }

    pub(crate) fn next(&mut self) {
        self.stage += 1;
        debug_assert!(self.stage + 1 < self.bounds.len());
    }

    pub(crate) fn report(&mut self, value: RepairProgress) {
        (self.sink)(value.within(self.bounds[self.stage], self.bounds[self.stage + 1]));
    }

    pub(crate) fn callback(&mut self) -> impl FnMut(RepairProgress) + '_ + use<'_, 'a> {
        |value| self.report(value)
    }
}

pub struct ProgressDisplay<W: Write> {
    out: W,
    live: bool,
    shown: Option<Shown>,
    drawn: bool,
    overall: Option<u32>,
}

/// The bar for a whole percentage, or a blank one while the total is unknown.
pub fn bar(percent: Option<u32>) -> String {
    let filled = percent.map_or(0, |percent| BAR_CELLS * percent.min(FULL_PERCENT) as usize / FULL_PERCENT as usize);
    let number = percent.map_or_else(|| " --%".to_owned(), |percent| format!("{percent:3}%"));
    format!("[{}{}] {number}", "#".repeat(filled), "-".repeat(BAR_CELLS - filled))
}

impl<W: Write> ProgressDisplay<W> {
    /// `live` selects the redrawn bar; without it only plain lines are written.
    pub fn new(out: W, live: bool) -> Self {
        Self { out, live, shown: None, drawn: false, overall: None }
    }

    /// Show one report. Reports that would draw the same thing are skipped.
    pub fn update(&mut self, progress: RepairProgress) -> io::Result<()> {
        let Some(phase) = Phase::from_code(progress.phase) else {
            return Ok(());
        };
        let overall =
            (progress.overall_percentage >= 0.0).then_some((progress.overall_percentage as u32).min(FULL_PERCENT));
        self.overall = self.overall.max(overall);
        if phase == Phase::Complete && overall.is_none() {
            self.shown = None;
            return self.clear();
        }
        let percent = (progress.percentage >= 0.0).then_some(progress.percentage as u32);
        let now = (phase, percent, self.overall);
        if self.shown == Some(now) {
            return Ok(());
        }
        if self.live {
            let value = self.overall.or(percent);
            write!(self.out, "{ERASE_LINE}{}  ", bar(value))?;
            if self.overall.is_some() {
                write!(self.out, "overall (estimated) — ")?;
            }
            write!(self.out, "{}", phase.label())?;
            if self.overall.is_some() {
                if let Some(percent) = percent {
                    write!(self.out, ": {percent}%")?;
                }
            }
            self.drawn = true;
        } else {
            write!(self.out, "  ")?;
            if let Some(overall) = self.overall {
                write!(self.out, "overall (estimated) {overall}% — ")?;
            }
            match percent {
                Some(percent) => writeln!(self.out, "{}: {percent}%", phase.label())?,
                None => writeln!(self.out, "{}", phase.label())?,
            }
        }
        self.shown = Some(now);
        self.out.flush()
    }

    /// Write a line that is not progress, keeping it clear of the bar.
    pub fn message(&mut self, line: &str) -> io::Result<()> {
        self.clear()?;
        // The next report redraws the bar below this line.
        if self.live {
            self.shown = None;
        }
        writeln!(self.out, "{line}")?;
        self.out.flush()
    }

    /// Remove the bar so later output starts on a clean line.
    pub fn clear(&mut self) -> io::Result<()> {
        if self.drawn {
            write!(self.out, "{ERASE_LINE}")?;
            self.drawn = false;
            self.out.flush()?;
        }
        Ok(())
    }
}

/// Run a backend command that reports progress on its standard error and
/// show that progress on ours. Its other diagnostics and its standard output
/// pass through unchanged; the bar is erased before each of their lines, in
/// whichever order the two streams arrive.
pub fn run(command: &mut Command) -> io::Result<ExitStatus> {
    run_observing(command, |_| {})
}

/// Inspect machine-readable result lines while forwarding output and handling cancellation.
pub(crate) fn run_observing(command: &mut Command, mut observe: impl FnMut(&str) + Send) -> io::Result<ExitStatus> {
    run_range_observing(command, 0, FULL_PERCENT, &mut observe)
}

pub(crate) fn run_range(command: &mut Command, start: u32, end: u32) -> io::Result<ExitStatus> {
    run_range_observing(command, start, end, |_| {})
}

/// Intermediate workers forward progress; only the outermost process renders it.
pub(crate) fn run_range_observing(
    command: &mut Command,
    start: u32,
    end: u32,
    mut observe: impl FnMut(&str) + Send,
) -> io::Result<ExitStatus> {
    let delegated = std::env::var_os(DELEGATED_PROGRESS_ENV).is_some();
    let mut child = crate::cancellation::spawn(
        command.env(DELEGATED_PROGRESS_ENV, "1").stdout(Stdio::piped()).stderr(Stdio::piped()),
    )?;
    let missing = || io::Error::other("backend output is not piped");
    let output = child.stdout.take().ok_or_else(missing)?;
    let reports = child.stderr.take().ok_or_else(missing)?;
    let display = Mutex::new(ProgressDisplay::new(io::stderr(), io::stderr().is_terminal()));
    let locked = || display.lock().map_err(|_| io::Error::other("progress display failed"));
    let status = std::thread::scope(|scope| -> io::Result<ExitStatus> {
        let forwarded = scope.spawn(|| -> io::Result<()> {
            for line in BufReader::new(output).lines() {
                let line = line?;
                observe(&line);
                let _output = crate::cancellation::output_guard();
                let mut display = locked()?;
                display.clear()?;
                display.shown = None;
                writeln!(io::stdout().lock(), "{line}")?;
            }
            Ok(())
        });
        let reported = scope.spawn(|| -> io::Result<()> {
            for line in BufReader::new(reports).lines() {
                let line = line?;
                let _output = crate::cancellation::output_guard();
                match RepairProgress::parse_line(&line) {
                    Some(progress) => {
                        let progress = progress.within(start, end);
                        if delegated {
                            eprintln!("{progress}");
                        } else {
                            locked()?.update(progress)?;
                        }
                    }
                    None => locked()?.message(&line)?,
                }
            }
            Ok(())
        });
        // The main thread remains available for confirmation while both output
        // pipes drain. It waits for safe worker termination before returning.
        let status = crate::cancellation::wait(&mut child);
        let forwarded = forwarded.join().map_err(|_| io::Error::other("output forwarding failed"));
        let reported = reported.join().map_err(|_| io::Error::other("progress forwarding failed"));
        let status = status?;
        forwarded??;
        reported??;
        Ok(status)
    });
    if status.as_ref().is_ok_and(|status| matches!(status.code(), Some(0 | 1))) {
        let progress = RepairProgress::new(Phase::Complete, 0, 0).within(start, end);
        if delegated {
            eprintln!("{progress}");
        } else {
            locked()?.update(progress)?;
        }
    }
    locked()?.clear()?;
    status
}

/// A successful workflow closes its budget only after its final verification.
pub(crate) fn complete() {
    let progress = RepairProgress::new(Phase::Complete, 0, 0).within(0, FULL_PERCENT);
    if std::env::var_os(DELEGATED_PROGRESS_ENV).is_some() {
        eprintln!("{progress}");
    } else {
        let mut display = ProgressDisplay::new(io::stderr(), io::stderr().is_terminal());
        let _ = display.update(progress);
        let _ = display.message("");
    }
}

#[cfg(test)]
#[path = "../tests/checker/progress_display.rs"]
mod tests;
