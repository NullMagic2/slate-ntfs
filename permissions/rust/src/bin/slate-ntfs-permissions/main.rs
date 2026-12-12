//! Module: ntfs_permissions::main
//! Purpose: Run the unprivileged HexTk desktop manager.
//! Created: 2026-10-01
//! Architecture: HexTk owns the display and event loop. Panel events and
//! helper replies run on this thread after widget callbacks have returned.

mod icons;
mod model;
mod rounded;
mod session;
mod typography;
mod window;

use hex_toolkit::application::ApplicationRuntime;
use hex_toolkit::gdk_desktop::{GdkFontAntialias, GdkFontHintMetrics, GdkFontHintStyle, GdkFontOptions};
use hex_toolkit::toolkit_init::GtkInitialization;
use hex_toolkit::widget::{WidgetChange, WidgetEventKind};
use ntfs_permissions::i18n;
use std::sync::{mpsc, Arc, Mutex};
use std::task::{Poll, Waker};
use std::time::Duration;
use window::{Event, Panel};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const DISPLAY_TIMEOUT: Duration = Duration::from_secs(10);

// Widget callbacks and worker replies share a queue. Wake the HexTk task once
// per burst and never run panel changes inside a widget signal handler.
#[derive(Clone)]
struct EventSender {
    queue: mpsc::Sender<Event>,
    waiting: Arc<Mutex<Option<Waker>>>,
}

impl EventSender {
    fn send(&self, event: Event) {
        if self.queue.send(event).is_ok() {
            let wake = self.waiting.lock().unwrap().take();
            if let Some(wake) = wake {
                wake.wake();
            }
        }
    }
}

fn main() -> Result {
    i18n::load();
    let runtime = ApplicationRuntime::default();
    let initialization = GtkInitialization::new(&runtime);
    let mut args = vec!["slate-ntfs-permissions".to_owned()];
    if !runtime.context().wait_future(initialization.init_check(&mut args), DISPLAY_TIMEOUT)? {
        return Err("unable to open display".into());
    }
    let display = runtime.display_manager().get_default_display().ok_or("no display")?;
    // We use the native window loop directly, so pass the launch token
    // to HexTk for completion when the first window is mapped.
    if let Ok(id) = std::env::var("DESKTOP_STARTUP_ID") {
        if !id.is_empty() {
            display.set_initial_startup_id(Some(&id))?;
        }
    }
    // Keep fractional advance widths so narrow letters do not bunch up.
    // Grayscale antialiasing works on both LCD and rotated displays.
    let screen = display.get_default_screen();
    let options = GdkFontOptions {
        antialias: GdkFontAntialias::Gray,
        hint_style: GdkFontHintStyle::Slight,
        hint_metrics: GdkFontHintMetrics::Off,
        ..Default::default()
    };
    screen.set_font_options(Some(&std::rc::Rc::new(options)))?;
    let styles = initialization.style_environment();
    let provider = hex_toolkit::css::CssProvider::new();
    provider.load_from_data(window::STYLE, window::STYLE_PRIORITY)?;
    styles.add_css_provider_for_screen(&screen.identity(), &provider, window::STYLE_PRIORITY);

    let (queue, receive) = mpsc::channel();
    let waiting = Arc::default();
    let send = EventSender { queue, waiting: Arc::clone(&waiting) };
    let mut panel = Panel::new(&runtime, send.clone())?;
    let main_loop = runtime.main_loop();
    let quit = main_loop.clone();
    let window = panel.window.clone();
    window.widget().connect_changed(move |event| {
        if matches!(event, WidgetChange::Destroyed) {
            quit.main_quit();
        }
    })?;
    window.widget().connect_specific_event(WidgetEventKind::Delete, move |_| {
        send.send(Event::Close);
        true
    })?;
    panel.handle(Event::Refresh)?;
    if let Some(error) = window.take_native_error() {
        return Err(Box::new(error));
    }
    runtime.context().spawn_local(std::future::poll_fn(move |cx| {
        // Register before draining so a worker cannot race us going to sleep.
        *waiting.lock().unwrap() = Some(cx.waker().clone());
        for event in receive.try_iter() {
            if let Err(error) = panel.handle(event) {
                eprintln!("slate-ntfs-permissions: {error}");
                let _ = panel.status.set_text(error.to_string());
            }
        }
        if panel.window.widget().is_destroyed() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }));
    main_loop.main()?;
    if let Some(error) = window.widget().take_native_draw_error() {
        return Err(Box::new(error));
    }
    Ok(())
}
