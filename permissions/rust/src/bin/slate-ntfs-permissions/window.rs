//! Module: ntfs_permissions::window
//! Purpose: Manage NTFS permissions, checks, repairs and formatting in HexTk.
//! Created: 2026-10-01
//! Architecture: The window edits Model and routes confirmed operations to
//! RootSession on a worker thread. Only the helper authorizes disk operations.

use crate::icons;
use crate::model::Model;
use crate::rounded::{self, Corners};
use crate::session::{Refusal, RootSession};
use crate::EventSender;
use crate::Result;
use hex_toolkit::application::ApplicationRuntime;
use hex_toolkit::box_layout::BoxOrientation;
use hex_toolkit::column_store::{ColumnListStore, ColumnType, ColumnValue};
use hex_toolkit::combo_box::ComboTextError;
use hex_toolkit::css::CssProvider;
use hex_toolkit::image::Image;
use hex_toolkit::widget_box::WidgetBox;
use hex_toolkit::widget_object::WidgetObject;
use hex_toolkit::{Button, CheckButton, ComboBoxText, Entry, Label, OwnedWidget, ScrolledWindow, Window};
use ntfs_permissions::core::{self, Applied, Class, Drive, Kind, Level, Mode, User};
use ntfs_permissions::i18n::{self, tr, trf, Language};
use ntfs_permissions::label::{validate_label, MAX_LABEL_CHARS};
use serde_json::{json, Value};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

pub const STYLE_PRIORITY: u32 = 900;
// Combo menus have their own native windows, outside the panel's CSS tree.
fn menu_css(dark: bool) -> &'static str {
    if dark {
        "menu, menuitem { background-color: #161a1d; color: #eef1f3; }
         menuitem:hover, menuitem:selected { background-color: #10362e; color: #a2f7d6; }"
    } else {
        "menu, menuitem { background-color: #ffffff; color: #221e1f; }
         menuitem:hover, menuitem:selected { background-color: #ecfdf5; color: #052e20; }"
    }
}

pub const STYLE: &str = r#"
window, scrolledwindow, viewport { background-color: #faf9f8; color: #302d30; }
window, label, button, entry { font-family: "Ubuntu", "Noto Sans", sans-serif; }
label { color: #302d30; font-size: 15px; font-weight: 400; }
#normal label, #tab label, #active-tab label { font-weight: 500; }
#device label { font-size: 14px; font-family: monospace; }
entry { color: #221e1f; background-color: #ffffff; }
button, combobox {
    background-color: #ffffff; color: #221e1f; border: 1px solid #dee5ee; padding: 8px; border-radius: 8px;
}
button:hover { background-color: #ecfdf5; }
button:focus, combobox:focus { border-color: #405de6; }
check { background-color: #ffffff; border: 1px solid #6f6f6f; }
check:checked { background-color: #0c8a60; color: #ffffff; }
progressbar trough { background-color: #dee5ee; min-height: 14px; }
progressbar progress { background-color: #10b981; min-height: 14px; }
#header { background-color: #efedeb; }
#card { background-color: #ffffff; border: 1px solid #dee5ee; border-radius: 14px; }
#selected { background-color: #ecfdf5; color: #0c8a60; border-color: #10b981; }
#selected label { color: #0c8a60; }
#save { background-color: #198456; color: #ffffff; border-color: #14714a; }
#danger { background-color: #b01a2e; color: #ffffff; border-color: #b01a2e; }
#save label, #danger label { color: #ffffff; }
button:disabled, #save:disabled, #danger:disabled {
    background-color: #eeeeee; color: #6f6f6f; border-color: #dee5ee;
}
#save:disabled label, #danger:disabled label { color: #6f6f6f; }
#title { font-size: 23px; font-weight: bold; }
#heading { font-size: 17px; font-weight: bold; }
#note { color: #686469; }
#warning { color: #b01a2e; font-weight: bold; }
#night, #night scrolledwindow, #night viewport, #night #header { background-color: #0e1113; color: #eef1f3; }
#night label { color: #eef1f3; }
#night #note { color: #c7cdd3; }
#night #normal, #night #card, #night combobox, #night button {
    background-color: #161a1d; border-color: #2a3036; color: #eef1f3;
}
#night entry { background-color: #1d2226; color: #eef1f3; }
#night #normal:hover { background-color: #1d2226; }
#night #danger { color: #ffffff; background-color: #b01a2e; border-color: #ff5a6e; }
#night progressbar trough { background-color: #2a3036; }
#night progressbar progress { background-color: #34d399; }
#night #selected { background-color: #052e20; border-color: #34d399; color: #4ade80; }
#night #selected label { color: #4ade80; }
#night #save { background-color: #34d399; color: #052e20; }
#night #save label { color: #052e20; }
#night #save:disabled, #night #danger:disabled, #night button:disabled {
    background-color: #1d2226; border-color: #2a3036; color: #8e979f;
}
#night #save:disabled label, #night #danger:disabled label { color: #8e979f; }
#night #warning { color: #ff8a98; }
#sidebar, #sidebar viewport { background-color: #f4f3f2; }
#night #sidebar, #night #sidebar viewport { background-color: #161a1d; border-color: #2a3036; }
#eyebrow { color: #716b68; font-size: 12px; font-weight: bold; }
#small { color: #686469; font-size: 13px; }
#section { font-size: 21px; font-weight: bold; }
#active-tab, #tab, #summary { border: 1px solid #c5c1be; border-radius: 10px; }
#active-tab, #tab { padding: 9px 21px; }
#tab { background-color: #dad7d4; }
#active-tab, #summary { background-color: #ffffff; }
#current, #flat { padding: 12px; border-color: #f4f3f2; background-color: #f4f3f2; }
#current { background-color: #d94b16; border-color: #d94b16; }
#current label, #current #small { color: #ffffff; }
#option, #picked { padding: 14px 17px; background-color: #ffffff; border: 1px solid #dedbd9; border-radius: 11px; }
#picked { padding: 13px 16px; background-color: #fff4ee; border: 2px solid #d94b16; }
#device label, #device { border-radius: 6px; color: #686469; background-color: #eeecea; }
#alert label, #alert { border-radius: 9px; color: #923e25; background-color: #fff0eb; font-weight: bold; }
#alert label, #device label { background-color: transparent; }
#night #alert label { color: #ffacb6; }
#night #device label { color: #b7c0c9; }
#current, #flat, #save, #danger, #normal { border-radius: 9px; }

#active-tab { outline-color: #d94b16; }
#night #tab { background-color: #090b0d; border-color: #30383e; }
#night #active-tab, #night #summary { background-color: #121619; border-color: #30383e; }
#night #active-tab { outline-color: #34d399; }
#night #active-tab label { color: #a2f7d6; }
#save label, #danger label { font-weight: 600; }

#normal { border-color: #c8c6c4; }

#save, #danger { padding: 10px 17px; }
#night #option { background-color: #161a1d; border-color: #39434b; }
#night #picked, #night #current {
    background-color: #10362e; border-color: #34d399; color: #a2f7d6;
}
#night #current label, #night #current #small { color: #a2f7d6; }
#night #small, #night #eyebrow { color: #b7c0c9; }
#night #device { background-color: #1d2226; }
#night #alert { background-color: #431d29; }

"#;
const WIDTH: i32 = 1120;
const PERCENT: f64 = 100.0;
// Allow room for the permission grid, group members and the Save/Unlock row.
const HEIGHT: i32 = 820;
const WINDOW_FRAME_ALLOWANCE: i32 = 60;
const ALERT_HEIGHT: i32 = 50;
const SUMMARY_CONTENT_HEIGHT: i32 = 58;
const LANGUAGE_WIDTH: i32 = 300;
const LANGUAGE_HEIGHT: i32 = 320;
const DIALOG_WIDTH: i32 = 600;
const REPAIR_HEIGHT: i32 = 245;
const DIALOG_HEIGHT: i32 = 400;
const SIDEBAR: i32 = 260;
const GAP: i16 = 11;
const TOOL_SPACING: u32 = 6;
const HEADER_INSET: u16 = 14;
const CONTENT_INSET: i16 = 34;
const DETAIL_GAP: i16 = 18;
const TIGHT: i16 = 4;
const LABEL_COLUMNS: i32 = 34;
const MARGIN: u16 = 16;
const FIELD_WIDTH: i32 = 250;
const AUTO_SIZE: i32 = -1;
const TEXT_COLUMNS: i32 = 72;
const LEVELS: [&str; 4] = ["No access", "Read only", "Read & write", "Full control"];
const FILTERS: [(Option<Kind>, &str); 4] =
    [(None, "All"), (Some(Kind::Ssd), "SSD"), (Some(Kind::Hdd), "HDD"), (Some(Kind::Portable), "Portable")];

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Page {
    Drives,
    Users,
    Repair,
    Format,
}

#[derive(Clone)]
pub enum Event {
    Refresh,
    Page(Page),
    ChooseLanguage,
    Language(Language),
    Filter(Option<Kind>),
    Drive(String),
    User(u32),
    Lock,
    Close,
    Dismiss,
    Discard,
    Theme,
    Exit,
    Unlocked(Option<String>),
    Mode(Mode),
    Owner(Option<u32>),
    Group(Option<u32>),
    Preset(&'static str),
    Rwx(Class, usize, bool),
    Level(String, u32, Level),
    Save,
    Retry,
    Rename,
    Select(&'static str),
    Keep,
    Repair(&'static str),
    Format(String),
    Confirm(Value),
    Progress(Value),
    Finished(String, std::result::Result<Value, String>),
}

// The two native scroll viewports stay mounted across page changes.
struct Layout {
    header: WidgetBox,
    panes: WidgetBox,
    tabs: [(Page, &'static str, Button); 4],
    sidebar: WidgetBox,
    summary: WidgetBox,
    body: WidgetBox,
    footer: WidgetBox,
}

impl Layout {
    fn new(window: &Window, status: &Label, progress: &hex_toolkit::ProgressBar, send: &EventSender) -> Result<Self> {
        let slot = || WidgetBox::new(BoxOrientation::Vertical, 0);
        let root = slot();
        let header = slot();
        add(&root, header.clone(), false)?;
        let panes = WidgetBox::new(BoxOrientation::Horizontal, 0);
        let sidebar = slot();
        let left = ScrolledWindow::new()?;
        left.widget().set_name(Some("sidebar"))?;
        left.set_min_content_width(SIDEBAR)?;
        left.set_child(Some(OwnedWidget::new(sidebar.clone())))?;
        add(&panes, left, false)?;
        let detail = slot();
        let heading = slot();
        heading.widget().set_margin_start(CONTENT_INSET)?;
        heading.widget().set_margin_end(CONTENT_INSET)?;
        heading.widget().set_margin_top(DETAIL_GAP)?;
        let bar = WidgetBox::new(BoxOrientation::Horizontal, 0);
        bar.set_homogeneous(true)?;
        let tabs = [
            (Page::Drives, "Drives"), (Page::Users, "Users"),
            (Page::Repair, "Repair"), (Page::Format, "Format"),
        ].map(|(page, text)| (page, text, Button::new("")));
        for (page, _, button) in &tabs {
            let page = *page;
            let corners = match page {
                Page::Drives => Corners::TopLeft,
                Page::Format => Corners::TopRight,
                _ => Corners::None,
            };
            rounded::tab(button, corners)?;
            let send = send.clone();
            button.connect_clicked(move |_| send.send(Event::Page(page)))?;
            add(&bar, button.clone(), true)?;
        }
        add(&heading, bar, false)?;
        let summary = slot();
        add(&heading, summary.clone(), false)?;
        add(&detail, heading, false)?;
        let body = slot();
        let right = ScrolledWindow::new()?;
        right.set_child(Some(OwnedWidget::new(body.clone())))?;
        add(&detail, right, true)?;
        add(&panes, detail, true)?;
        add(&root, panes.clone(), true)?;
        progress.widget().set_no_show_all(true)?;
        progress.set_show_text(false)?;
        add(&root, progress.clone(), false)?;
        let footer = column();
        add(&footer, status.clone(), false)?;
        add(&root, footer.clone(), false)?;
        window.set_child(Some(&OwnedWidget::new(root)))?;
        Ok(Self { header, panes, tabs, sidebar, summary, body, footer })
    }

    fn select_tab(&self, selected: Page) -> Result {
        for (page, _, button) in &self.tabs {
            let name = if *page == selected { "active-tab" } else { "tab" };
            if button.widget().name().as_deref() != Some(name) {
                button.widget().set_name(Some(name))?;
            }
        }
        Ok(())
    }

    fn clear_controls(&self, rebuild_header: bool) -> Result {
        let header = rebuild_header.then_some(&self.header);
        for slot in header.into_iter().chain([&self.sidebar, &self.summary, &self.body]) {
            for child in slot.snapshot().children {
                slot.remove(child.id)?;
            }
        }
        Ok(())
    }
}

// Retain only the controls that depend on a permissions edit. The native
// combo keeps its focus and selection when related labels or checks change.
#[derive(Default)]
struct EditControls {
    edited: bool,
    syncing: Rc<Cell<bool>>,
    save: Option<Button>,
    drive_name: Option<Label>,
    members: Option<Label>,
    preset: Option<ComboBoxText>,
    checks: Vec<CheckButton>,
    levels: Vec<(String, u32, ComboBoxText, Label)>,
}

fn save_caption(count: usize) -> String {
    if count == 0 {
        tr("Save")
    } else {
        trf("Save ({count})", &[("count", &count.to_string())])
    }
}

// Keep each visited page in its original containers until the model changes.
// Hidden pages stay out of layout, focus traversal and recursive show_all.
struct PageView {
    page: Page,
    sidebar: WidgetBox,
    summary: WidgetBox,
    body: WidgetBox,
    controls: EditControls,
}

impl PageView {
    fn set_visible(&self, visible: bool) -> Result {
        for section in [&self.sidebar, &self.summary, &self.body] {
            section.widget().set_no_show_all(!visible)?;
            section.widget().set_visible(visible)?;
        }
        Ok(())
    }
}

pub struct Panel {
    pages: Vec<PageView>,
    controls: RefCell<EditControls>,
    menu_style: CssProvider,
    layout: Layout,
    pub window: Window,
    pub status: Label,
    progress: hex_toolkit::ProgressBar,
    send: EventSender,
    model: Model,
    session: Arc<RootSession>,
    page: Page,
    repair: &'static str,
    filter: Option<Kind>,
    selected: String,
    person: Option<u32>,
    dialog: Option<Window>,
    busy: bool,
    unlocked: bool,
    dark: bool,
    icons: icons::Icons,
    header_state: Option<(Language, bool)>,
    header_icons: Vec<(Image, Image)>,
    theme_button: Button,
    theme_icons: RefCell<Vec<(Image, Image)>>,
}

fn row() -> WidgetBox {
    WidgetBox::new(BoxOrientation::Horizontal, GAP)
}

fn column() -> WidgetBox {
    WidgetBox::new(BoxOrientation::Vertical, GAP)
}

fn add(parent: &WidgetBox, child: impl WidgetObject, expand: bool) -> Result {
    let child = OwnedWidget::new(child);
    child.widget_state().show()?;
    parent.pack_start(child, expand, true, 0)?;
    Ok(())
}

fn card(parent: &WidgetBox) -> Result<WidgetBox> {
    let box_ = column();
    box_.set_border_width(MARGIN)?;
    box_.widget().set_name(Some("card"))?;
    add(parent, box_.clone(), false)?;
    Ok(box_)
}

fn label(parent: &WidgetBox, value: &str, style: &str) -> Result {
    text_label(parent, value, style).map(drop)
}

fn text_label(parent: &WidgetBox, value: &str, style: &str) -> Result<Label> {
    let text = Label::new(value);
    text.set_xalign(0.0)?;
    if matches!(style, "note" | "alert" | "heading" | "title") {
        text.set_line_wrap(true)?;
        text.set_max_width_chars(TEXT_COLUMNS)?;
    }
    if style == "alert" {
        text.widget().set_size_request(AUTO_SIZE, ALERT_HEIGHT)?;
    }
    if matches!(style, "device" | "alert") {
        let wrap = column();
        wrap.widget().set_name(Some(style))?;
        rounded::badge(&wrap, &text)?;
        add(&wrap, text.clone(), true)?;
        add(parent, wrap, false)?;
        return Ok(text);
    }
    text.widget().set_name(Some(style))?;
    add(parent, text.clone(), false)?;
    Ok(text)
}

fn action_bar(parent: &WidgetBox, hint: &str) -> Result<WidgetBox> {
    let line = row();
    line.set_border_width(GAP as u16)?;
    let note = Label::new(hint);
    note.set_xalign(0.)?;
    note.set_line_wrap(true)?;
    note.widget().set_name(Some("note"))?;
    add(&line, note, true)?;
    add(parent, line.clone(), false)?;
    Ok(line)
}

fn title(drive: &Drive) -> String {
    if drive.label.is_empty() {
        trf("{size} volume", &[("size", &core::human_size(drive.size))])
    } else {
        drive.label.clone()
    }
}

fn description(drive: &Drive) -> String {
    let kind = match drive.kind {
        Kind::Hdd => "Hard disk",
        Kind::Ssd => "SSD",
        Kind::Portable => "Portable drive",
    };
    [drive.model.clone(), tr(kind), core::human_size(drive.size)]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" · ")
}

fn display_name(user: &User) -> String {
    // SAFETY: getuid has no preconditions.
    if user.uid == unsafe { libc::getuid() } {
        trf("{name} (you)", &[("name", &user.real_name)])
    } else {
        user.real_name.clone()
    }
}

fn outcome(result: &Value) -> String {
    let message = tr(result["message"].as_str().unwrap_or_default());
    let detail = result["detail"].as_str().unwrap_or_default();
    format!("{message} {detail}").trim().to_owned()
}

impl Panel {
    pub fn new(runtime: &ApplicationRuntime, send: EventSender) -> Result<Self> {
        let window = Window::with_environment(&runtime.window_environment())?;
        window.widget().set_font_map(Some(&crate::typography::panel_fonts()?))?;
        let height = window
            .get_screen()
            .and_then(|screen| screen.get_monitor(screen.get_primary_monitor().unwrap_or_default()))
            .map(|monitor| {
                // Without a window manager the work area can still be in physical pixels.
                let output = monitor.snapshot();
                let height = output.scale.physical_to_logical(i64::from(output.native_bounds.height()));
                let usable = height.min(output.workarea.height).floor() as i32;
                (usable - WINDOW_FRAME_ALLOWANCE).clamp(1, HEIGHT)
            })
            .unwrap_or(HEIGHT);
        window.set_default_size(WIDTH, height)?;
        let dark =
            std::fs::read_to_string(i18n::config_path().with_file_name("theme")).is_ok_and(|v| v.trim() == "dark");
        let menu_style = CssProvider::new();
        menu_style.load_from_data(menu_css(dark), STYLE_PRIORITY)?;
        let status = Label::new("");
        status.set_line_wrap(true)?;
        status.set_max_width_chars(TEXT_COLUMNS)?;
        let progress = hex_toolkit::ProgressBar::new();
        Ok(Self {
            layout: Layout::new(&window, &status, &progress, &send)?,
            pages: Vec::new(),
            controls: RefCell::default(),
            window,
            send,
            model: Model::default(),
            status,
            progress,
            session: Arc::default(),
            page: Page::Repair,
            repair: "quick",
            filter: None,
            selected: String::new(),
            person: None,
            busy: false,
            unlocked: false,
            icons: icons::Icons::default(),
            header_state: None,
            header_icons: Vec::new(),
            theme_button: Button::new(""),
            theme_icons: RefCell::default(),
            dark,
            menu_style,
            dialog: None,
        })
    }

    fn button(&self, parent: &WidgetBox, caption: &str, style: &str, enabled: bool, event: Event) -> Result {
        self.action(parent, Button::new(caption), style, enabled, event)
    }

    fn choice(
        &self,
        parent: &WidgetBox,
        caption: &str,
        choices: Vec<(String, bool, Event)>,
        enabled: bool,
    ) -> Result<(ComboBoxText, Label)> {
        let field = row();
        let combo = ComboBoxText::new()?;
        let name = Label::new(caption);
        if !caption.is_empty() {
            name.set_xalign(0.)?;
            add(&field, name.clone(), true)?;
            combo.widget().set_size_request(FIELD_WIDTH, AUTO_SIZE)?;
            combo.widget().get_accessible()?.set_name(Some(caption));
        }
        // Populate the text and ID columns before connecting the model. Appending
        // to a live combo rebuilds its entire menu for every row.
        const TEXT: usize = 0;
        const APPEND: i32 = -1;
        let rows = ColumnListStore::new(&[ColumnType::String, ColumnType::String])?;
        for (text, _, _) in &choices {
            rows.insert_with_values(APPEND, &[(TEXT, ColumnValue::String(Some(text.clone())))])?;
        }
        let control = combo.combo_box();
        control.set_model(Some(rows.model().clone())).map_err(ComboTextError::from)?;
        combo.set_active(choices.iter().position(|(_, selected, _)| *selected))?;
        let menu = control.popup_menu().map_err(ComboTextError::from)?;
        menu.widget().get_style_context()?.add_css_provider(&self.menu_style, STYLE_PRIORITY);
        for item in menu.shell().items() {
            item.widget().get_style_context()?.add_css_provider(&self.menu_style, STYLE_PRIORITY);
        }
        let send = self.send.clone();
        control.button().widget().set_name(Some("normal"))?;
        combo.widget().set_sensitive(enabled)?;
        let syncing = self.controls.borrow().syncing.clone();
        combo.connect_changed(move |combo| {
            if syncing.get() {
                return;
            }
            if let Some((_, _, event)) = combo.get_active().ok().flatten().and_then(|i| choices.get(i)) {
                send.send(event.clone());
            }
        });
        add(&field, combo.clone(), false)?;
        add(parent, field, false)?;
        Ok((combo, name))
    }

    fn reload(&mut self) -> Result {
        if let Err(error) = self.model.load() {
            self.model.drives.clear();
            self.status.set_text(trf("Could not list drives: {error}", &[("error", &error)]))?;
        } else if !self.model.errors.is_empty() {
            self.status.set_text(self.model.errors.join("\n"))?;
        }
        if self.person.and_then(|id| self.model.user(id)).is_none() {
            self.person = self.model.users.first().map(|user| user.uid);
        }
        self.select_visible();
        Ok(())
    }

    fn select_visible(&mut self) {
        let mut drives = self.model.drives.iter().filter(|drive| self.filter.is_none_or(|kind| kind == drive.kind));
        if !drives.clone().any(|drive| drive.uuid == self.selected) {
            self.selected = drives.next().map(|drive| drive.uuid.clone()).unwrap_or_default();
        }
    }

    // Both raster sizes stay fixed. Only the visible glyph changes with the palette.
    fn themed_icon(&self, accent: bool, render: impl Fn(&str, bool) -> Result<Image>) -> Result<WidgetBox> {
        let (day, night) = if accent { ("#d94b16", "#34d399") } else { ("#67615e", "#c7cdd3") };
        let light = render(day, false)?;
        let dark = render(night, true)?;
        let pair = WidgetBox::new(BoxOrientation::Horizontal, 0);
        for (image, visible) in [(&light, !self.dark), (&dark, self.dark)] {
            image.widget().set_no_show_all(true)?;
            image.widget().set_visible(visible)?;
            pair.pack_start(OwnedWidget::new(image.clone()), false, true, 0)?;
        }
        self.theme_icons.borrow_mut().push((light, dark));
        Ok(pair)
    }

    fn glyph(&self, path: &str, size: u32, accent: bool) -> Result<WidgetBox> {
        self.themed_icon(accent, |color, _| self.icons.icon(path, color, size))
    }

    fn theme_caption(&self) -> Result {
        let caption = tr(if self.dark { "Light" } else { "Dark" });
        self.theme_button.set_label(&caption)?;
        self.theme_button.widget().set_tooltip_text(Some(&caption))?;
        self.theme_button.widget().get_accessible()?.set_name(Some(&caption));
        Ok(())
    }

    fn apply_theme(&self) -> Result {
        self.menu_style.load_from_data(menu_css(self.dark), STYLE_PRIORITY)?;
        // Keep the native scroll windows, focus, input and scroll position alive.
        self.window.widget().set_name(Some(if self.dark { "night" } else { "day" }))?;
        for (light, dark) in self.header_icons.iter().chain(self.theme_icons.borrow().iter()) {
            light.widget().set_visible(!self.dark)?;
            dark.widget().set_visible(self.dark)?;
        }
        self.theme_caption()?;
        for view in &self.pages {
            for section in [&view.sidebar, &view.summary, &view.body] {
                section.widget().queue_draw()?;
            }
        }
        self.window.widget().queue_draw()?;
        Ok(())
    }

    fn action(&self, parent: &WidgetBox, button: Button, style: &str, enabled: bool, event: Event) -> Result {
        button.widget().set_name(Some(style))?;
        button.widget().set_sensitive(enabled)?;
        let send = self.send.clone();
        button.connect_clicked(move |_| {
            send.send(event.clone());
        })?;
        add(parent, button, false)
    }

    fn rich_button(&self, parent: &WidgetBox, body: WidgetBox, style: &str, caption: &str, event: Event) -> Result {
        let button = Button::new("");
        button.widget().get_accessible()?.set_name(Some(caption));
        button.set_xalign(0.)?;
        body.widget().show_all()?;
        button.set_child(Some(&OwnedWidget::new(body)))?;
        self.action(parent, button, style, true, event)
    }

    fn header(&mut self) -> Result {
        let bar = row();
        bar.widget().set_name(Some("header"))?;
        bar.set_border_width(HEADER_INSET)?;

        add(&bar, self.glyph(icons::DISK, icons::LOGO, true)?, false)?;
        let brand = Label::new("Slate NTFS");
        brand.widget().set_name(Some("heading"))?;
        brand.set_xalign(0.)?;
        add(&bar, brand, true)?;
        let controls = row();
        let current = i18n::current();
        let caption = format!("{} · {}", tr("Language"), current.native_name());
        let language = Button::new("");
        language.widget().set_tooltip_text(Some(&caption))?;
        language.widget().get_accessible()?.set_name(Some(&caption));
        language.set_image(Some(&icons::flag(current)?))?;
        language.set_always_show_image(true)?;
        self.action(&controls, language, "normal", true, Event::ChooseLanguage)?;
        let theme = Button::new("");
        self.theme_button = theme.clone();
        self.theme_caption()?;
        let symbol = self.themed_icon(false, |color, dark| {
            self.icons.icon(if dark { icons::SUN } else { icons::MOON }, color, icons::SMALL)
        })?;
        theme.set_image_widget(Some(&OwnedWidget::new(symbol)))?;
        theme.set_image_spacing(TOOL_SPACING)?;
        theme.set_always_show_image(true)?;
        self.action(&controls, theme, "normal", true, Event::Theme)?;
        let lock = Button::new(tr(if self.unlocked { "Unlocked" } else { "Locked" }));
        let symbol = self.glyph(if self.unlocked { icons::OPEN } else { icons::LOCKED }, icons::SMALL, false)?;
        lock.set_image_widget(Some(&OwnedWidget::new(symbol)))?;
        lock.set_image_spacing(TOOL_SPACING)?;
        lock.set_always_show_image(true)?;
        self.action(&controls, lock, "normal", true, Event::Lock)?;
        controls.widget().show()?;
        bar.pack_end(OwnedWidget::new(controls), false, true, 0)?;
        add(&self.layout.header, bar, false)
    }

    fn detail_header(&self) -> Result<(WidgetBox, WidgetBox)> {
        let frame = column();
        frame.widget().set_name(Some("summary"))?;
        // Keep the viewport stationary across all tabs.
        let summary_height = SUMMARY_CONTENT_HEIGHT + 2 * i32::from(MARGIN);
        frame.widget().set_size_request(AUTO_SIZE, summary_height)?;
        rounded::summary(&frame)?;
        let summary = row();
        summary.set_border_width(MARGIN)?;
        add(&frame, summary.clone(), false)?;
        add(&self.layout.summary, frame.clone(), false)?;
        Ok((frame, summary))
    }

    fn sidebar(&self) -> Result<WidgetBox> {
        let list = column();
        list.set_border_width(HEADER_INSET)?;
        let heading = row();
        let text = Label::new(tr(if self.page == Page::Users { "Users" } else { "NTFS volumes" }).to_uppercase());
        text.set_xalign(0.)?;
        text.widget().set_name(Some("eyebrow"))?;
        add(&heading, text, true)?;
        let refresh = Button::new("");
        refresh.widget().set_tooltip_text(Some(&tr("Refresh")))?;
        refresh.widget().get_accessible()?.set_name(Some(&tr("Refresh")));
        refresh.set_image_widget(Some(&OwnedWidget::new(self.glyph(icons::REFRESH, icons::SMALL, false)?)))?;
        refresh.set_always_show_image(true)?;
        self.action(&heading, refresh, "flat", true, Event::Refresh)?;
        add(&list, heading, false)?;
        if self.page == Page::Users {
            for user in &self.model.users {
                self.button(
                    &list,
                    &display_name(user),
                    if Some(user.uid) == self.person { "current" } else { "flat" },
                    true,
                    Event::User(user.uid),
                )?;
            }
        } else {
            for drive in &self.model.drives {
                if self.filter.is_some_and(|kind| kind != drive.kind) {
                    continue;
                }
                let active = drive.uuid == self.selected;
                let line = row();
                add(&line, self.icons.drive(drive.kind, icons::LOGO)?, false)?;
                let stack = WidgetBox::new(BoxOrientation::Vertical, TIGHT);
                let marker = if self.model.is_changed(&drive.uuid) { " •" } else { "" };
                let name = text_label(&stack, &format!("{}{marker}", title(drive)), "heading")?;
                if active {
                    self.controls.borrow_mut().drive_name = Some(name);
                }
                label(&stack, &format!("{} · {}", core::human_size(drive.size), drive.device), "small")?;
                add(&line, stack, true)?;
                self.rich_button(
                    &list,
                    line,
                    if active { "current" } else { "flat" },
                    &title(drive),
                    Event::Drive(drive.uuid.clone()),
                )?;
            }
            if self.page == Page::Drives {
                let filters = FILTERS
                    .into_iter()
                    .map(|(filter, name)| (tr(name), self.filter == filter, Event::Filter(filter)))
                    .collect();
                self.choice(&list, "", filters, true)?;
            }
        }
        add(&self.layout.sidebar, list.clone(), false)?;
        Ok(list)
    }

    fn hero(&self, header: &WidgetBox, drive: &Drive) -> Result {
        add(header, self.icons.drive(drive.kind, icons::HERO)?, false)?;
        let info = WidgetBox::new(BoxOrientation::Vertical, TIGHT);
        let names = row();
        label(&names, &title(drive), "title")?;
        label(&names, &format!("  {}  ", drive.device), "device")?;
        add(&info, names, false)?;
        label(&info, &format!("{} · NTFS", description(drive)), "note")?;
        add(header, info, true)?;
        if self.page == Page::Drives {
            self.button(header, &tr("Rename"), "normal", self.unlocked, Event::Rename)?;
        }
        let mounted = !drive.mountpoints.is_empty();
        let status = tr(if !mounted {
            "Unmounted"
        } else if self.model.drive_read_only(&drive.uuid) {
            "Read only"
        } else {
            "Mounted"
        });
        let light = self.icons.mount_light(mounted)?;
        light.widget().set_tooltip_text(Some(&status))?;
        light.widget().get_accessible()?.set_name(Some(&status));
        add(header, light, false)
    }

    fn simple(&self, parent: &WidgetBox, uuid: &str) -> Result {
        let policy = self.model.policy(uuid, false);
        let section = card(parent)?;
        let mut owners = vec![(tr("Whoever opens the drive"), policy.owner.is_none(), Event::Owner(None))];
        for user in &self.model.users {
            owners.push((display_name(user), policy.owner == Some(user.uid), Event::Owner(Some(user.uid))));
        }
        self.choice(&section, &tr("Owner"), owners, self.unlocked)?;
        let mut groups = vec![(tr("The owner’s own group"), policy.group.is_none(), Event::Group(None))];
        for group in &self.model.groups {
            groups.push((group.name.clone(), policy.group == Some(group.gid), Event::Group(Some(group.gid))));
        }
        self.choice(&section, &tr("Group"), groups, self.unlocked)?;
        let members = text_label(&section, "", "note")?;
        members.widget().set_no_show_all(true)?;
        self.update_members(&members, uuid)?;
        self.controls.borrow_mut().members = Some(members);
        let mut presets = core::PRESETS
            .into_iter()
            .map(|(key, name, file, dir)| {
                (tr(name), (file, dir) == (policy.file_mode, policy.dir_mode), Event::Preset(key))
            })
            .collect::<Vec<_>>();
        presets.push((tr("Custom"), !presets.iter().any(|p| p.1), Event::Preset("custom")));
        let (preset, _) = self.choice(&section, &tr("Quick setup"), presets, self.unlocked)?;
        self.controls.borrow_mut().preset = Some(preset);

        let modes = core::rwx_from_modes(policy.file_mode, policy.dir_mode);
        let permissions = card(parent)?;
        for ((class, name), bits) in Class::ALL.into_iter().zip(["Owner", "Group", "Everyone else"]).zip(modes) {
            let line = row();
            line.set_homogeneous(true)?;
            label(&line, &tr(name), "heading")?;
            for (index, right) in ["Read", "Write", "Execute"].into_iter().enumerate() {
                let check = CheckButton::new(tr(right));
                check.set_active(bits[index])?;
                check.widget().set_sensitive(self.unlocked)?;
                let send = self.send.clone();
                let syncing = self.controls.borrow().syncing.clone();
                check.connect_toggled(move |change| {
                    if syncing.get() {
                        return;
                    }
                    send.send(Event::Rwx(class, index, change.current));
                })?;
                self.controls.borrow_mut().checks.push(check.clone());
                add(&line, check, true)?;
            }
            add(&permissions, line, false)?;
        }
        Ok(())
    }

    fn level(&self, parent: &WidgetBox, caption: &str, uuid: &str, uid: u32) -> Result {
        let active = self.model.strict_level(uuid, uid, false);
        let levels = Level::ALL
            .into_iter()
            .zip(LEVELS)
            .map(|(level, name)| (tr(name), level == active, Event::Level(uuid.into(), uid, level)))
            .collect();
        let (combo, label) = self.choice(parent, caption, levels, self.unlocked)?;
        self.controls.borrow_mut().levels.push((uuid.into(), uid, combo, label));
        Ok(())
    }

    fn update_members(&self, members: &Label, uuid: &str) -> Result {
        let names = self
            .model
            .group(uuid, false)
            .and_then(|id| self.model.group_info(id))
            .into_iter()
            .flat_map(|group| &group.members)
            .map(|name| self.model.user_by_name(name).map(display_name).unwrap_or_else(|| name.clone()))
            .collect::<Vec<_>>();
        if !names.is_empty() {
            members.set_text(trf("Members: {names}", &[("names", &names.join(", "))]))?;
        }
        members.widget().set_visible(!names.is_empty())?;
        Ok(())
    }

    fn update_edit(&self, uuid: &str, membership: bool) -> Result {
        let Some(drive) = self.model.drive(uuid) else { return Ok(()) };
        let mut controls = self.controls.borrow_mut();
        controls.edited = true;
        if let Some(button) = &controls.save {
            let count = self.model.change_count();
            let caption = save_caption(count);
            if button.label() != caption {
                button.set_label(caption)?;
            }
            button.widget().set_sensitive(count > 0)?;
        }
        if let Some(label) = &controls.drive_name {
            let marker = if self.model.is_changed(uuid) { " •" } else { "" };
            let text = format!("{}{marker}", title(drive));
            if label.text() != text {
                label.set_text(text)?;
            }
        }
        if membership {
            if let Some(label) = &controls.members {
                self.update_members(label, uuid)?;
            }
            return Ok(());
        }
        controls.syncing.set(true);
        let result = self.sync_permissions(&controls, drive);
        controls.syncing.set(false);
        result
    }

    fn sync_permissions(&self, controls: &EditControls, drive: &Drive) -> Result {
        let uuid = &drive.uuid;
        if let Some(preset) = &controls.preset {
            let policy = self.model.policy(uuid, false);
            let index = core::PRESETS
                .iter()
                .position(|&(_, _, file, dir)| (file, dir) == (policy.file_mode, policy.dir_mode))
                .unwrap_or(core::PRESETS.len());
            if preset.active() != Some(index) {
                preset.set_active(Some(index))?;
            }
            let modes = core::rwx_from_modes(policy.file_mode, policy.dir_mode);
            for (check, value) in controls.checks.iter().zip(modes.into_iter().flatten()) {
                if check.is_active() != value {
                    check.set_active(value)?;
                }
            }
        }
        for (id, uid, combo, label) in &controls.levels {
            if id != uuid {
                continue;
            }
            let level = self.model.strict_level(uuid, *uid, false);
            let index = Level::ALL.iter().position(|&l| l == level);
            if combo.active() != index {
                combo.set_active(index)?;
            }
            if self.page == Page::Users {
                let marker = if self.model.user_changed(uuid, *uid) { " •" } else { "" };
                let text = format!("{} · {}{marker}", title(drive), drive.device);
                if label.text() != text {
                    label.set_text(text)?;
                }
            }
        }
        Ok(())
    }

    fn drives(&self, parent: &WidgetBox, drive: &Drive) -> Result {
        let uuid = &drive.uuid;
        if self.model.drive_read_only(uuid) {
            label(parent, &tr("Drive is open read-only"), "warning")?;
            self.button(parent, &tr("Try write access again"), "normal", self.unlocked, Event::Retry)?;
        }
        label(parent, &tr("How access is decided"), "heading")?;
        let mode = self.model.policy(uuid, false).mode;
        let modes = row();
        modes.set_homogeneous(true)?;
        for (name, choice) in [("Simple", Mode::Desktop), ("Strict", Mode::Windows)] {
            self.button(
                &modes,
                &tr(name),
                if choice == mode { "selected" } else { "normal" },
                self.unlocked,
                Event::Mode(choice),
            )?;
        }
        add(parent, modes, false)?;
        if mode == Mode::Desktop {
            label(parent,&tr("Mounting permissions: pick an owner, a group and what everyone may do. The drive’s Windows permissions are kept, not used."),"note")?;
            self.simple(parent, uuid)?;
        } else {
            label(parent,&tr("Use the permissions Windows stored on the drive, with a level for each person. For drives shared with Windows users."),"note")?;
            let people = card(parent)?;
            for user in &self.model.users {
                self.level(&people, &display_name(user), uuid, user.uid)?;
            }
        }
        Ok(())
    }

    fn users(&self, summary: &WidgetBox, parent: &WidgetBox) -> Result {
        let Some(user) = self.person.and_then(|uid| self.model.user(uid)) else {
            return label(summary, &tr("No user accounts"), "heading");
        };
        add(summary, self.glyph(icons::USER, icons::HERO, false)?, false)?;
        label(summary, &display_name(user), "title")?;
        let groups = self
            .model
            .groups
            .iter()
            .filter(|group| self.model.in_group(user.uid, Some(group.gid)))
            .map(|g| g.name.as_str())
            .collect::<Vec<_>>();
        label(parent, &trf("Groups: {groups}", &[("groups", &groups.join(", "))]), "note")?;
        label(parent, &tr("Drives this person can use"), "heading")?;
        for drive in &self.model.drives {
            let uuid = &drive.uuid;
            let section = card(parent)?;
            let mut text = format!("{} · {}", title(drive), drive.device);
            if self.model.user_changed(uuid, user.uid) {
                text.push_str(" •");
            }
            if self.model.policy(uuid, false).mode == Mode::Windows {
                self.level(&section, &text, uuid, user.uid)?;
            } else {
                label(&section, &text, "heading")?;
                let (level, why) = self.model.access(uuid, user.uid, false);
                let name = Level::ALL
                    .into_iter()
                    .zip(LEVELS)
                    .find(|(value, _)| *value == level)
                    .map(|(_, name)| name)
                    .unwrap_or_default();
                label(&section, &format!("{} · {}", tr(name), trf("Simple: {why}", &[("why", &why)])), "note")?;
                self.button(&section, &tr("Mounting permissions"), "normal", true, Event::Drive(uuid.clone()))?;
            }
        }
        Ok(())
    }

    fn option(&self, parent: &WidgetBox, icon: &str, name: &str, hint: &str, active: bool, event: Event) -> Result {
        let body = WidgetBox::new(BoxOrientation::Horizontal, MARGIN as i16);
        let radio = self.themed_icon(active, |color, _| self.icons.radio(active, color))?;
        add(&body, radio, false)?;
        add(&body, self.glyph(icon, icons::OPTION, active)?, false)?;
        let info = WidgetBox::new(BoxOrientation::Vertical, TIGHT);
        let caption = tr(name);
        label(&info, &caption, "heading")?;
        label(&info, &tr(hint), "note")?;
        add(&body, info, true)?;
        self.rich_button(parent, body, if active { "picked" } else { "option" }, &caption, event)
    }

    fn repairs(&self, parent: &WidgetBox, drive: &Drive) -> Result {
        label(parent, &tr("Repair filesystem"), "section")?;
        label(parent, &tr("Choose how to handle filesystem errors on this volume."), "note")?;
        for (mode, icon, name, hint) in [
            (
                "quick",
                icons::BOLT,
                "Quick repair",
                "Replay the journal and fix recorded issues. Skip the full file scan.",
            ),
            ("full", icons::FIX, "Full repair", "Scan the entire filesystem and repair supported errors."),
            ("check", icons::CHECK, "Check only", "Inspect the filesystem and report problems without making changes."),
        ] {
            self.option(parent, icon, name, hint, mode == self.repair, Event::Select(mode))?;
        }
        let (caption, hint, enabled) = match self.repair {
            "check" if !drive.mountpoints.is_empty() => ("Start check", "Unmount the volume first.", false),
            "check" => ("Start check", "Read-only scan.", true),
            "full" => ("Start full repair…", "This can take a while.", true),
            _ => ("Start quick repair…", "", true),
        };
        let footer = action_bar(parent, &tr(hint))?;
        if !self.unlocked {
            return self.button(&footer, &tr("Unlock"), "save", true, Event::Lock);
        }
        self.button(&footer, &tr(caption), "save", enabled, Event::Repair(self.repair))
    }

    fn format(&self, parent: &WidgetBox, drive: &Drive) -> Result {
        label(parent, &tr("Format partition"), "section")?;
        let warning = trf(
            "All files on {device} will be lost. Back up anything you want to keep first.",
            &[("device", &drive.device)],
        );
        label(parent, &format!("   {warning}"), "alert")?;
        let field = action_bar(parent, &tr("New volume label"))?;
        let input = Entry::new(&drive.label)?;
        input.set_max_length(MAX_LABEL_CHARS as i32)?;
        input.set_width_chars(LABEL_COLUMNS);
        input.widget().set_sensitive(self.unlocked)?;
        input.widget().get_accessible()?.set_name(Some(&tr("New volume label")));
        add(&field, input.clone(), false)?;
        self.option(
            parent,
            icons::BOLT,
            "Quick format",
            "Create a new NTFS filesystem without overwriting all data.",
            true,
            Event::Keep,
        )?;
        let ready = drive.mountpoints.is_empty();
        let hint = if ready { "Confirmation required" } else { "Unmount this volume and refresh before formatting." };
        let footer = action_bar(parent, &tr(hint))?;
        if !self.unlocked {
            return self.button(&footer, &tr("Unlock"), "save", true, Event::Lock);
        }
        let review = Button::new(tr("Review format…"));
        review.widget().set_sensitive(ready)?;
        review.widget().set_name(Some("danger"))?;
        let send = self.send.clone();
        review.connect_clicked(move |_| {
            send.send(Event::Format(input.get_text().unwrap_or_default()));
        })?;
        add(&footer, review, false)
    }
    fn switch_page(&mut self, page: Page) -> Result {
        let previous = std::mem::replace(&mut self.page, page);
        if self.filter.take().is_some() {
            self.select_visible();
            return self.render();
        }
        // Edits can affect both user and drive labels. Invalidate once,
        // even if an unsaved edit persists across further navigation.
        if self.controls.get_mut().edited {
            return self.render();
        }
        self.layout.select_tab(page)?;
        if let Some(view) = self.pages.iter_mut().find(|view| view.page == previous) {
            view.set_visible(false)?;
            view.controls = self.controls.take();
        }
        if let Some(view) = self.pages.iter_mut().find(|view| view.page == page) {
            *self.controls.get_mut() = std::mem::take(&mut view.controls);
            return view.set_visible(true);
        }
        self.build_page()
    }

    fn render(&mut self) -> Result {
        self.pages.clear();
        self.window.set_title(Some(&tr("NTFS Permissions Manager")))?;
        self.window.widget().set_name(Some(if self.dark { "night" } else { "day" }))?;
        self.theme_icons.get_mut().clear();
        *self.controls.get_mut() = EditControls::default();
        let state = (i18n::current(), self.unlocked);
        let rebuild_header = self.header_state != Some(state);
        self.layout.clear_controls(rebuild_header)?;
        self.layout.select_tab(self.page)?;
        if self.header_state.map(|(language, _)| language) != Some(state.0) {
            for (_, text, button) in &self.layout.tabs {
                button.set_label(tr(text))?;
            }
        }
        if rebuild_header {
            self.header()?;
            self.header_icons = self.theme_icons.take();
            self.header_state = Some(state);
        }
        self.layout.header.widget().set_sensitive(!self.busy)?;
        self.layout.panes.widget().set_sensitive(!self.busy)?;
        self.progress.widget().set_visible(self.busy)?;
        self.layout.footer.set_border_width(if self.status.text().is_empty() { 0 } else { GAP as u16 })?;
        self.build_page()
    }

    fn build_page(&mut self) -> Result {
        let sidebar = self.sidebar()?;
        let (heading, summary) = self.detail_header()?;
        let content = column();
        content.widget().set_margin_start(CONTENT_INSET)?;
        content.widget().set_margin_end(CONTENT_INSET)?;
        content.widget().set_margin_top(DETAIL_GAP)?;
        content.widget().set_margin_bottom(CONTENT_INSET)?;
        if self.page == Page::Users {
            self.users(&summary, &content)?;
        } else if let Some(drive) = self.model.drive(&self.selected) {
            self.hero(&summary, drive)?;
            match self.page {
                Page::Drives => self.drives(&content, drive)?,
                Page::Repair => self.repairs(&content, drive)?,
                Page::Format => self.format(&content, drive)?,
                Page::Users => unreachable!(),
            }
        } else {
            label(&summary, &tr("No NTFS drives found"), "title")?;
            label(
                &content,
                &tr("Connect a drive formatted with NTFS (for example a Windows disk or a USB stick)."),
                "note",
            )?;
        }
        if matches!(self.page, Page::Users | Page::Drives) {
            let count = self.model.change_count();
            let caption = save_caption(count);
            let footer = action_bar(&content, "")?;
            if self.unlocked {
                let button = Button::new(&caption);
                self.action(&footer, button.clone(), "save", count > 0, Event::Save)?;
                self.controls.borrow_mut().save = Some(button);
            } else {
                self.button(&footer, &tr("Unlock"), "save", true, Event::Lock)?;
            }
        }
        add(&self.layout.body, content.clone(), false)?;
        for section in [&sidebar, &heading, &content] {
            section.widget().set_retain_drawing(true)?;
        }
        self.pages.push(PageView {
            page: self.page,
            sidebar,
            summary: heading,
            body: content,
            controls: EditControls::default(),
        });
        self.window.widget().show_all()?;
        Ok(())
    }

    fn dismiss(&mut self) {
        if let Some(window) = self.dialog.take() {
            window.widget().destroy();
        }
    }

    // Each modal captures the displayed UUID and path together. Editing a label
    // or switching tabs cannot redirect an already reviewed request.
    fn dialog(&mut self, action: Event) -> Result {
        let window = Window::with_environment(&self.window.environment())?;
        window.widget().set_font_map(self.window.widget().get_font_map().as_ref())?;
        window.set_transient_for(Some(&self.window))?;
        window.set_modal(true)?;
        let (width, height) = match action {
            Event::ChooseLanguage => (LANGUAGE_WIDTH, LANGUAGE_HEIGHT),
            Event::Format(_) | Event::Rename => (DIALOG_WIDTH, DIALOG_HEIGHT),
            _ => (DIALOG_WIDTH, REPAIR_HEIGHT),
        };
        window.set_default_size(width, height)?;
        let body = column();
        body.set_border_width(MARGIN)?;
        window.widget().set_name(Some(if self.dark { "night" } else { "day" }))?;
        let buttons = row();
        let send = self.send.clone();
        window.widget().connect_specific_event(hex_toolkit::widget::WidgetEventKind::Delete, move |_| {
            send.send(Event::Dismiss);
            true
        })?;
        self.button(&buttons, &tr("Cancel"), "normal", true, Event::Dismiss)?;
        let title_text = match action {
            Event::ChooseLanguage => {
                let title = tr("Language");
                label(&body, &title, "heading")?;
                for language in Language::ALL {
                    let name = language.native_name();
                    let choice = Button::new(name);
                    choice.widget().get_accessible()?.set_name(Some(name));
                    choice.set_image(Some(&icons::flag(language)?))?;
                    choice.set_image_spacing(GAP as u32)?;
                    choice.set_always_show_image(true)?;
                    choice.set_xalign(0.)?;
                    let style = if language == i18n::current() { "selected" } else { "normal" };
                    self.action(&body, choice, style, true, Event::Language(language))?;
                }
                title
            }
            Event::Close | Event::Lock => {
                label(&body, &tr("Your permission changes have not been saved."), "warning")?;
                if matches!(action, Event::Close) {
                    self.button(&buttons, &tr("Close without saving"), "danger", true, Event::Exit)?;
                    self.button(&buttons, &tr("Save"), "save", true, Event::Save)?;
                    tr("Save changes before closing?")
                } else {
                    self.button(&buttons, &tr("Discard and lock"), "danger", true, Event::Discard)?;
                    tr("Discard unsaved changes?")
                }
            }
            _ => {
                let drive = self.model.drive(&self.selected).ok_or_else(|| tr("The drive is no longer connected."))?;
                label(&body, &format!("{}   {}", title(drive), drive.device), "title")?;
                label(&body, &description(drive), "note")?;
                label(&body, &drive.uuid, "note")?;
                let mut request = json!({"uuid":drive.uuid,"device":drive.device});
                match action {
                    Event::Repair(mode) => {
                        request["cmd"] = json!("repair");
                        request["mode"] = json!(mode);
                        label(&body, &tr("Close open files before repair. Slate will unmount the drive."), "heading")?;
                        let caption = tr(if mode == "quick" { "Quick repair" } else { "Full repair" });
                        self.button(&buttons, &caption, "save", true, Event::Confirm(request))?;
                        tr("Confirm repair")
                    }
                    Event::Format(_) | Event::Rename => {
                        let format = matches!(action, Event::Format(_));
                        let (caption, input) = if let Event::Format(name) = action {
                            request["cmd"] = json!("format");
                            request["label"] = json!(name);
                            request["mode"] = json!("quick");
                            label(
                                &body,
                                &tr("Quick format removes files without securely erasing their contents."),
                                "warning",
                            )?;
                            label(&body, &format!("{} · {name}", tr("New volume label")), "heading")?;
                            label(&body, &trf("Type {device} to confirm.", &[("device", &drive.device)]), "heading")?;
                            (tr("Erase and format"), Entry::new("")?)
                        } else {
                            request["cmd"] = json!("rename");
                            label(&body, &tr("Volume label"), "heading")?;
                            let input = Entry::new(&drive.label)?;
                            input.set_max_length(MAX_LABEL_CHARS as i32)?;
                            (tr("Rename"), input)
                        };
                        add(&body, input.clone(), false)?;
                        let notice = Label::new("");
                        notice.widget().set_name(Some("warning"))?;
                        add(&body, notice.clone(), false)?;
                        let confirm = Button::new(caption.clone());
                        confirm.widget().set_name(Some(if format { "danger" } else { "save" }))?;
                        let send = self.send.clone();
                        confirm.connect_clicked(move |_| {
                            let Ok(value) = input.get_text() else { return };
                            let mut request = request.clone();
                            if format {
                                if request["device"] != value {
                                    let _ = notice.set_text(tr("The device path does not match."));
                                    return;
                                }
                                request["confirm"] = json!(value);
                            } else {
                                if let Err(error) = validate_label(&value) {
                                    let _ = notice.set_text(tr(error));
                                    return;
                                }
                                request["label"] = json!(value);
                            }
                            send.send(Event::Confirm(request));
                        })?;
                        add(&buttons, confirm, false)?;
                        caption
                    }
                    _ => return Ok(()),
                }
            }
        };
        add(&body, buttons, false)?;
        window.set_title(Some(&title_text))?;
        window.set_child(Some(&OwnedWidget::new(body)))?;
        window.widget().show_all()?;
        if let Some(error) = window.take_native_error() {
            return Err(Box::new(error));
        }
        self.dialog = Some(window);
        Ok(())
    }

    fn start(&mut self, request: Value) -> Result {
        let session = self.session.clone();
        let send = self.send.clone();
        self.busy = true;
        self.progress.set_fraction(0.)?;
        self.status.set_text(tr("Starting…"))?;
        std::thread::spawn(move || {
            let Some(cmd) = request["cmd"].as_str() else {
                let refusal = session.start().map(|error| match error {
                    Refusal::Text(message) => message.to_owned(),
                    Refusal::Raw(message) => message,
                });
                send.send(Event::Unlocked(refusal));
                return;
            };
            let result = session.request(&request, |event| {
                send.send(Event::Progress(event));
            });
            send.send(Event::Finished(cmd.to_owned(), result));
        });
        Ok(())
    }

    fn finished(&mut self, cmd: &str, result: std::result::Result<Value, String>) -> Result {
        self.busy = false;
        self.unlocked = self.session.active();
        let message = match result {
            Err(error) => tr(&error),
            Ok(data) if cmd == "save" => {
                let mut results = Vec::new();
                for (uuid, reply) in data.as_object().into_iter().flatten() {
                    if reply["status"] != Applied::Error.name() {
                        self.model.edits.remove(uuid);
                    }
                    let name = self.model.drive(uuid).map(title).unwrap_or_else(|| uuid.clone());
                    results.push(format!("{name} · {}", outcome(reply)));
                }
                results.join("\n")
            }
            Ok(data) => outcome(&data),
        };
        self.status.set_text(message)?;
        self.reload()
    }

    pub fn handle(&mut self, event: Event) -> Result {
        if self.busy && !matches!(event, Event::Progress(_) | Event::Finished(..) | Event::Unlocked(_)) {
            return Ok(());
        }
        if self.dialog.is_some()
            && !matches!(
                event,
                Event::Dismiss | Event::Exit | Event::Discard | Event::Confirm(_) | Event::Save | Event::Language(_)
            )
        {
            return Ok(());
        }
        let uuid = &self.selected;
        match event {
            Event::Progress(update) => {
                let phase = tr(update["progress"].as_str().unwrap_or_default());
                let file = update["file"].as_str().unwrap_or_default();
                if let Some(percent) = update["percent"].as_f64() {
                    self.progress.set_fraction((percent / PERCENT).clamp(0.0, 1.0))?;
                    self.status.set_text(format!("{percent}% · {phase}  {file}"))?;
                } else {
                    self.progress.pulse_now()?;
                    self.status.set_text(format!("{phase}  {file}"))?;
                }
                return Ok(());
            }
            Event::Finished(cmd, result) => self.finished(&cmd, result)?,
            Event::Unlocked(error) => {
                self.busy = false;
                self.unlocked = error.is_none();
                self.status.set_text(error.map(|error| tr(&error)).unwrap_or_default())?;
            }
            Event::Refresh => {
                self.status.set_text("")?;
                self.reload()?;
            }
            Event::Theme => {
                self.dark = !self.dark;
                self.apply_theme()?;
                let path = i18n::config_path().with_file_name("theme");
                if let Some(parent) = path.parent() {
                    let result = std::fs::create_dir_all(parent)
                        .and_then(|_| std::fs::write(path, if self.dark { "dark" } else { "light" }));
                    if let Err(error) = result {
                        self.status.set_text(error.to_string())?;
                    }
                }
                return Ok(());
            }
            Event::ChooseLanguage => return self.dialog(event),
            Event::Language(language) => {
                self.dismiss();
                i18n::choose(language);
                self.status.set_text("")?;
            }
            Event::Keep => return Ok(()),
            Event::Select(mode) if mode == self.repair => return Ok(()),
            Event::Page(page) if page == self.page => return Ok(()),
            Event::Drive(id) if self.page != Page::Users && self.selected == id => return Ok(()),
            Event::User(id) if self.person == Some(id) => return Ok(()),
            Event::Mode(mode) if self.model.policy(uuid, false).mode == mode => return Ok(()),
            Event::Select(mode) => self.repair = mode,
            Event::Page(page) => return self.switch_page(page),
            Event::Filter(filter) => {
                self.filter = filter;
                self.select_visible();
            }
            Event::User(person) => self.person = Some(person),
            Event::Drive(selected) => {
                if self.page == Page::Users {
                    self.page = Page::Drives;
                    self.filter = None;
                }
                self.selected = selected;
            }
            Event::Dismiss => {
                self.dismiss();
                return Ok(());
            }
            Event::Lock | Event::Close if self.model.change_count() != 0 => return self.dialog(event),
            Event::Exit | Event::Close => {
                self.dismiss();
                self.session.stop();
                self.window.widget().destroy();
                return Ok(());
            }
            Event::Lock if !self.unlocked => self.start(Value::Null)?,
            Event::Discard | Event::Lock => {
                self.dismiss();
                self.session.stop();
                self.unlocked = false;
                self.model.edits.clear();
                self.status.set_text("")?;
            }
            _ if !self.unlocked => return Ok(()),
            Event::Save | Event::Retry => {
                let uuids =
                    if matches!(event, Event::Retry) { vec![uuid.clone()] } else { self.model.changed_drives() };
                self.dismiss();
                let changes: serde_json::Map<String, Value> =
                    uuids.iter().map(|uuid| (uuid.clone(), self.model.payload(uuid))).collect();
                self.start(json!({"cmd":"save","changes":changes}))?;
            }
            Event::Mode(mode) => self.model.set_mode(uuid, mode),
            Event::Owner(owner) => {
                self.model.edit(uuid).owner = owner;
                return self.update_edit(uuid, true);
            }
            Event::Group(group) => {
                self.model.edit(uuid).group = group;
                return self.update_edit(uuid, true);
            }
            Event::Preset(key) => {
                self.model.set_preset(uuid, key);
                return self.update_edit(uuid, false);
            }
            Event::Rwx(class, index, value) => {
                self.model.set_rwx(uuid, class, index, value);
                return self.update_edit(uuid, false);
            }
            Event::Level(drive, user, level) => {
                if let Some(old) = self.model.set_level(&drive, user, level) {
                    let name = self.model.user(old).map(display_name).unwrap_or_else(|| old.to_string());
                    self.status.set_text(trf(
                        "Only one person can have full control of a drive, so {name} now has Read & write.",
                        &[("name", &name)],
                    ))?;
                }
                return self.update_edit(&drive, false);
            }
            Event::Repair("check") => {
                if let Some(drive) = self.model.drive(uuid) {
                    self.start(json!({"cmd":"repair","mode":"check","uuid":uuid,"device":drive.device}))?;
                }
            }
            Event::Format(ref name) => {
                if let Err(error) = validate_label(name) {
                    self.status.set_text(tr(error))?;
                    return Ok(());
                }
                return self.dialog(event);
            }
            Event::Repair(_) | Event::Rename => return self.dialog(event),
            Event::Confirm(request) if self.dialog.is_some() => {
                self.dismiss();
                self.start(request)?;
            }
            Event::Confirm(_) => return Ok(()),
        }
        self.render()
    }
}
