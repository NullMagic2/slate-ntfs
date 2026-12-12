//! Module: ntfs_permissions::rounded
//! Purpose: Paint joined tabs, their connected summary, and status badges.
//! Architecture: Standard controls use HexTk's built-in CSS painter.
//! Created: 2026-12-12

use crate::Result;
use hex_toolkit::css::CssRadiusLength;
use hex_toolkit::geometry::PixelRect;
use hex_toolkit::surface::RgbaPixel;
use hex_toolkit::widget::WidgetDraw;
use hex_toolkit::widget_box::WidgetBox;
use hex_toolkit::{Button, Label};

#[derive(Clone, Copy)]
pub enum Corners {
    All,
    TopLeft,
    TopRight,
    None,
    Bottom,
}

const ACCENT_HEIGHT: u32 = 3;

/// Fill the straight middle once. Only the curved caps need row spans.
fn fill(
    draw: &WidgetDraw,
    rect: PixelRect,
    radius: u32,
    corners: Corners,
    color: RgbaPixel,
    accent: Option<RgbaPixel>,
) -> Result {
    let radius = radius.min(rect.height() / 2).min(rect.width() / 2);
    let r = i64::from(radius);
    let context = &draw.context;
    let accent_top = rect.bottom() - i64::from(ACCENT_HEIGHT);
    if rect.height() > 2 * radius {
        context.fill(PixelRect::new(rect.x(), rect.y() + r, rect.width(), rect.height() - 2 * radius)?, color)?;
        if let Some(accent) = accent.filter(|_| radius < ACCENT_HEIGHT) {
            let top = accent_top.max(rect.y() + r);
            context.fill(PixelRect::new(rect.x(), top, rect.width(), (rect.bottom() - r - top) as u32)?, accent)?;
        }
    }
    for row in 0..r {
        let dy = (r - row) as f64 - 0.5;
        let inset = r as f64 - ((r * r) as f64 - dy * dy).sqrt();
        let trim = inset.ceil() as i64;
        for (y, top) in [(rect.y() + row, true), (rect.bottom() - 1 - row, false)] {
            let (left, right) = match (corners, top) {
                (Corners::All, _) | (Corners::Bottom, false) => (trim, trim),
                (Corners::TopLeft, true) => (trim, 0),
                (Corners::TopRight, true) => (0, trim),
                _ => (0, 0),
            };
            let color = accent.filter(|_| y >= accent_top).unwrap_or(color);
            let edge = RgbaPixel { alpha: ((trim as f64 - inset) * f64::from(color.alpha)).round() as u8, ..color };
            let width = rect.width() - (left + right) as u32;
            if width > 0 {
                context.fill(PixelRect::new(rect.x() + left, y, width, 1)?, color)?;
            }
            if left > 0 {
                context.fill(PixelRect::new(rect.x() + left - 1, y, 1, 1)?, edge)?;
            }
            if right > 0 {
                context.fill(PixelRect::new(rect.right() - right, y, 1, 1)?, edge)?;
            }
        }
    }
    Ok(())
}

fn frame(draw: &WidgetDraw, corners: Corners) -> Result {
    let style = draw.widget.get_style_context()?.capture()?.computed();
    let a = draw.widget.allocation();
    let mut rect = PixelRect::new(a.x.into(), a.y.into(), a.width.try_into()?, a.height.try_into()?)?;
    let radius = match style.border_radii.top_left.x {
        CssRadiusLength::Pixels(n) => n as u32,
        _ => 0,
    };
    let radius = radius.min(rect.width() / 2).min(rect.height() / 2);
    let border = style.border_width.min(rect.width() / 2).min(rect.height() / 2);
    if border > 0 {
        fill(draw, rect, radius, corners, style.border.to_pixel(), None)?;
        // Each segment owns its left divider. Only the last one closes the right side.
        let right = if matches!(corners, Corners::TopLeft | Corners::None) { 0 } else { border };
        // The tabs already draw the separator above the summary.
        let top = if matches!(corners, Corners::Bottom) { 0 } else { border };
        rect = PixelRect::new(
            rect.x() + i64::from(border),
            rect.y() + i64::from(top),
            rect.width() - border - right,
            rect.height() - top - border,
        )?;
    }
    let accent = (draw.widget.name().as_deref() == Some("active-tab")).then(|| style.outline.color.to_pixel());
    fill(draw, rect, radius.saturating_sub(border), corners, style.background.to_pixel(), accent)
}

pub fn tab(button: &Button, corners: Corners) -> Result {
    let weak = button.downgrade();
    button.widget().connect_draw(move |draw| {
        let Some(button) = weak.upgrade() else { return false };
        if frame(draw, corners).is_err() {
            return false;
        }
        if let Some(child) = button.get_child() {
            return child.widget_state().draw(&draw.context).is_ok();
        }
        false
    })?;
    Ok(())
}

pub fn summary(summary: &WidgetBox) -> Result {
    summary.widget().connect_draw(|draw| {
        let _ = frame(draw, Corners::Bottom);
        // Let the toolkit draw the row and its controls over the background.
        false
    })?;
    Ok(())
}

pub fn badge(wrapper: &WidgetBox, label: &Label) -> Result {
    let child = label.widget().downgrade();
    wrapper.widget().connect_draw(move |draw| {
        frame(draw, Corners::All).is_ok() && child.upgrade().is_some_and(|label| label.draw(&draw.context).is_ok())
    })?;
    Ok(())
}
