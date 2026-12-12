//! Module: ntfs_permissions::icons
//! Purpose: Supply the volume, account and maintenance glyphs for the panel.
//! Created: 2026-10-01
//! Architecture: The window selects roles and sizes. HexTk rasterizes these
//! bundled vector paths and Yaru drive icons, so runtime themes and external asset files are unnecessary.

use crate::Result;
use hex_toolkit::geometry::PixelDimensions;
use hex_toolkit::image::{Image, ImagePixels};
use hex_toolkit::png::PngDecodeOptions;
use hex_toolkit::svg::SvgDocument;
use ntfs_permissions::core::Kind;
use ntfs_permissions::i18n::Language;
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;

pub const DISK: &str = "M3 13l3-9h12l3 9v6H3z M3 13h18 M16 16h2 M6 16h2";
pub const BOLT: &str = "M14 2L4 14h7l-1 8 10-13h-7z";
pub const FIX: &str = "M15 4a6 6 0 0 0-7 8L2 18l4 4 6-7a6 6 0 0 0 8-7l-4 4-4-4z";
pub const CHECK: &str = "M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0z M15 15l6 6 M7 10l2 2 4-4";
pub const USER: &str = "M3 21a9 7 0 0 1 18 0 M16 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0z";
pub const LOCKED: &str = "M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0v3";
pub const OPEN: &str = "M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0";
pub const REFRESH: &str = "M20 9a8 8 0 1 0 0 6 M20 4v6h-6";
pub const MOON: &str = "M21 13A9 9 0 1 1 11 3a8 8 0 0 0 10 10z";
pub const SUN: &str =
    "M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0 M12 2v2 M12 20v2 M2 12h2 M20 12h2 M5 5l1 1 M18 18l1 1 M5 19l1-1 M18 6l1-1";

pub const SMALL: u32 = 20;
pub const OPTION: u32 = 27;
pub const LOGO: u32 = 32;
pub const HERO: u32 = 46;

// Keep the layout in logical pixels. HexTk samples the source directly at
// the monitor's physical scale, including fractional desktop scales.
const VECTOR_SCALE: u32 = 4;
const FLAG_WIDTH: u32 = 32;
const FLAG_HEIGHT: u32 = 24;

// Only the finite set of bundled paths and colors is admitted. Widgets
// have individual parents, but their immutable high-DPI pixels can be reused.
#[derive(Default)]
pub struct Icons {
    drives: RefCell<HashMap<Kind, Arc<ImagePixels>>>,
    vectors: RefCell<HashMap<(String, u32), Arc<ImagePixels>>>,
}

impl Icons {
    fn render(&self, markup: String, size: u32) -> Result<Image> {
        let key = (markup, size);
        let mut cache = self.vectors.borrow_mut();
        let pixels = match cache.entry(key) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.get().clone(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                let svg =
                    format!(r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">{}</svg>"#, entry.key().0);
                let raster = size.checked_mul(VECTOR_SCALE).ok_or("Icon size overflow")?;
                let pixels = SvgDocument::parse(svg.as_bytes())?.render(raster, raster, None)?;
                entry.insert(pixels.into()).clone()
            }
        };
        Ok(Image::new_from_scaled_pixels(pixels, PixelDimensions::new(size, size)?)?)
    }

    pub fn icon(&self, path: &str, color: &str, size: u32) -> Result<Image> {
        self.render(
        format!(
            r#"<path d="{path}" fill="none" stroke="{color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>"#
        ),
        size,
    )
    }

    pub fn mount_light(&self, mounted: bool) -> Result<Image> {
        let color = if mounted { "#16a34a" } else { "#dc333c" };
        self.render(format!(r#"<circle cx="12" cy="12" r="8" fill="{color}"/>"#), SMALL)
    }

    pub fn radio(&self, selected: bool, color: &str) -> Result<Image> {
        let fill = if selected { color } else { "none" };
        self.render(
            format!(
                r#"<circle cx="12" cy="12" r="10" stroke="{color}" stroke-width="2" fill="none"/>
        <circle cx="12" cy="12" r="6" fill="{fill}"/>"#
            ),
            SMALL,
        )
    }
}

fn png(bytes: &[u8], width: u32, height: u32) -> Result<Image> {
    let pixels = ImagePixels::from_png(bytes, PngDecodeOptions::pixbuf())?;
    Ok(Image::new_from_scaled_pixels(pixels.into(), PixelDimensions::new(width, height)?)?)
}

pub fn flag(language: Language) -> Result<Image> {
    let bytes: &[u8] = match language {
        Language::Pt => include_bytes!("../../../../icons/flags/br-64.png"),
        Language::Es => include_bytes!("../../../../icons/flags/es-64.png"),
        Language::En => include_bytes!("../../../../icons/flags/us-64.png"),
        Language::El => include_bytes!("../../../../icons/flags/gr-64.png"),
    };
    png(bytes, FLAG_WIDTH, FLAG_HEIGHT)
}

impl Icons {
    pub fn drive(&self, kind: Kind, size: u32) -> Result<Image> {
        let mut drives = self.drives.borrow_mut();
        if let Some(pixels) = drives.get(&kind) {
            return Ok(Image::new_from_scaled_pixels(pixels.clone(), PixelDimensions::new(size, size)?)?);
        }
        let bytes: &[u8] = match kind {
            Kind::Ssd => include_bytes!("../../../../icons/256x256/drive-harddisk-solidstate.png"),
            Kind::Hdd => include_bytes!("../../../../icons/256x256/drive-harddisk.png"),
            Kind::Portable => include_bytes!("../../../../icons/256x256/drive-removable-media-usb.png"),
        };
        let pixels = Arc::new(ImagePixels::from_png(bytes, PngDecodeOptions::pixbuf())?);
        drives.insert(kind, pixels.clone());
        Ok(Image::new_from_scaled_pixels(pixels, PixelDimensions::new(size, size)?)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_resolution(image: Image, width: u32, height: u32) -> Result {
        let bounds = image.measure()?;
        assert_eq!(bounds.horizontal.natural(), width);
        assert_eq!(bounds.vertical.natural(), height);
        let pixels = image.pixels().expect("embedded icon").dimensions();
        assert!(pixels.width() >= 2 * width && pixels.height() >= 2 * height);
        Ok(())
    }

    #[test]
    fn flags_preserve_their_aspect_and_layout() -> Result {
        for language in Language::ALL {
            check_resolution(flag(language)?, FLAG_WIDTH, FLAG_HEIGHT)?;
        }
        Ok(())
    }

    #[test]
    fn yaru_drives_cover_both_panel_sizes_at_high_density() -> Result {
        let icons = Icons::default();
        for kind in [Kind::Ssd, Kind::Hdd, Kind::Portable] {
            let logo = icons.drive(kind, LOGO)?;
            let hero = icons.drive(kind, HERO)?;
            assert!(Arc::ptr_eq(&logo.pixels().unwrap(), &hero.pixels().unwrap()));
            for size in [LOGO, HERO] {
                check_resolution(icons.drive(kind, size)?, size, size)?;
            }
        }
        Ok(())
    }

    #[test]
    fn vector_icons_have_extra_pixels_without_enlarging_widgets() -> Result {
        let icons = Icons::default();
        let color = "#d94b16";
        for (path, size) in [(LOCKED, SMALL), (FIX, OPTION), (DISK, LOGO), (USER, HERO)] {
            check_resolution(icons.icon(path, color, size)?, size, size)?;
        }
        let a = icons.icon(DISK, color, LOGO)?;
        let b = icons.icon(DISK, color, LOGO)?;
        assert!(Arc::ptr_eq(&a.pixels().unwrap(), &b.pixels().unwrap()));
        a.widget().set_name(Some("first"))?;
        assert_ne!(a.widget().name(), b.widget().name());
        for mounted in [true, false] {
            check_resolution(icons.mount_light(mounted)?, SMALL, SMALL)?;
        }
        check_resolution(icons.radio(true, color)?, SMALL, SMALL)
    }
}
