//! Module: ntfs_permissions::typography
//! Purpose: Provide Ubuntu faces even on hosts shipping only variable fonts.
//! Created: 2026-12-12
//! Architecture: The panel and its dialogs share one map with desktop fallbacks.

use crate::Result;
use hex_toolkit::font::Font;
use hex_toolkit::font_chooser::{FontFace, FontMap};
use hex_toolkit::text_attributes::TextFontDescription;
use std::sync::Arc;

const UBUNTU: [(&str, i32, &[u8]); 3] = [
    ("Regular", 400, include_bytes!("../../../../fonts/Ubuntu-R.ttf")),
    ("Medium", 500, include_bytes!("../../../../fonts/Ubuntu-M.ttf")),
    ("Bold", 700, include_bytes!("../../../../fonts/Ubuntu-B.ttf")),
];

pub fn panel_fonts() -> Result<FontMap> {
    let mut faces = Vec::new();
    for (name, weight, bytes) in UBUNTU {
        let font = Arc::new(Font::from_bytes(Arc::from(bytes))?);
        let description = TextFontDescription {
            family: Some("Ubuntu".into()),
            weight,
            ..Default::default()
        };
        faces.push(FontFace::new(font, description, name)?);
    }
    Ok(hex_toolkit::system_fonts::default_font_map().with_preferred_faces(faces))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_labels_and_installed_fallback_survive_embedding() {
        let map = panel_fonts().unwrap();
        let device = TextFontDescription {
            family: Some("monospace".into()),
            ..Default::default()
        };
        assert!(map.resolve(&device).is_ok());
        assert!(map.glyph_fallback().is_some());
    }

    // Ubuntu Regular has identical f contours in the standalone and fi glyphs.
    // The dot over i must not stretch the hook when aligning the vertical grid.
    #[test]
    fn ubuntu_ligature_preserves_the_f_hook() {
        use hex_toolkit::color::{ProfiledColor, RgbProfile};
        use hex_toolkit::text_run::{
            GlyphHintStyle, ShapedTextRun, ShapedTextRunOptions, TextShapeDirection,
            TextShapingConfig,
        };
        use hex_toolkit::vector_path::{FlattenOptions, PathPoint};

        let font = Arc::new(Font::from_bytes(Arc::from(UBUNTU[0].2)).unwrap());
        let color = ProfiledColor::new([0.0; 3], 1.0, RgbProfile::Srgb).unwrap();
        let mut shaping = TextShapingConfig::new(*b"Latn");
        shaping.raster.hint_style = GlyphHintStyle::Slight;
        for size in [13.0, 15.0, 17.0, 30.0] {
            let first_contour = |text: &str| {
                let options = ShapedTextRunOptions::new(
                    PathPoint::new(0.0, 0.0).unwrap(), size, TextShapeDirection::LeftToRight,
                );
                let run = ShapedTextRun::from_text(font.clone(), text, options, &shaping).unwrap();
                assert_eq!(run.glyphs().len(), 1);
                let fills = run.vector_fills(FlattenOptions::default(), color).unwrap();
                fills[0].path.contour_points(0).unwrap().to_vec()
            };
            assert_eq!(first_contour("f"), first_contour("ﬁ"), "at {size}px");
        }
    }

    #[test]
    fn panel_selects_distinct_ubuntu_weights() {
        let map = panel_fonts().unwrap();
        for (name, weight, _) in UBUNTU {
            let wanted = TextFontDescription {
                family: Some("Ubuntu,Noto Sans,sans-serif".into()),
                weight,
                ..Default::default()
            };
            let face = map.resolve(&wanted).unwrap();
            assert_eq!(face.name(), name);
            assert_eq!(face.description().weight, weight);
        }
    }
}
