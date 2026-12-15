use iced::overlay::menu;
use iced::theme::Palette;
use iced::widget::{button, container, pick_list, rule};
use iced::{Background, Border, Color, Shadow, Theme};
use nybble_formats::ColorTag;
use serde::{Deserialize, Serialize};

/// User-selectable color theme for Nybble's UI chrome and CPU-rendered hex grid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    #[default]
    Dark,
    Light,
    HighContrast,
}

impl ThemeMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Dark => "Dark",
            Self::Light => "Light",
            Self::HighContrast => "High Contrast",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Dark => "Dark",
            Self::Light => "Light",
            Self::HighContrast => "Contrast",
        }
    }
}

impl std::fmt::Display for ThemeMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.short_label())
    }
}

/// Complete RGBA color palette for CPU-rasterized hex + ASCII viewport grids.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GridPalette {
    pub bg: [u8; 4],
    pub zebra_bg: [u8; 4],
    pub header_bg: [u8; 4],
    pub border: [u8; 4],
    pub separator: [u8; 4],
    pub header_title: [u8; 3],
    pub header_col: [u8; 3],
    pub offset: [u8; 3],
    pub offset_active: [u8; 3],
    pub byte_zero: [u8; 3],
    pub byte_ff: [u8; 3],
    pub byte_ascii: [u8; 3],
    pub byte_other: [u8; 3],
    pub ascii_text: [u8; 3],
    pub ascii_dot: [u8; 3],
    pub selection_tint: [u8; 4],
    pub cursor_ovr_bg: [u8; 4],
    pub cursor_ins_bg: [u8; 4],
    pub cursor_mirror_bg: [u8; 4],
    pub cursor_text: [u8; 3],
    pub nibble_underline: [u8; 4],
    pub insert_caret: [u8; 4],
    pub dirty_tint: [u8; 4],
    pub dirty_underline: [u8; 4],
    pub dirty_text: [u8; 3],
    pub bookmark_marker: [u8; 4],
    pub diff_modified: [u8; 4],
    pub diff_inserted: [u8; 4],
    pub diff_deleted: [u8; 4],
    pub diff_marker_inserted: [u8; 4],
    pub diff_marker_deleted: [u8; 4],
    pub tag_signature: [u8; 4],
    pub tag_header: [u8; 4],
    pub tag_metadata: [u8; 4],
    pub tag_table: [u8; 4],
    pub tag_directory: [u8; 4],
    pub tag_payload: [u8; 4],
    pub tag_footer: [u8; 4],
}

impl GridPalette {
    pub fn for_mode(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::Dark => Self {
                bg: [0x14, 0x17, 0x1D, 0xFF],
                zebra_bg: [0x18, 0x1C, 0x24, 0xFF],
                header_bg: [0x1D, 0x22, 0x2B, 0xFF],
                border: [0x2E, 0x34, 0x40, 0xFF],
                separator: [0x2B, 0x30, 0x3B, 0xFF],
                header_title: [0x88, 0xC0, 0xD0],
                header_col: [0x81, 0xA1, 0xC1],
                offset: [0x6C, 0x7A, 0x93],
                offset_active: [0xEB, 0xCB, 0x8B],
                byte_zero: [0x56, 0x60, 0x72],
                byte_ff: [0xD0, 0x87, 0x70],
                byte_ascii: [0xE5, 0xE9, 0xF0],
                byte_other: [0xB4, 0xBE, 0xD2],
                ascii_text: [0xD8, 0xDE, 0xE9],
                ascii_dot: [0x58, 0x62, 0x75],
                selection_tint: [0x5E, 0x81, 0xAC, 0x70],
                cursor_ovr_bg: [0x88, 0xC0, 0xD0, 0x55],
                cursor_ins_bg: [0xA3, 0xBE, 0x8C, 0x55],
                cursor_mirror_bg: [0x88, 0xC0, 0xD0, 0x26],
                cursor_text: [0xEC, 0xEF, 0xF4],
                nibble_underline: [0xEC, 0xEF, 0xF4, 0xFF],
                insert_caret: [0x88, 0xC0, 0xD0, 0xFF],
                dirty_tint: [0xEB, 0xCB, 0x8B, 0x3A],
                dirty_underline: [0xEB, 0xCB, 0x8B, 0xFF],
                dirty_text: [0xF5, 0xDC, 0x9C],
                bookmark_marker: [0xB4, 0x8E, 0xAD, 0xFF],
                diff_modified: [0xD0, 0x87, 0x70, 0x62],
                diff_inserted: [0xA3, 0xBE, 0x8C, 0x62],
                diff_deleted: [0xBF, 0x61, 0x6A, 0x62],
                diff_marker_inserted: [0xA3, 0xBE, 0x8C, 0xFF],
                diff_marker_deleted: [0xBF, 0x61, 0x6A, 0xFF],
                tag_signature: [0xBF, 0x61, 0x6A, 0x36],
                tag_header: [0x88, 0xC0, 0xD0, 0x2C],
                tag_metadata: [0xEB, 0xCB, 0x8B, 0x28],
                tag_table: [0xB4, 0x8E, 0xAD, 0x2E],
                tag_directory: [0x81, 0xA1, 0xC1, 0x2E],
                tag_payload: [0xA3, 0xBE, 0x8C, 0x22],
                tag_footer: [0xD0, 0x87, 0x70, 0x30],
            },
            ThemeMode::Light => Self {
                bg: [0xF8, 0xFA, 0xFC, 0xFF],
                zebra_bg: [0xF1, 0xF5, 0xF9, 0xFF],
                header_bg: [0xE2, 0xE8, 0xF0, 0xFF],
                border: [0xCB, 0xD5, 0xE1, 0xFF],
                separator: [0xCB, 0xD5, 0xE1, 0xFF],
                header_title: [0x0F, 0x4C, 0x81],
                header_col: [0x33, 0x41, 0x55],
                offset: [0x64, 0x74, 0x8B],
                offset_active: [0xB4, 0x53, 0x09],
                byte_zero: [0x94, 0xA3, 0xB8],
                byte_ff: [0xB9, 0x1C, 0x1C],
                byte_ascii: [0x0F, 0x17, 0x2A],
                byte_other: [0x33, 0x41, 0x55],
                ascii_text: [0x1E, 0x29, 0x3B],
                ascii_dot: [0x94, 0xA3, 0xB8],
                selection_tint: [0x3B, 0x82, 0xF6, 0x40],
                cursor_ovr_bg: [0x02, 0x84, 0xC7, 0x48],
                cursor_ins_bg: [0x16, 0xA3, 0x4A, 0x48],
                cursor_mirror_bg: [0x02, 0x84, 0xC7, 0x26],
                cursor_text: [0x0F, 0x17, 0x2A],
                nibble_underline: [0x0F, 0x4C, 0x81, 0xFF],
                insert_caret: [0x02, 0x84, 0xC7, 0xFF],
                dirty_tint: [0xF5, 0x9E, 0x0B, 0x3C],
                dirty_underline: [0xD9, 0x77, 0x06, 0xFF],
                dirty_text: [0x92, 0x40, 0x0E],
                bookmark_marker: [0x7C, 0x3A, 0xED, 0xFF],
                diff_modified: [0xEA, 0x58, 0x0C, 0x45],
                diff_inserted: [0x16, 0xA3, 0x4A, 0x40],
                diff_deleted: [0xDC, 0x26, 0x26, 0x45],
                diff_marker_inserted: [0x15, 0x80, 0x3D, 0xFF],
                diff_marker_deleted: [0xB9, 0x1C, 0x1C, 0xFF],
                tag_signature: [0xEF, 0x44, 0x44, 0x26],
                tag_header: [0x02, 0x84, 0xC7, 0x22],
                tag_metadata: [0xD9, 0x77, 0x06, 0x22],
                tag_table: [0x7C, 0x3A, 0xED, 0x20],
                tag_directory: [0x25, 0x63, 0xEB, 0x20],
                tag_payload: [0x16, 0xA3, 0x4A, 0x1E],
                tag_footer: [0xEA, 0x58, 0x0C, 0x24],
            },
            ThemeMode::HighContrast => Self {
                bg: [0x00, 0x00, 0x00, 0xFF],
                zebra_bg: [0x0B, 0x0E, 0x14, 0xFF],
                header_bg: [0x0F, 0x13, 0x1A, 0xFF],
                border: [0xFF, 0xFF, 0xFF, 0xFF],
                separator: [0x6E, 0x7A, 0x8A, 0xFF],
                header_title: [0x00, 0xFF, 0xFF],
                header_col: [0xFF, 0xFF, 0x00],
                offset: [0xA0, 0xB0, 0xC4],
                offset_active: [0xFF, 0xFF, 0x00],
                byte_zero: [0x80, 0x88, 0x94],
                byte_ff: [0xFF, 0x70, 0x70],
                byte_ascii: [0xFF, 0xFF, 0xFF],
                byte_other: [0xD0, 0xE8, 0xFF],
                ascii_text: [0xFF, 0xFF, 0xFF],
                ascii_dot: [0x80, 0x88, 0x94],
                selection_tint: [0x00, 0x80, 0xFF, 0x88],
                cursor_ovr_bg: [0x00, 0xFF, 0xFF, 0x75],
                cursor_ins_bg: [0x00, 0xFF, 0x7F, 0x75],
                cursor_mirror_bg: [0x00, 0xFF, 0xFF, 0x40],
                cursor_text: [0xFF, 0xFF, 0xFF],
                nibble_underline: [0xFF, 0xFF, 0x00, 0xFF],
                insert_caret: [0x00, 0xFF, 0xFF, 0xFF],
                dirty_tint: [0xFF, 0xD7, 0x00, 0x55],
                dirty_underline: [0xFF, 0xFF, 0x00, 0xFF],
                dirty_text: [0xFF, 0xFF, 0x55],
                bookmark_marker: [0xFF, 0x55, 0xFF, 0xFF],
                diff_modified: [0xFF, 0xA5, 0x00, 0x78],
                diff_inserted: [0x00, 0xE6, 0x76, 0x70],
                diff_deleted: [0xFF, 0x52, 0x52, 0x78],
                diff_marker_inserted: [0x00, 0xFF, 0x7F, 0xFF],
                diff_marker_deleted: [0xFF, 0x52, 0x52, 0xFF],
                tag_signature: [0xFF, 0x52, 0x52, 0x45],
                tag_header: [0x00, 0xFF, 0xFF, 0x35],
                tag_metadata: [0xFF, 0xFF, 0x00, 0x30],
                tag_table: [0xFF, 0x55, 0xFF, 0x35],
                tag_directory: [0x55, 0xAA, 0xFF, 0x35],
                tag_payload: [0x00, 0xFF, 0x7F, 0x2A],
                tag_footer: [0xFF, 0xA5, 0x00, 0x38],
            },
        }
    }

    pub fn span_tint(self, tag: ColorTag) -> [u8; 4] {
        match tag {
            ColorTag::Signature => self.tag_signature,
            ColorTag::Header => self.tag_header,
            ColorTag::Metadata => self.tag_metadata,
            ColorTag::Table => self.tag_table,
            ColorTag::Directory => self.tag_directory,
            ColorTag::Payload => self.tag_payload,
            ColorTag::Footer => self.tag_footer,
        }
    }
}

pub fn iced_theme(mode: ThemeMode) -> Theme {
    match mode {
        ThemeMode::Dark => Theme::custom(
            "Nybble Dark",
            Palette {
                background: Color::from_rgb8(0x10, 0x13, 0x18),
                text: Color::from_rgb8(0xE5, 0xE9, 0xF0),
                primary: Color::from_rgb8(0x88, 0xC0, 0xD0),
                success: Color::from_rgb8(0xA3, 0xBE, 0x8C),
                warning: Color::from_rgb8(0xEB, 0xCB, 0x8B),
                danger: Color::from_rgb8(0xBF, 0x61, 0x6A),
            },
        ),
        ThemeMode::Light => Theme::custom(
            "Nybble Light",
            Palette {
                background: Color::from_rgb8(0xF1, 0xF5, 0xF9),
                text: Color::from_rgb8(0x0F, 0x17, 0x2A),
                primary: Color::from_rgb8(0x02, 0x84, 0xC7),
                success: Color::from_rgb8(0x15, 0x80, 0x3D),
                warning: Color::from_rgb8(0xD9, 0x77, 0x06),
                danger: Color::from_rgb8(0xDC, 0x26, 0x26),
            },
        ),
        ThemeMode::HighContrast => Theme::custom(
            "Nybble High Contrast",
            Palette {
                background: Color::from_rgb8(0x00, 0x00, 0x00),
                text: Color::from_rgb8(0xFF, 0xFF, 0xFF),
                primary: Color::from_rgb8(0x00, 0xFF, 0xFF),
                success: Color::from_rgb8(0x00, 0xFF, 0x7F),
                warning: Color::from_rgb8(0xFF, 0xFF, 0x00),
                danger: Color::from_rgb8(0xFF, 0x52, 0x52),
            },
        ),
    }
}

pub fn scrollbar_colors(mode: ThemeMode) -> (Color, Color) {
    match mode {
        ThemeMode::Dark => (
            Color::from_rgb8(0x16, 0x1A, 0x22),
            Color::from_rgb8(0x4C, 0x56, 0x6A),
        ),
        ThemeMode::Light => (
            Color::from_rgb8(0xE2, 0xE8, 0xF0),
            Color::from_rgb8(0x94, 0xA3, 0xB8),
        ),
        ThemeMode::HighContrast => (
            Color::from_rgb8(0x0D, 0x11, 0x17),
            Color::from_rgb8(0x00, 0xFF, 0xFF),
        ),
    }
}

pub fn root_bg(mode: ThemeMode) -> container::Style {
    let bg = match mode {
        ThemeMode::Dark => Color::from_rgb8(0x10, 0x13, 0x18),
        ThemeMode::Light => Color::from_rgb8(0xF1, 0xF5, 0xF9),
        ThemeMode::HighContrast => Color::from_rgb8(0x00, 0x00, 0x00),
    };
    container::Style {
        background: Some(Background::Color(bg)),
        ..container::Style::default()
    }
}

pub fn panel_card(mode: ThemeMode) -> container::Style {
    let (bg, border) = match mode {
        ThemeMode::Dark => (
            Color::from_rgb8(0x14, 0x17, 0x1D),
            Color::from_rgb8(0x2B, 0x30, 0x3B),
        ),
        ThemeMode::Light => (
            Color::from_rgb8(0xFF, 0xFF, 0xFF),
            Color::from_rgb8(0xCB, 0xD5, 0xE1),
        ),
        ThemeMode::HighContrast => (
            Color::from_rgb8(0x00, 0x00, 0x00),
            Color::from_rgb8(0xFF, 0xFF, 0xFF),
        ),
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: 4.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn sidebar_panel(mode: ThemeMode) -> container::Style {
    let (bg, border) = match mode {
        ThemeMode::Dark => (
            Color::from_rgb8(0x18, 0x1C, 0x24),
            Color::from_rgb8(0x2B, 0x30, 0x3B),
        ),
        ThemeMode::Light => (
            Color::from_rgb8(0xF8, 0xFA, 0xFC),
            Color::from_rgb8(0xCB, 0xD5, 0xE1),
        ),
        ThemeMode::HighContrast => (
            Color::from_rgb8(0x08, 0x0A, 0x0F),
            Color::from_rgb8(0xFF, 0xFF, 0xFF),
        ),
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: 4.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn toolbar_panel(mode: ThemeMode) -> container::Style {
    let (bg, border) = match mode {
        ThemeMode::Dark => (
            Color::from_rgb8(0x1D, 0x22, 0x2B),
            Color::from_rgb8(0x2E, 0x34, 0x40),
        ),
        ThemeMode::Light => (
            Color::from_rgb8(0xE2, 0xE8, 0xF0),
            Color::from_rgb8(0xCB, 0xD5, 0xE1),
        ),
        ThemeMode::HighContrast => (
            Color::from_rgb8(0x0F, 0x13, 0x1A),
            Color::from_rgb8(0xFF, 0xFF, 0xFF),
        ),
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: 4.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn banner_warning(mode: ThemeMode) -> container::Style {
    let (bg, border) = match mode {
        ThemeMode::Dark => (
            Color::from_rgb8(0x3B, 0x2F, 0x22),
            Color::from_rgb8(0xEB, 0xCB, 0x8B),
        ),
        ThemeMode::Light => (
            Color::from_rgb8(0xFE, 0xF3, 0xC7),
            Color::from_rgb8(0xD9, 0x77, 0x06),
        ),
        ThemeMode::HighContrast => (
            Color::from_rgb8(0x29, 0x21, 0x00),
            Color::from_rgb8(0xFF, 0xFF, 0x00),
        ),
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: 4.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn banner_info(mode: ThemeMode) -> container::Style {
    let (bg, border) = match mode {
        ThemeMode::Dark => (
            Color::from_rgb8(0x1B, 0x2C, 0x3D),
            Color::from_rgb8(0x88, 0xC0, 0xD0),
        ),
        ThemeMode::Light => (
            Color::from_rgb8(0xE0, 0xF2, 0xFE),
            Color::from_rgb8(0x02, 0x84, 0xC7),
        ),
        ThemeMode::HighContrast => (
            Color::from_rgb8(0x00, 0x22, 0x33),
            Color::from_rgb8(0x00, 0xFF, 0xFF),
        ),
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: 4.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn pill_button(mode: ThemeMode, active: bool, status: button::Status) -> button::Style {
    let (base_bg, hover_bg, active_bg, active_hover, text, active_text, border_col) = match mode {
        ThemeMode::Dark => (
            Color::from_rgb8(0x24, 0x2A, 0x35),
            Color::from_rgb8(0x2E, 0x36, 0x44),
            Color::from_rgb8(0x88, 0xC0, 0xD0),
            Color::from_rgb8(0x9A, 0xCE, 0xDC),
            Color::from_rgb8(0xD8, 0xDE, 0xE9),
            Color::from_rgb8(0x10, 0x13, 0x18),
            Color::from_rgb8(0x3B, 0x42, 0x52),
        ),
        ThemeMode::Light => (
            Color::from_rgb8(0xFF, 0xFF, 0xFF),
            Color::from_rgb8(0xF1, 0xF5, 0xF9),
            Color::from_rgb8(0x02, 0x84, 0xC7),
            Color::from_rgb8(0x03, 0x69, 0xA1),
            Color::from_rgb8(0x1E, 0x29, 0x3B),
            Color::from_rgb8(0xFF, 0xFF, 0xFF),
            Color::from_rgb8(0xCB, 0xD5, 0xE1),
        ),
        ThemeMode::HighContrast => (
            Color::from_rgb8(0x0F, 0x13, 0x1A),
            Color::from_rgb8(0x1E, 0x26, 0x33),
            Color::from_rgb8(0x00, 0xFF, 0xFF),
            Color::from_rgb8(0x66, 0xFF, 0xFF),
            Color::from_rgb8(0xFF, 0xFF, 0xFF),
            Color::from_rgb8(0x00, 0x00, 0x00),
            Color::from_rgb8(0xFF, 0xFF, 0xFF),
        ),
    };

    let (bg, fg, brd) = match (active, status) {
        (_, button::Status::Disabled) => (
            base_bg.scale_alpha(0.45),
            text.scale_alpha(0.45),
            border_col.scale_alpha(0.4),
        ),
        (true, button::Status::Hovered | button::Status::Pressed) => {
            (active_hover, active_text, active_hover)
        }
        (true, button::Status::Active) => (active_bg, active_text, active_bg),
        (false, button::Status::Hovered | button::Status::Pressed) => (hover_bg, text, active_bg),
        (false, button::Status::Active) => (base_bg, text, border_col),
    };

    button::Style {
        background: Some(Background::Color(bg)),
        text_color: fg,
        border: Border {
            color: brd,
            width: 1.0,
            radius: 4.0.into(),
        },
        ..button::Style::default()
    }
}

pub fn accent_button(mode: ThemeMode, status: button::Status) -> button::Style {
    pill_button(mode, true, status)
}

pub fn subtle_button(mode: ThemeMode, active: bool, status: button::Status) -> button::Style {
    let (bg_active, bg_hover, fg_normal, fg_active, border_col) = match mode {
        ThemeMode::Dark => (
            Color::from_rgb8(0x27, 0x34, 0x45),
            Color::from_rgb8(0x21, 0x26, 0x31),
            Color::from_rgb8(0xD8, 0xDE, 0xE9),
            Color::from_rgb8(0x88, 0xC0, 0xD0),
            Color::from_rgb8(0x3B, 0x42, 0x52),
        ),
        ThemeMode::Light => (
            Color::from_rgb8(0xE0, 0xF2, 0xFE),
            Color::from_rgb8(0xE2, 0xE8, 0xF0),
            Color::from_rgb8(0x0F, 0x17, 0x2A),
            Color::from_rgb8(0x03, 0x69, 0xA1),
            Color::from_rgb8(0xCB, 0xD5, 0xE1),
        ),
        ThemeMode::HighContrast => (
            Color::from_rgb8(0x00, 0x2E, 0x3B),
            Color::from_rgb8(0x16, 0x1B, 0x24),
            Color::from_rgb8(0xFF, 0xFF, 0xFF),
            Color::from_rgb8(0xFF, 0xFF, 0x00),
            Color::from_rgb8(0xFF, 0xFF, 0xFF),
        ),
    };

    let (bg, fg, width) = match (active, status) {
        (_, button::Status::Disabled) => (Color::TRANSPARENT, fg_normal.scale_alpha(0.45), 0.0),
        (true, _) => (bg_active, fg_active, 1.0),
        (false, button::Status::Hovered | button::Status::Pressed) => (bg_hover, fg_normal, 1.0),
        (false, button::Status::Active) => (Color::TRANSPARENT, fg_normal, 0.0),
    };

    button::Style {
        background: Some(Background::Color(bg)),
        text_color: fg,
        border: Border {
            color: border_col,
            width,
            radius: 3.0.into(),
        },
        ..button::Style::default()
    }
}

pub fn muted_text_color(mode: ThemeMode) -> Color {
    match mode {
        ThemeMode::Dark => Color::from_rgb8(0x8E, 0x99, 0xAC),
        ThemeMode::Light => Color::from_rgb8(0x64, 0x74, 0x8B),
        ThemeMode::HighContrast => Color::from_rgb8(0xC8, 0xD0, 0xDB),
    }
}

pub fn divider_rule(mode: ThemeMode) -> rule::Style {
    let color = match mode {
        ThemeMode::Dark => Color::from_rgb8(0x2E, 0x34, 0x40),
        ThemeMode::Light => Color::from_rgb8(0xCB, 0xD5, 0xE1),
        ThemeMode::HighContrast => Color::from_rgb8(0x80, 0x88, 0x94),
    };
    rule::Style {
        color,
        radius: 0.0.into(),
        fill_mode: rule::FillMode::Full,
        snap: true,
    }
}

pub fn pick_list_style(mode: ThemeMode, status: pick_list::Status) -> pick_list::Style {
    let (bg, hover_bg, fg, muted, border_col, accent) = match mode {
        ThemeMode::Dark => (
            Color::from_rgb8(0x24, 0x2A, 0x35),
            Color::from_rgb8(0x2E, 0x36, 0x44),
            Color::from_rgb8(0xE5, 0xE9, 0xF0),
            Color::from_rgb8(0x8E, 0x99, 0xAC),
            Color::from_rgb8(0x3B, 0x42, 0x52),
            Color::from_rgb8(0x88, 0xC0, 0xD0),
        ),
        ThemeMode::Light => (
            Color::from_rgb8(0xFF, 0xFF, 0xFF),
            Color::from_rgb8(0xF1, 0xF5, 0xF9),
            Color::from_rgb8(0x0F, 0x17, 0x2A),
            Color::from_rgb8(0x64, 0x74, 0x8B),
            Color::from_rgb8(0xCB, 0xD5, 0xE1),
            Color::from_rgb8(0x02, 0x84, 0xC7),
        ),
        ThemeMode::HighContrast => (
            Color::from_rgb8(0x0F, 0x13, 0x1A),
            Color::from_rgb8(0x1E, 0x26, 0x33),
            Color::from_rgb8(0xFF, 0xFF, 0xFF),
            Color::from_rgb8(0xC8, 0xD0, 0xDB),
            Color::from_rgb8(0xFF, 0xFF, 0xFF),
            Color::from_rgb8(0x00, 0xFF, 0xFF),
        ),
    };

    let (fill, brd) = match status {
        pick_list::Status::Active => (bg, border_col),
        pick_list::Status::Hovered | pick_list::Status::Opened { .. } => (hover_bg, accent),
    };

    pick_list::Style {
        text_color: fg,
        placeholder_color: muted,
        handle_color: muted,
        background: Background::Color(fill),
        border: Border {
            color: brd,
            width: 1.0,
            radius: 4.0.into(),
        },
    }
}

pub fn pick_list_menu_style(mode: ThemeMode) -> menu::Style {
    let (bg, border_col, fg, sel_bg, sel_fg) = match mode {
        ThemeMode::Dark => (
            Color::from_rgb8(0x1D, 0x22, 0x2B),
            Color::from_rgb8(0x4C, 0x56, 0x6A),
            Color::from_rgb8(0xE5, 0xE9, 0xF0),
            Color::from_rgb8(0x88, 0xC0, 0xD0),
            Color::from_rgb8(0x10, 0x13, 0x18),
        ),
        ThemeMode::Light => (
            Color::from_rgb8(0xFF, 0xFF, 0xFF),
            Color::from_rgb8(0x94, 0xA3, 0xB8),
            Color::from_rgb8(0x0F, 0x17, 0x2A),
            Color::from_rgb8(0x02, 0x84, 0xC7),
            Color::from_rgb8(0xFF, 0xFF, 0xFF),
        ),
        ThemeMode::HighContrast => (
            Color::from_rgb8(0x0F, 0x13, 0x1A),
            Color::from_rgb8(0xFF, 0xFF, 0xFF),
            Color::from_rgb8(0xFF, 0xFF, 0xFF),
            Color::from_rgb8(0x00, 0xFF, 0xFF),
            Color::from_rgb8(0x00, 0x00, 0x00),
        ),
    };
    menu::Style {
        background: Background::Color(bg),
        border: Border {
            color: border_col,
            width: 1.5,
            radius: 5.0.into(),
        },
        text_color: fg,
        selected_text_color: sel_fg,
        selected_background: Background::Color(sel_bg),
        // Avoid quad drop shadows under iced_tiny_skia 0.14: `Engine::draw_quad` composites
        // shadow pixmaps without `clip_mask`, causing cumulative darkening across partial-damage frames.
        shadow: Shadow::default(),
    }
}

pub fn menu_trigger_button(mode: ThemeMode, open: bool, status: button::Status) -> button::Style {
    let (idle_bg, hover_bg, open_bg, fg, open_fg, border_col) = match mode {
        ThemeMode::Dark => (
            Color::from_rgb8(0x1D, 0x22, 0x2B),
            Color::from_rgb8(0x2A, 0x31, 0x3E),
            Color::from_rgb8(0x88, 0xC0, 0xD0),
            Color::from_rgb8(0xE5, 0xE9, 0xF0),
            Color::from_rgb8(0x10, 0x13, 0x18),
            Color::from_rgb8(0x3B, 0x42, 0x52),
        ),
        ThemeMode::Light => (
            Color::from_rgb8(0xE2, 0xE8, 0xF0),
            Color::from_rgb8(0xCB, 0xD5, 0xE1),
            Color::from_rgb8(0x02, 0x84, 0xC7),
            Color::from_rgb8(0x0F, 0x17, 0x2A),
            Color::from_rgb8(0xFF, 0xFF, 0xFF),
            Color::from_rgb8(0x94, 0xA3, 0xB8),
        ),
        ThemeMode::HighContrast => (
            Color::from_rgb8(0x0F, 0x13, 0x1A),
            Color::from_rgb8(0x1E, 0x26, 0x33),
            Color::from_rgb8(0x00, 0xFF, 0xFF),
            Color::from_rgb8(0xFF, 0xFF, 0xFF),
            Color::from_rgb8(0x00, 0x00, 0x00),
            Color::from_rgb8(0xFF, 0xFF, 0xFF),
        ),
    };

    let (bg, text_color, brd_width) = match (open, status) {
        (true, _) => (open_bg, open_fg, 1.0),
        (false, button::Status::Hovered | button::Status::Pressed) => (hover_bg, fg, 1.0),
        (false, _) => (idle_bg, fg, 0.0),
    };

    button::Style {
        background: Some(Background::Color(bg)),
        text_color,
        border: Border {
            color: border_col,
            width: brd_width,
            radius: 4.0.into(),
        },
        ..button::Style::default()
    }
}

pub fn menu_popover(mode: ThemeMode) -> container::Style {
    let (bg, border) = match mode {
        ThemeMode::Dark => (
            Color::from_rgb8(0x1D, 0x22, 0x2B),
            Color::from_rgb8(0x5E, 0x6B, 0x82),
        ),
        ThemeMode::Light => (
            Color::from_rgb8(0xFF, 0xFF, 0xFF),
            Color::from_rgb8(0x94, 0xA3, 0xB8),
        ),
        ThemeMode::HighContrast => (
            Color::from_rgb8(0x0F, 0x13, 0x1A),
            Color::from_rgb8(0xFF, 0xFF, 0xFF),
        ),
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.5,
            radius: 6.0.into(),
        },
        // Avoid quad drop shadows under iced_tiny_skia 0.14: `Engine::draw_quad` composites
        // shadow pixmaps without `clip_mask`, causing cumulative darkening across partial-damage frames.
        shadow: Shadow::default(),
        ..container::Style::default()
    }
}

pub fn menu_item_button(mode: ThemeMode, status: button::Status) -> button::Style {
    let (idle_bg, hover_bg, hover_fg, fg) = match mode {
        ThemeMode::Dark => (
            Color::from_rgb8(0x1D, 0x22, 0x2B),
            Color::from_rgb8(0x2E, 0x3B, 0x4E),
            Color::from_rgb8(0xEC, 0xEF, 0xF4),
            Color::from_rgb8(0xD8, 0xDE, 0xE9),
        ),
        ThemeMode::Light => (
            Color::from_rgb8(0xFF, 0xFF, 0xFF),
            Color::from_rgb8(0xE0, 0xF2, 0xFE),
            Color::from_rgb8(0x03, 0x69, 0xA1),
            Color::from_rgb8(0x0F, 0x17, 0x2A),
        ),
        ThemeMode::HighContrast => (
            Color::from_rgb8(0x0F, 0x13, 0x1A),
            Color::from_rgb8(0x00, 0xFF, 0xFF),
            Color::from_rgb8(0x00, 0x00, 0x00),
            Color::from_rgb8(0xFF, 0xFF, 0xFF),
        ),
    };
    // Always paint an opaque quad (even when inactive/disabled) so hover transitions keep
    // `layer.quads` indices stable and avoid cascading partial-damage redraws on Linux softbuffer.
    let (bg, text_color) = match status {
        button::Status::Disabled => (idle_bg, fg.scale_alpha(0.4)),
        button::Status::Hovered | button::Status::Pressed => (hover_bg, hover_fg),
        button::Status::Active => (idle_bg, fg),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color,
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 4.0.into(),
        },
        ..button::Style::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menu_styles_avoid_shadows_and_keep_opaque_backgrounds_for_partial_damage() {
        let modes = [ThemeMode::Dark, ThemeMode::Light, ThemeMode::HighContrast];
        let statuses = [
            button::Status::Active,
            button::Status::Hovered,
            button::Status::Pressed,
            button::Status::Disabled,
        ];
        for mode in modes {
            assert_eq!(menu_popover(mode).shadow.color.a, 0.0);
            assert_eq!(pick_list_menu_style(mode).shadow.color.a, 0.0);
            for status in statuses {
                assert!(menu_item_button(mode, status).background.is_some());
                assert!(
                    menu_trigger_button(mode, false, status)
                        .background
                        .is_some()
                );
                assert!(menu_trigger_button(mode, true, status).background.is_some());
                assert!(subtle_button(mode, false, status).background.is_some());
                assert!(subtle_button(mode, true, status).background.is_some());
                assert!(pill_button(mode, false, status).background.is_some());
                assert!(pill_button(mode, true, status).background.is_some());
            }
        }
    }
}
