use iced::advanced::image::{FilterMethod, Handle, Image as CoreImage};
use iced::mouse;
use iced::widget::canvas;
use iced::{Point, Rectangle, Renderer, Size, Theme};
use noto_sans_mono_bitmap::{
    FontWeight, RasterHeight, RasterizedChar, get_raster, get_raster_width,
};
use nybble_core::{ByteSource, DiffKind, EditMode};
use nybble_formats::{ColorTag, RegionSpan};
use serde::{Deserialize, Serialize};

use crate::theme::{GridPalette, ThemeMode};

const BASE_ROW_H: usize = 20;
const BASE_PAD_X: usize = 10;
const BASE_PAD_Y: usize = 6;
const HEX_OFFSET_COLS: usize = 16; // 16 hex digits for 64-bit offsets
const DEC_OFFSET_COLS: usize = 20; // up to 20 decimal digits for 64-bit offsets

/// Active editing pane inside the hex grid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActivePane {
    #[default]
    Hex,
    Ascii,
}

/// Selectable text-column decoding for the right-hand pane of the hex grid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TextEncoding {
    #[default]
    Ascii,
    Latin1,
    Utf16Le,
    Utf16Be,
    Ebcdic,
}

impl TextEncoding {
    pub const ALL: &'static [Self] = &[
        Self::Ascii,
        Self::Latin1,
        Self::Utf16Le,
        Self::Utf16Be,
        Self::Ebcdic,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Ascii => "ASCII",
            Self::Latin1 => "Latin-1",
            Self::Utf16Le => "UTF-16LE",
            Self::Utf16Be => "UTF-16BE",
            Self::Ebcdic => "EBCDIC",
        }
    }

    pub fn header_label(self) -> &'static str {
        match self {
            Self::Ascii => "ASCII",
            Self::Latin1 => "LATIN-1",
            Self::Utf16Le => "UTF-16LE",
            Self::Utf16Be => "UTF-16BE",
            Self::Ebcdic => "EBCDIC",
        }
    }
}

/// Palette color tag for persistent range bookmarks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BookmarkColor {
    #[default]
    Amber,
    Blue,
    Green,
    Rose,
    Violet,
}

impl BookmarkColor {
    pub const ALL: &'static [Self] = &[
        Self::Amber,
        Self::Blue,
        Self::Green,
        Self::Rose,
        Self::Violet,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Amber => "Amber",
            Self::Blue => "Blue",
            Self::Green => "Green",
            Self::Rose => "Rose",
            Self::Violet => "Violet",
        }
    }

    pub fn marker_rgb(self) -> [u8; 3] {
        match self {
            Self::Amber => [245, 180, 65],
            Self::Blue => [86, 174, 248],
            Self::Green => [88, 206, 138],
            Self::Rose => [236, 108, 136],
            Self::Violet => [174, 132, 246],
        }
    }

    pub fn tint_rgba(self, dark_theme: bool) -> [u8; 4] {
        let [r, g, b] = self.marker_rgb();
        let alpha = if dark_theme { 44 } else { 38 };
        [r, g, b, alpha]
    }
}

/// Range-based colored bookmark highlight overlay passed to the hex grid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BookmarkOverlay {
    pub start: u64,
    pub end_inclusive: u64,
    pub color: BookmarkColor,
}

/// Selectable monospace font size preset for the CPU-rendered hex grid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HexFontSize {
    #[default]
    Normal,
    Medium,
    Large,
}

impl HexFontSize {
    pub const ALL: &'static [Self] = &[Self::Normal, Self::Medium, Self::Large];

    pub fn label(self) -> &'static str {
        match self {
            Self::Normal => "Normal (100%)",
            Self::Medium => "Medium (125%)",
            Self::Large => "Large (150%)",
        }
    }

    pub fn zoom_in(self) -> Self {
        match self {
            Self::Normal => Self::Medium,
            Self::Medium | Self::Large => Self::Large,
        }
    }

    pub fn zoom_out(self) -> Self {
        match self {
            Self::Normal | Self::Medium => Self::Normal,
            Self::Large => Self::Medium,
        }
    }

    pub fn zoom_factor(self) -> f32 {
        match self {
            Self::Normal => 1.0,
            Self::Medium => 1.25,
            Self::Large => 1.5,
        }
    }

    pub fn pixel_raster(self, render_scale: u32) -> RasterHeight {
        if render_scale >= 2 || self != Self::Normal {
            RasterHeight::Size32
        } else {
            RasterHeight::Size16
        }
    }

    pub fn logical_row_height(self) -> f32 {
        BASE_ROW_H as f32 * self.zoom_factor()
    }

    pub fn logical_pad_y(self) -> f32 {
        BASE_PAD_Y as f32 * self.zoom_factor()
    }

    pub fn pixel_metrics(self, render_scale: u32) -> (RasterHeight, usize, usize, usize) {
        if render_scale >= 2 || self != Self::Normal {
            (
                RasterHeight::Size32,
                BASE_ROW_H * 2,
                BASE_PAD_X * 2,
                BASE_PAD_Y * 2,
            )
        } else {
            (RasterHeight::Size16, BASE_ROW_H, BASE_PAD_X, BASE_PAD_Y)
        }
    }
}

/// Configuration for the CPU-rasterized hex grid viewport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HexGridConfig {
    pub bytes_per_row: usize,
    pub byte_group: usize,
    pub base_address: u64,
    pub decimal_offsets: bool,
    pub text_encoding: TextEncoding,
    pub lowercase_hex: bool,
    pub dim_null_bytes: bool,
    pub show_structure_tints: bool,
    pub show_text_column: bool,
    pub font_size: HexFontSize,
    pub visible_rows: usize,
    pub render_scale: u32,
    pub cell_w: usize,
    pub cell_h: usize,
    pub row_height: usize,
    pub pad_x: usize,
    pub pad_y: usize,
}

impl HexGridConfig {
    pub fn with_scale(bytes_per_row: usize, visible_rows: usize, render_scale: u32) -> Self {
        Self::with_scale_and_font(
            bytes_per_row,
            visible_rows,
            render_scale,
            HexFontSize::Normal,
        )
    }

    pub fn with_scale_and_font(
        bytes_per_row: usize,
        visible_rows: usize,
        render_scale: u32,
        font_size: HexFontSize,
    ) -> Self {
        let scale = if render_scale >= 2 { 2u32 } else { 1u32 };
        let (raster_h, row_height, pad_x, pad_y) = font_size.pixel_metrics(scale);
        let cell_w = get_raster_width(FontWeight::Regular, raster_h);
        Self {
            bytes_per_row,
            byte_group: 1,
            base_address: 0,
            decimal_offsets: false,
            text_encoding: TextEncoding::Ascii,
            lowercase_hex: false,
            dim_null_bytes: true,
            show_structure_tints: true,
            show_text_column: true,
            font_size,
            visible_rows: visible_rows.max(1),
            render_scale: scale,
            cell_w,
            cell_h: raster_h.val(),
            row_height,
            pad_x,
            pad_y,
        }
    }

    pub fn with_preserved_flags(
        &self,
        bytes_per_row: usize,
        visible_rows: usize,
        render_scale: u32,
    ) -> Self {
        let mut next =
            Self::with_scale_and_font(bytes_per_row, visible_rows, render_scale, self.font_size);
        next.decimal_offsets = self.decimal_offsets;
        next.byte_group = self.effective_byte_group();
        next.base_address = self.base_address;
        next.text_encoding = self.text_encoding;
        next.lowercase_hex = self.lowercase_hex;
        next.dim_null_bytes = self.dim_null_bytes;
        next.show_structure_tints = self.show_structure_tints;
        next.show_text_column = self.show_text_column;
        next
    }

    /// Validated byte grouping (`1`, `2`, `4`, or `8`).
    pub fn effective_byte_group(&self) -> usize {
        match self.byte_group {
            1 | 2 | 4 | 8 => self.byte_group,
            _ => 1,
        }
    }

    /// Computes how many data rows fit comfortably inside `avail_logical_height` pixels
    /// at the given font size preset.
    pub fn rows_for_height_with_font(avail_logical_height: f32, font_size: HexFontSize) -> usize {
        let pad_y = font_size.logical_pad_y();
        let row_h = font_size.logical_row_height();
        let usable = avail_logical_height - (pad_y * 2.0);
        let total_rows = (usable / row_h).floor() as isize;
        // Subtract 1 for the header row
        (total_rows - 1).clamp(8, 120) as usize
    }

    /// Number of monospace columns reserved for row offset/address labels.
    pub fn offset_cols(&self) -> usize {
        if self.decimal_offsets {
            DEC_OFFSET_COLS
        } else {
            HEX_OFFSET_COLS
        }
    }

    /// Column index where hex bytes begin (`OFFSET | `).
    pub fn hex_start_col(&self) -> usize {
        self.offset_cols() + 3
    }

    /// Column index of byte `i` within a row in the hex pane.
    pub fn hex_byte_col(&self, i: usize) -> usize {
        let g = self.effective_byte_group();
        let group_gaps = i / g;
        let mid_gap = if self.bytes_per_row >= 16 && i >= self.bytes_per_row / 2 {
            1
        } else {
            0
        };
        self.hex_start_col() + i * 2 + group_gaps + mid_gap
    }

    /// Column index where the ASCII pane begins.
    pub fn ascii_start_col(&self) -> usize {
        let g = self.effective_byte_group();
        let group_count = self.bytes_per_row.div_ceil(g);
        let extra_mid = if self.bytes_per_row >= 16 { 1 } else { 0 };
        self.hex_start_col() + self.bytes_per_row * 2 + group_count + extra_mid + 2
    }

    /// Total monospace character columns needed for the grid.
    pub fn total_cols(&self) -> usize {
        if self.show_text_column {
            self.ascii_start_col() + self.bytes_per_row
        } else {
            self.ascii_start_col().saturating_sub(2)
        }
    }

    /// Logical widget dimensions (for the active `font_size`, independent of HiDPI `render_scale`).
    pub fn logical_dimensions(&self) -> (f32, f32) {
        let base_cell_w = get_raster_width(FontWeight::Regular, RasterHeight::Size16);
        let base_w = (BASE_PAD_X * 2 + self.total_cols() * base_cell_w) as f32;
        let base_h = (BASE_PAD_Y * 2 + (self.visible_rows + 1) * BASE_ROW_H) as f32;
        let z = self.font_size.zoom_factor();
        (base_w * z, base_h * z)
    }

    /// Physical pixel width & height of the rasterized RGBA8 buffer.
    pub fn pixel_dimensions(&self) -> (u32, u32) {
        let w = (self.pad_x * 2 + self.total_cols() * self.cell_w) as u32;
        let h = (self.pad_y * 2 + (self.visible_rows + 1) * self.row_height) as u32;
        (w, h)
    }
}

/// Diff highlight overlay range in a rendered hex grid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiffSpan {
    pub start: u64,
    pub end: u64,
    pub kind: DiffKind,
}

/// Overlay slices and palette passed to [`HexGridRenderer::render_with_overlays`].
#[derive(Debug, Clone, Copy)]
pub struct GridOverlays<'a> {
    pub diff_spans: &'a [DiffSpan],
    pub dirty_ranges: &'a [(u64, u64)],
    pub bookmarks: &'a [BookmarkOverlay],
    pub palette: GridPalette,
}

impl Default for GridOverlays<'_> {
    fn default() -> Self {
        Self {
            diff_spans: &[],
            dirty_ranges: &[],
            bookmarks: &[],
            palette: GridPalette::for_mode(ThemeMode::Dark),
        }
    }
}

/// Interactive state passed to [`HexGridRenderer`].
#[derive(Debug, Clone, Copy)]
pub struct HexGridState {
    pub top_row: u64,
    pub cursor: u64,
    pub selection: Option<(u64, u64)>,
    pub active_pane: ActivePane,
    pub nibble_low: bool,
    pub edit_mode: EditMode,
}

/// Output RGBA8 handle for one rendered frame.
#[derive(Debug, Clone)]
pub struct RenderedGrid {
    pub width: u32,
    pub height: u32,
    pub logical_width: f32,
    pub logical_height: f32,
    pub render_scale: u32,
    pub handle: Handle,
}

impl RenderedGrid {
    /// Returns the raw RGBA8 pixel slice stored inside the image handle.
    pub fn pixels(&self) -> &[u8] {
        match &self.handle {
            Handle::Rgba { pixels, .. } => pixels.as_ref(),
            _ => &[],
        }
    }
}

struct GlyphSet {
    regular: Vec<Option<RasterizedChar>>,
    bold: Vec<Option<RasterizedChar>>,
}

impl GlyphSet {
    fn new(raster_h: RasterHeight) -> Self {
        let mut regular = vec![None; 256];
        let mut bold = vec![None; 256];
        for code in (0x20u8..=0x7Eu8).chain(0xA0u8..=0xFFu8) {
            let ch = code as char;
            regular[code as usize] = get_raster(ch, FontWeight::Regular, raster_h);
            bold[code as usize] = get_raster(ch, FontWeight::Bold, raster_h);
        }
        Self { regular, bold }
    }

    #[inline]
    fn glyph(&self, ch: u8, is_bold: bool) -> Option<&RasterizedChar> {
        let table = if is_bold { &self.bold } else { &self.regular };
        table.get(ch as usize).and_then(|g| g.as_ref())
    }
}

/// Pre-rasterized ASCII glyph atlas at `Size16` (1x Normal) and `Size32` (2x HiDPI / Zoomed).
pub struct GlyphAtlas {
    scale_1x: GlyphSet,
    scale_2x: GlyphSet,
}

impl GlyphAtlas {
    pub fn new() -> Self {
        Self {
            scale_1x: GlyphSet::new(RasterHeight::Size16),
            scale_2x: GlyphSet::new(RasterHeight::Size32),
        }
    }

    #[inline]
    fn glyph(&self, ch: u8, is_bold: bool, raster_h: RasterHeight) -> Option<&RasterizedChar> {
        match raster_h {
            RasterHeight::Size16 => self.scale_1x.glyph(ch, is_bold),
            RasterHeight::Size32 => self.scale_2x.glyph(ch, is_bold),
        }
    }
}

impl Default for GlyphAtlas {
    fn default() -> Self {
        Self::new()
    }
}

/// Pure CPU RGBA8 software renderer for the virtualized hex + ASCII viewport.
pub struct HexGridRenderer {
    atlas: GlyphAtlas,
    scratch: Vec<u8>,
    /// Bytes of the visible window, valid only where `readable` says so.
    row_buf: Vec<u8>,
    readable: Vec<bool>,
    window_span_indices: Vec<usize>,
    window_diff_indices: Vec<usize>,
}

impl HexGridRenderer {
    pub fn new() -> Self {
        Self {
            atlas: GlyphAtlas::new(),
            scratch: Vec::new(),
            row_buf: Vec::new(),
            readable: Vec::new(),
            window_span_indices: Vec::new(),
            window_diff_indices: Vec::new(),
        }
    }

    pub fn render(
        &mut self,
        source: &dyn ByteSource,
        spans: &[RegionSpan],
        config: &HexGridConfig,
        state: &HexGridState,
    ) -> RenderedGrid {
        self.render_with_overlays(source, spans, GridOverlays::default(), config, state)
    }

    #[cfg(test)]
    pub fn render_with_diff(
        &mut self,
        source: &dyn ByteSource,
        spans: &[RegionSpan],
        diff_spans: &[DiffSpan],
        config: &HexGridConfig,
        state: &HexGridState,
    ) -> RenderedGrid {
        self.render_with_overlays(
            source,
            spans,
            GridOverlays {
                diff_spans,
                ..GridOverlays::default()
            },
            config,
            state,
        )
    }

    pub fn render_with_overlays(
        &mut self,
        source: &dyn ByteSource,
        spans: &[RegionSpan],
        overlays: GridOverlays<'_>,
        config: &HexGridConfig,
        state: &HexGridState,
    ) -> RenderedGrid {
        let palette = overlays.palette;
        let diff_spans = overlays.diff_spans;
        let (width, height) = config.pixel_dimensions();
        let (logical_width, logical_height) = config.logical_dimensions();
        let w = width as usize;
        let h = height as usize;
        let raster_h = config.font_size.pixel_raster(config.render_scale);
        let scale = if raster_h == RasterHeight::Size32 {
            2usize
        } else {
            1usize
        };
        let byte_len = w * h * 4;
        self.scratch.resize(byte_len, 0);

        fill_solid(&mut self.scratch, palette.bg);

        let header_h = config.pad_y + config.row_height;
        fill_rect(
            &mut self.scratch,
            w,
            h,
            0,
            0,
            w,
            header_h,
            palette.header_bg,
        );
        fill_rect(
            &mut self.scratch,
            w,
            h,
            0,
            header_h.saturating_sub(scale),
            w,
            scale,
            palette.border,
        );

        let text_y_off = (config.row_height.saturating_sub(config.cell_h)) / 2;
        let header_y = config.pad_y + text_y_off;

        // Draw header labels
        let offset_hdr = match (config.base_address != 0, config.decimal_offsets) {
            (true, true) => "VADDR (DEC)",
            (true, false) => "VADDR (HEX)",
            (false, true) => "OFFSET (DEC)",
            (false, false) => "OFFSET (HEX)",
        };
        self.draw_str(
            w,
            h,
            config.pad_x,
            header_y,
            offset_hdr,
            palette.header_title,
            true,
            config.cell_w,
            raster_h,
        );
        let hex_digits = if config.lowercase_hex {
            HEX_LOWER
        } else {
            HEX_UPPER
        };
        for i in 0..config.bytes_per_row {
            let hx = config.pad_x + config.hex_byte_col(i) * config.cell_w;
            let label = [hex_digits[i >> 4], hex_digits[i & 0x0F]];
            let s = std::str::from_utf8(&label).unwrap_or("00");
            self.draw_str(
                w,
                h,
                hx,
                header_y,
                s,
                palette.header_col,
                true,
                config.cell_w,
                raster_h,
            );
        }
        if config.show_text_column {
            let ascii_hdr_x = config.pad_x + config.ascii_start_col() * config.cell_w;
            self.draw_str(
                w,
                h,
                ascii_hdr_x,
                header_y,
                config.text_encoding.header_label(),
                palette.header_title,
                true,
                config.cell_w,
                raster_h,
            );
        }

        // Vertical separator lines
        let sep1_x = (config.pad_x + (config.hex_start_col().saturating_sub(1)) * config.cell_w)
            .saturating_sub(2 * scale);
        fill_rect(
            &mut self.scratch,
            w,
            h,
            sep1_x,
            0,
            scale,
            h,
            palette.separator,
        );
        if config.show_text_column {
            let sep2_x = (config.pad_x
                + (config.ascii_start_col().saturating_sub(1)) * config.cell_w)
                .saturating_sub(2 * scale);
            fill_rect(
                &mut self.scratch,
                w,
                h,
                sep2_x,
                0,
                scale,
                h,
                palette.separator,
            );
        }

        // Fetch only the visible byte window
        let doc_len = source.len();
        let start_offset = state.top_row.saturating_mul(config.bytes_per_row as u64);
        let window_bytes = config.visible_rows * config.bytes_per_row;
        let fetch_bytes = window_bytes
            + usize::from(matches!(
                config.text_encoding,
                TextEncoding::Utf16Le | TextEncoding::Utf16Be
            ));
        self.row_buf.resize(fetch_bytes, 0);
        read_window(source, start_offset, &mut self.row_buf, &mut self.readable);

        let sel_norm = state
            .selection
            .map(|(a, b)| if a <= b { (a, b) } else { (b, a) });
        let win_end = start_offset
            .saturating_add(window_bytes as u64)
            .min(doc_len);
        let span_upper = spans.partition_point(|s| s.start < win_end);
        self.window_span_indices.clear();
        for (idx, span) in spans[..span_upper].iter().enumerate() {
            if span.end > start_offset {
                self.window_span_indices.push(idx);
            }
        }
        let diff_upper = diff_spans.partition_point(|d| d.start <= win_end);
        self.window_diff_indices.clear();
        for (idx, d) in diff_spans[..diff_upper].iter().enumerate() {
            if d.end >= start_offset {
                self.window_diff_indices.push(idx);
            }
        }

        let has_eof_marker = (state.edit_mode == EditMode::Insert && state.cursor == doc_len)
            || diff_marker_color(diff_spans, &self.window_diff_indices, doc_len, &palette)
                .is_some();

        for row in 0..config.visible_rows {
            let row_offset = start_offset.saturating_add((row * config.bytes_per_row) as u64);
            if row_offset > doc_len
                || (row_offset == doc_len && !has_eof_marker && !(doc_len == 0 && row == 0))
            {
                break;
            }
            let row_y = header_h + row * config.row_height;
            let glyph_y = row_y + text_y_off;

            // Subtle zebra striping
            if row % 2 == 1 {
                fill_rect(
                    &mut self.scratch,
                    w,
                    h,
                    0,
                    row_y,
                    w,
                    config.row_height,
                    palette.zebra_bg,
                );
            }

            // Bookmark row gutter bar
            if has_row_bookmark(
                overlays.bookmarks,
                row_offset,
                config.bytes_per_row as u64,
                doc_len,
            ) {
                fill_rect(
                    &mut self.scratch,
                    w,
                    h,
                    scale,
                    row_y + scale,
                    3 * scale,
                    config.row_height.saturating_sub(2 * scale),
                    palette.bookmark_marker,
                );
            }

            // Highlight active row offset
            let cursor_in_row = state.cursor >= row_offset
                && state.cursor < row_offset + config.bytes_per_row as u64;
            let display_off = row_offset.wrapping_add(config.base_address);
            let off_str = if config.decimal_offsets {
                format!("{display_off:020}")
            } else if config.lowercase_hex {
                format!("{display_off:016x}")
            } else {
                format!("{display_off:016X}")
            };
            let off_color = if cursor_in_row {
                palette.offset_active
            } else {
                palette.offset
            };
            self.draw_str(
                w,
                h,
                config.pad_x,
                glyph_y,
                &off_str,
                off_color,
                cursor_in_row,
                config.cell_w,
                raster_h,
            );

            let row_slice_start = row * config.bytes_per_row;
            let grp = config.effective_byte_group();
            for col in 0..config.bytes_per_row {
                let byte_idx = row_slice_start + col;
                let byte_off = row_offset + col as u64;
                let is_eof = byte_off >= doc_len;

                let hex_x = config.pad_x + config.hex_byte_col(col) * config.cell_w;
                let asc_x = config.pad_x + (config.ascii_start_col() + col) * config.cell_w;
                let hex_w = config.cell_w * 2;
                let asc_w = config.cell_w;
                let pad_left = if col % grp == 0 { scale } else { 0 };
                let pad_right = if (col + 1) % grp == 0 || col + 1 == config.bytes_per_row {
                    scale
                } else {
                    0
                };
                let hex_bg_x = hex_x - pad_left;
                let hex_bg_w = hex_w + pad_left + pad_right;

                if is_eof {
                    if let Some(marker) =
                        diff_marker_color(diff_spans, &self.window_diff_indices, byte_off, &palette)
                    {
                        fill_rect(
                            &mut self.scratch,
                            w,
                            h,
                            hex_x.saturating_sub(scale),
                            row_y + scale,
                            2 * scale,
                            config.row_height.saturating_sub(2 * scale),
                            marker,
                        );
                        if config.show_text_column {
                            fill_rect(
                                &mut self.scratch,
                                w,
                                h,
                                asc_x,
                                row_y + scale,
                                (2 * scale).min(asc_w),
                                config.row_height.saturating_sub(2 * scale),
                                marker,
                            );
                        }
                    }
                    if byte_off == state.cursor && state.edit_mode == EditMode::Insert {
                        fill_rect(
                            &mut self.scratch,
                            w,
                            h,
                            hex_x,
                            row_y + 2 * scale,
                            2 * scale,
                            config.row_height.saturating_sub(4 * scale),
                            palette.insert_caret,
                        );
                    }
                    continue;
                }

                let is_dirty = is_dirty_offset(overlays.dirty_ranges, byte_off);
                let bm_color = bookmark_at_offset(overlays.bookmarks, byte_off);
                let dark_theme = palette.bg[0] < 128;

                // 1. Quiet pastel format background tint
                if config.show_structure_tints
                    && let Some(tint) =
                        deepest_span_tint(spans, &self.window_span_indices, byte_off, &palette)
                {
                    blend_rect(
                        &mut self.scratch,
                        w,
                        h,
                        hex_bg_x,
                        row_y + scale,
                        hex_bg_w,
                        config.row_height - 2 * scale,
                        tint,
                    );
                    if config.show_text_column {
                        blend_rect(
                            &mut self.scratch,
                            w,
                            h,
                            asc_x,
                            row_y + scale,
                            asc_w,
                            config.row_height - 2 * scale,
                            tint,
                        );
                    }
                }

                // 1a. Dirty-byte highlight (unsaved edits)
                if is_dirty {
                    blend_rect(
                        &mut self.scratch,
                        w,
                        h,
                        hex_bg_x,
                        row_y + scale,
                        hex_bg_w,
                        config.row_height - 2 * scale,
                        palette.dirty_tint,
                    );
                    if config.show_text_column {
                        blend_rect(
                            &mut self.scratch,
                            w,
                            h,
                            asc_x,
                            row_y + scale,
                            asc_w,
                            config.row_height - 2 * scale,
                            palette.dirty_tint,
                        );
                    }
                    fill_rect(
                        &mut self.scratch,
                        w,
                        h,
                        hex_x,
                        row_y + config.row_height - 2 * scale,
                        hex_w,
                        scale,
                        palette.dirty_underline,
                    );
                }

                // 1b. Binary diff overlay tint & zero-width insert/delete marker
                if let Some(dtint) =
                    diff_span_tint(diff_spans, &self.window_diff_indices, byte_off, &palette)
                {
                    blend_rect(
                        &mut self.scratch,
                        w,
                        h,
                        hex_bg_x,
                        row_y + scale,
                        hex_bg_w,
                        config.row_height - 2 * scale,
                        dtint,
                    );
                    if config.show_text_column {
                        blend_rect(
                            &mut self.scratch,
                            w,
                            h,
                            asc_x,
                            row_y + scale,
                            asc_w,
                            config.row_height - 2 * scale,
                            dtint,
                        );
                    }
                }
                if let Some(marker) =
                    diff_marker_color(diff_spans, &self.window_diff_indices, byte_off, &palette)
                {
                    fill_rect(
                        &mut self.scratch,
                        w,
                        h,
                        hex_x.saturating_sub(scale),
                        row_y + scale,
                        2 * scale,
                        config.row_height.saturating_sub(2 * scale),
                        marker,
                    );
                    if config.show_text_column {
                        fill_rect(
                            &mut self.scratch,
                            w,
                            h,
                            asc_x,
                            row_y + scale,
                            (2 * scale).min(asc_w),
                            config.row_height.saturating_sub(2 * scale),
                            marker,
                        );
                    }
                }

                // 1c. Bookmark range tint & top accent bar
                if let Some(bm_col) = bm_color {
                    let marker = bm_col.marker_rgb();
                    blend_rect(
                        &mut self.scratch,
                        w,
                        h,
                        hex_bg_x,
                        row_y + scale,
                        hex_bg_w,
                        config.row_height - 2 * scale,
                        bm_col.tint_rgba(dark_theme),
                    );
                    if config.show_text_column {
                        blend_rect(
                            &mut self.scratch,
                            w,
                            h,
                            asc_x,
                            row_y + scale,
                            asc_w,
                            config.row_height - 2 * scale,
                            bm_col.tint_rgba(dark_theme),
                        );
                    }
                    fill_rect(
                        &mut self.scratch,
                        w,
                        h,
                        hex_x,
                        row_y + scale,
                        hex_w,
                        2 * scale,
                        [marker[0], marker[1], marker[2], 255],
                    );
                }

                // 2. Selection highlight
                let is_selected = sel_norm.is_some_and(|(s, e)| byte_off >= s && byte_off <= e);
                if is_selected {
                    blend_rect(
                        &mut self.scratch,
                        w,
                        h,
                        hex_bg_x,
                        row_y + scale,
                        hex_bg_w,
                        config.row_height - 2 * scale,
                        palette.selection_tint,
                    );
                    if config.show_text_column {
                        blend_rect(
                            &mut self.scratch,
                            w,
                            h,
                            asc_x,
                            row_y + scale,
                            asc_w,
                            config.row_height - 2 * scale,
                            palette.selection_tint,
                        );
                    }
                }

                // 3. Cursor highlight (active pane solid accent, mirror pane outline)
                let is_cursor = byte_off == state.cursor;
                if is_cursor {
                    let active_bg = if state.edit_mode == EditMode::Insert {
                        palette.cursor_ins_bg
                    } else {
                        palette.cursor_ovr_bg
                    };
                    let mirror_bg = palette.cursor_mirror_bg;
                    let effective_pane = if config.show_text_column {
                        state.active_pane
                    } else {
                        ActivePane::Hex
                    };
                    match effective_pane {
                        ActivePane::Hex => {
                            blend_rect(
                                &mut self.scratch,
                                w,
                                h,
                                hex_bg_x,
                                row_y + scale,
                                hex_bg_w,
                                config.row_height - 2 * scale,
                                active_bg,
                            );
                            let nib_x = if state.nibble_low {
                                hex_x + config.cell_w
                            } else {
                                hex_x
                            };
                            fill_rect(
                                &mut self.scratch,
                                w,
                                h,
                                nib_x,
                                row_y + config.row_height - 3 * scale,
                                config.cell_w,
                                2 * scale,
                                palette.nibble_underline,
                            );
                            if config.show_text_column {
                                blend_rect(
                                    &mut self.scratch,
                                    w,
                                    h,
                                    asc_x,
                                    row_y + scale,
                                    asc_w,
                                    config.row_height - 2 * scale,
                                    mirror_bg,
                                );
                            }
                        }
                        ActivePane::Ascii => {
                            if config.show_text_column {
                                blend_rect(
                                    &mut self.scratch,
                                    w,
                                    h,
                                    asc_x,
                                    row_y + scale,
                                    asc_w,
                                    config.row_height - 2 * scale,
                                    active_bg,
                                );
                            }
                            blend_rect(
                                &mut self.scratch,
                                w,
                                h,
                                hex_bg_x,
                                row_y + scale,
                                hex_bg_w,
                                config.row_height - 2 * scale,
                                mirror_bg,
                            );
                        }
                    }
                }

                // 4. Glyphs (hex pair + optional text column)
                if !self.readable[byte_idx] {
                    // There is no byte to show, so the text column stays blank.
                    let color = if is_cursor {
                        palette.cursor_text
                    } else {
                        palette.byte_zero
                    };
                    self.draw_str(
                        w,
                        h,
                        hex_x,
                        glyph_y,
                        "--",
                        color,
                        is_cursor,
                        config.cell_w,
                        raster_h,
                    );
                    continue;
                }
                let b = self.row_buf[byte_idx];
                let hex_color = if is_cursor {
                    palette.cursor_text
                } else if is_dirty {
                    palette.dirty_text
                } else if b == 0x00 {
                    if config.dim_null_bytes {
                        palette.byte_zero
                    } else {
                        palette.byte_other
                    }
                } else if b == 0xFF {
                    palette.byte_ff
                } else if (0x20..=0x7E).contains(&b) {
                    palette.byte_ascii
                } else {
                    palette.byte_other
                };

                self.draw_char(
                    w,
                    h,
                    hex_x,
                    glyph_y,
                    hex_digits[(b >> 4) as usize],
                    hex_color,
                    is_cursor || is_dirty,
                    raster_h,
                );
                self.draw_char(
                    w,
                    h,
                    hex_x + config.cell_w,
                    glyph_y,
                    hex_digits[(b & 0x0F) as usize],
                    hex_color,
                    is_cursor || is_dirty,
                    raster_h,
                );

                if config.show_text_column {
                    let next_b = (self.readable.get(byte_idx + 1) == Some(&true))
                        .then(|| self.row_buf[byte_idx + 1]);
                    let (text_ch, text_printable) =
                        decode_text_cell(config.text_encoding, byte_off, b, next_b, doc_len);
                    let asc_color = if text_printable {
                        if is_dirty && !is_cursor {
                            palette.dirty_text
                        } else {
                            palette.ascii_text
                        }
                    } else {
                        palette.ascii_dot
                    };
                    self.draw_char(
                        w,
                        h,
                        asc_x,
                        glyph_y,
                        text_ch,
                        asc_color,
                        is_cursor || is_dirty,
                        raster_h,
                    );
                }
            }
        }

        let handle = Handle::from_rgba(width, height, self.scratch.clone());
        RenderedGrid {
            width,
            height,
            logical_width,
            logical_height,
            render_scale: config.render_scale,
            handle,
        }
    }

    /// Maps local logical widget coordinates `(x, y)` to a byte offset and clicked pane.
    pub fn hit_test(
        &self,
        logical_x: f32,
        logical_y: f32,
        config: &HexGridConfig,
        top_row: u64,
        doc_len: u64,
    ) -> Option<(u64, ActivePane)> {
        if logical_x < 0.0 || logical_y < 0.0 {
            return None;
        }
        let (pw, ph) = config.pixel_dimensions();
        let (lw, lh) = config.logical_dimensions();
        let x = logical_x * (pw as f32 / lw.max(1.0));
        let y = logical_y * (ph as f32 / lh.max(1.0));

        let header_h = (config.pad_y + config.row_height) as f32;
        if y < header_h {
            return None;
        }
        if doc_len == 0 {
            return Some((0, ActivePane::Hex));
        }
        let row = ((y - header_h) / config.row_height as f32).floor() as u64;
        if row >= config.visible_rows as u64 {
            return None;
        }
        let row_offset = top_row
            .saturating_add(row)
            .saturating_mul(config.bytes_per_row as u64);
        if row_offset >= doc_len {
            return None;
        }

        let px = x as usize;
        let scale = if config.font_size.pixel_raster(config.render_scale) == RasterHeight::Size32 {
            2usize
        } else {
            1usize
        };
        for col in 0..config.bytes_per_row {
            let hx = config.pad_x + config.hex_byte_col(col) * config.cell_w;
            if px >= hx && px < hx + config.cell_w * 2 {
                let off = (row_offset + col as u64).min(doc_len - 1);
                return Some((off, ActivePane::Hex));
            }
        }
        if config.effective_byte_group() == 1 {
            for col in 0..config.bytes_per_row {
                let hx = config.pad_x + config.hex_byte_col(col) * config.cell_w;
                if px >= hx.saturating_sub(2 * scale) && px < hx + config.cell_w * 2 + 2 * scale {
                    let off = (row_offset + col as u64).min(doc_len - 1);
                    return Some((off, ActivePane::Hex));
                }
            }
        }

        if config.show_text_column {
            let ascii_x0 = config.pad_x + config.ascii_start_col() * config.cell_w;
            let ascii_x1 = ascii_x0 + config.bytes_per_row * config.cell_w;
            if px >= ascii_x0 && px < ascii_x1 {
                let col = (px - ascii_x0) / config.cell_w.max(1);
                let off = (row_offset + (col as u64).min(config.bytes_per_row as u64 - 1))
                    .min(doc_len - 1);
                return Some((off, ActivePane::Ascii));
            }
        }

        None
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_str(
        &mut self,
        buf_w: usize,
        buf_h: usize,
        x: usize,
        y: usize,
        text: &str,
        rgb: [u8; 3],
        bold: bool,
        cell_w: usize,
        raster_h: RasterHeight,
    ) {
        for (i, ch) in text.bytes().enumerate() {
            self.draw_char(buf_w, buf_h, x + i * cell_w, y, ch, rgb, bold, raster_h);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_char(
        &mut self,
        buf_w: usize,
        buf_h: usize,
        x: usize,
        y: usize,
        ch: u8,
        rgb: [u8; 3],
        bold: bool,
        raster_h: RasterHeight,
    ) {
        let Some(glyph) = self.atlas.glyph(ch, bold, raster_h) else {
            return;
        };
        let gw = glyph.width();
        let gh = glyph.height();
        let gpx = glyph.pixels();

        for gy in 0..gh {
            let py = y + gy;
            if py >= buf_h {
                break;
            }
            let row_base = py * buf_w;
            let glyph_row = gy * gw;
            for gx in 0..gw {
                let alpha = gpx[glyph_row + gx];
                if alpha == 0 {
                    continue;
                }
                let px = x + gx;
                if px >= buf_w {
                    break;
                }
                let dst = (row_base + px) * 4;
                if alpha == 255 {
                    self.scratch[dst] = rgb[0];
                    self.scratch[dst + 1] = rgb[1];
                    self.scratch[dst + 2] = rgb[2];
                    self.scratch[dst + 3] = 255;
                } else {
                    let a = alpha as u16;
                    let inv = 255 - a;
                    self.scratch[dst] =
                        ((rgb[0] as u16 * a + self.scratch[dst] as u16 * inv) / 255) as u8;
                    self.scratch[dst + 1] =
                        ((rgb[1] as u16 * a + self.scratch[dst + 1] as u16 * inv) / 255) as u8;
                    self.scratch[dst + 2] =
                        ((rgb[2] as u16 * a + self.scratch[dst + 2] as u16 * inv) / 255) as u8;
                    self.scratch[dst + 3] = 255;
                }
            }
        }
    }
}

impl Default for HexGridRenderer {
    fn default() -> Self {
        Self::new()
    }
}

type RightPressHandler<'a, Message> = Box<dyn Fn(Point, Point) -> Message + 'a>;

/// Interactive Iced Canvas displaying the pre-rendered RGBA8 hex grid and capturing pointer events.
pub struct HexGridCanvas<'a, Message> {
    pub grid: &'a RenderedGrid,
    pub on_press: Box<dyn Fn(Point) -> Message + 'a>,
    pub on_right_press: Option<RightPressHandler<'a, Message>>,
    pub on_drag: Box<dyn Fn(Point) -> Message + 'a>,
    pub on_scroll: Box<dyn Fn(f32) -> Message + 'a>,
    pub on_hover: Box<dyn Fn(Option<Point>) -> Message + 'a>,
}

#[derive(Default)]
pub struct HexCanvasState {
    dragging: bool,
    last_hover_bucket: Option<(i32, i32)>,
}

impl<Message> canvas::Program<Message> for HexGridCanvas<'_, Message> {
    type State = HexCanvasState;

    fn update(
        &self,
        state: &mut Self::State,
        event: &canvas::Event,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Option<canvas::Action<Message>> {
        match event {
            canvas::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) => {
                if let Some(pos) = cursor.position_in(bounds) {
                    state.dragging = true;
                    state.last_hover_bucket = None;
                    return Some(canvas::Action::publish((self.on_press)(pos)).and_capture());
                }
            }
            canvas::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Right)) => {
                if let (Some(handler), Some(local), Some(window_pos)) = (
                    self.on_right_press.as_ref(),
                    cursor.position_in(bounds),
                    cursor.position(),
                ) {
                    state.dragging = false;
                    state.last_hover_bucket = None;
                    return Some(canvas::Action::publish(handler(local, window_pos)).and_capture());
                }
            }
            canvas::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) => {
                if state.dragging {
                    state.dragging = false;
                    return Some(canvas::Action::capture());
                }
            }
            canvas::Event::Mouse(mouse::Event::CursorMoved { .. }) if state.dragging => {
                if let Some(pos) = cursor.position() {
                    let local = Point::new(pos.x - bounds.x, pos.y - bounds.y);
                    return Some(canvas::Action::publish((self.on_drag)(local)).and_capture());
                }
            }
            canvas::Event::Mouse(mouse::Event::CursorMoved { .. }) => {
                if let Some(pos) = cursor.position_in(bounds) {
                    let bucket = ((pos.x / 6.0) as i32, (pos.y / 10.0) as i32);
                    if state.last_hover_bucket != Some(bucket) {
                        state.last_hover_bucket = Some(bucket);
                        return Some(canvas::Action::publish((self.on_hover)(Some(pos))));
                    }
                } else if state.last_hover_bucket.take().is_some() {
                    return Some(canvas::Action::publish((self.on_hover)(None)));
                }
            }
            canvas::Event::Mouse(mouse::Event::CursorLeft) => {
                if state.last_hover_bucket.take().is_some() {
                    return Some(canvas::Action::publish((self.on_hover)(None)));
                }
            }
            canvas::Event::Mouse(mouse::Event::WheelScrolled { delta })
                if cursor.is_over(bounds) =>
            {
                let dy = match *delta {
                    mouse::ScrollDelta::Lines { y, .. } => y * 3.0,
                    mouse::ScrollDelta::Pixels { y, .. } => y / 20.0,
                };
                if dy.abs() > 0.001 {
                    return Some(canvas::Action::publish((self.on_scroll)(dy)).and_capture());
                }
            }
            _ => {}
        }
        None
    }

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let mut frame = canvas::Frame::new(renderer, bounds.size());
        let filter = if self.grid.render_scale >= 2
            || (self.grid.width as f32 - self.grid.logical_width).abs() > 0.5
        {
            FilterMethod::Linear
        } else {
            FilterMethod::Nearest
        };
        let img = CoreImage::new(self.grid.handle.clone())
            .filter_method(filter)
            .snap(true);
        frame.draw_image(
            Rectangle::new(
                Point::ORIGIN,
                Size::new(self.grid.logical_width, self.grid.logical_height),
            ),
            img,
        );
        vec![frame.into_geometry()]
    }
}

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Reads the bytes from `offset` on into `buf`, and marks those that could be read in `readable`.
/// The others keep what `buf` held before, which must not be shown.
///
/// Bytes are missing if the file was cut short on disk since it was opened, or if it holds fewer
/// than its size says, as files in `/sys` do. Unsaved edits can follow them, so reading goes on
/// behind each missing byte. After an I/O error it stops: more attempts could each take seconds.
fn read_window(source: &dyn ByteSource, offset: u64, buf: &mut [u8], readable: &mut Vec<bool>) {
    readable.clear();
    readable.resize(buf.len(), false);
    let promised = source.len().saturating_sub(offset).min(buf.len() as u64) as usize;
    let mut pos = 0;
    while pos < promised {
        let Ok(read) = source.read_at(offset + pos as u64, &mut buf[pos..promised]) else {
            break;
        };
        readable[pos..pos + read].fill(true);
        pos += read + 1;
    }
}

#[inline]
fn is_dirty_offset(dirty_ranges: &[(u64, u64)], offset: u64) -> bool {
    let idx = dirty_ranges.partition_point(|r| r.0 <= offset);
    idx > 0 && offset < dirty_ranges[idx - 1].1
}

#[inline]
fn has_row_bookmark(
    bookmarks: &[BookmarkOverlay],
    row_offset: u64,
    bpr: u64,
    doc_len: u64,
) -> bool {
    if row_offset >= doc_len {
        return false;
    }
    let row_end = row_offset.saturating_add(bpr).min(doc_len);
    bookmarks.iter().any(|bm| {
        bm.start <= bm.end_inclusive && bm.end_inclusive >= row_offset && bm.start < row_end
    })
}

#[inline]
fn bookmark_at_offset(bookmarks: &[BookmarkOverlay], offset: u64) -> Option<BookmarkColor> {
    bookmarks
        .iter()
        .rfind(|bm| offset >= bm.start && offset <= bm.end_inclusive)
        .map(|bm| bm.color)
}

fn decode_text_cell(
    encoding: TextEncoding,
    offset: u64,
    byte: u8,
    next_byte: Option<u8>,
    doc_len: u64,
) -> (u8, bool) {
    match encoding {
        TextEncoding::Ascii => {
            if (0x20..=0x7E).contains(&byte) {
                (byte, true)
            } else {
                (b'.', false)
            }
        }
        TextEncoding::Latin1 => match byte {
            0x20..=0x7E | 0xA1..=0xAC | 0xAE..=0xFF => (byte, true),
            0xA0 => (b' ', true),
            _ => (b'.', false),
        },
        TextEncoding::Utf16Le => decode_utf16_cell(offset, byte, next_byte, doc_len, false),
        TextEncoding::Utf16Be => decode_utf16_cell(offset, byte, next_byte, doc_len, true),
        TextEncoding::Ebcdic => {
            if let Some(ch) = ebcdic_cp037_to_latin1(byte) {
                (ch, true)
            } else {
                (b'.', false)
            }
        }
    }
}

fn decode_utf16_cell(
    offset: u64,
    byte: u8,
    next_byte: Option<u8>,
    doc_len: u64,
    big_endian: bool,
) -> (u8, bool) {
    if !offset.is_multiple_of(2) {
        return (b' ', false);
    }
    if offset + 1 >= doc_len {
        return (b'.', false);
    }
    let Some(second) = next_byte else {
        return (b'.', false);
    };
    let unit = if big_endian {
        u16::from_be_bytes([byte, second])
    } else {
        u16::from_le_bytes([byte, second])
    };
    match unit {
        0x20..=0x7E | 0xA1..=0xAC | 0xAE..=0xFF => (unit as u8, true),
        0xA0 => (b' ', true),
        _ => (b'.', false),
    }
}

fn ebcdic_cp037_to_latin1(b: u8) -> Option<u8> {
    let ch = match b {
        0x40 => b' ',
        0x4A => 0xA2,
        0x4B => b'.',
        0x4C => b'<',
        0x4D => b'(',
        0x4E => b'+',
        0x4F => b'|',
        0x50 => b'&',
        0x5A => b'!',
        0x5B => b'$',
        0x5C => b'*',
        0x5D => b')',
        0x5E => b';',
        0x5F => 0xAC,
        0x60 => b'-',
        0x61 => b'/',
        0x6A => 0xA6,
        0x6B => b',',
        0x6C => b'%',
        0x6D => b'_',
        0x6E => b'>',
        0x6F => b'?',
        0x79 => b'`',
        0x7A => b':',
        0x7B => b'#',
        0x7C => b'@',
        0x7D => b'\'',
        0x7E => b'=',
        0x7F => b'"',
        0x81..=0x89 => b'a' + (b - 0x81),
        0x91..=0x99 => b'j' + (b - 0x91),
        0xA1 => b'~',
        0xA2..=0xA9 => b's' + (b - 0xA2),
        0xB0 => b'^',
        0xBA => b'[',
        0xBB => b']',
        0xC0 => b'{',
        0xC1..=0xC9 => b'A' + (b - 0xC1),
        0xD0 => b'}',
        0xD1..=0xD9 => b'J' + (b - 0xD1),
        0xE0 => b'\\',
        0xE2..=0xE9 => b'S' + (b - 0xE2),
        0xF0..=0xF9 => b'0' + (b - 0xF0),
        _ => return None,
    };
    Some(ch)
}

fn deepest_span_tint(
    spans: &[RegionSpan],
    window_indices: &[usize],
    offset: u64,
    palette: &GridPalette,
) -> Option<[u8; 4]> {
    let mut best: Option<(std::cmp::Reverse<u64>, usize, ColorTag)> = None;
    for &idx in window_indices {
        let span = &spans[idx];
        if span.start > offset {
            break;
        }
        if offset < span.end {
            let key = (
                std::cmp::Reverse(span.end.saturating_sub(span.start)),
                span.depth,
            );
            let is_better = match best {
                None => true,
                Some((best_rev_len, best_depth, _)) => key > (best_rev_len, best_depth),
            };
            if is_better {
                best = Some((key.0, key.1, span.color));
            }
        }
    }
    best.map(|(_, _, c)| palette.span_tint(c))
}

fn diff_span_tint(
    diff_spans: &[DiffSpan],
    window_indices: &[usize],
    offset: u64,
    palette: &GridPalette,
) -> Option<[u8; 4]> {
    for &idx in window_indices {
        let d = &diff_spans[idx];
        if d.start > offset {
            break;
        }
        if d.start <= offset && offset < d.end {
            return Some(match d.kind {
                DiffKind::Modified => palette.diff_modified,
                DiffKind::Inserted => palette.diff_inserted,
                DiffKind::Deleted => palette.diff_deleted,
            });
        }
    }
    None
}

fn diff_marker_color(
    diff_spans: &[DiffSpan],
    window_indices: &[usize],
    offset: u64,
    palette: &GridPalette,
) -> Option<[u8; 4]> {
    for &idx in window_indices {
        let d = &diff_spans[idx];
        if d.start > offset {
            break;
        }
        if d.start == d.end && d.start == offset {
            return Some(match d.kind {
                DiffKind::Inserted => palette.diff_marker_inserted,
                DiffKind::Deleted | DiffKind::Modified => palette.diff_marker_deleted,
            });
        }
    }
    None
}

fn fill_solid(buf: &mut [u8], rgba: [u8; 4]) {
    for px in buf.as_chunks_mut::<4>().0 {
        *px = rgba;
    }
}

#[allow(clippy::too_many_arguments)]
fn fill_rect(
    buf: &mut [u8],
    buf_w: usize,
    buf_h: usize,
    x: usize,
    y: usize,
    rw: usize,
    rh: usize,
    rgba: [u8; 4],
) {
    let x1 = (x + rw).min(buf_w);
    let y1 = (y + rh).min(buf_h);
    for py in y..y1 {
        let row_start = py * buf_w;
        for px in x..x1 {
            let idx = (row_start + px) * 4;
            buf[idx..idx + 4].copy_from_slice(&rgba);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn blend_rect(
    buf: &mut [u8],
    buf_w: usize,
    buf_h: usize,
    x: usize,
    y: usize,
    rw: usize,
    rh: usize,
    rgba: [u8; 4],
) {
    let x1 = (x + rw).min(buf_w);
    let y1 = (y + rh).min(buf_h);
    let a = rgba[3] as u16;
    let inv = 255 - a;
    for py in y..y1 {
        let row_start = py * buf_w;
        for px in x..x1 {
            let idx = (row_start + px) * 4;
            buf[idx] = ((rgba[0] as u16 * a + buf[idx] as u16 * inv) / 255) as u8;
            buf[idx + 1] = ((rgba[1] as u16 * a + buf[idx + 1] as u16 * inv) / 255) as u8;
            buf[idx + 2] = ((rgba[2] as u16 * a + buf[idx + 2] as u16 * inv) / 255) as u8;
            buf[idx + 3] = 255;
        }
    }
}

#[cfg(test)]
mod tests {
    use nybble_core::{ByteSource, CoreError, DiffKind, Document, EditMode, SliceSource};
    use nybble_formats::{ColorTag, RegionSpan};

    use super::{
        ActivePane, DiffSpan, HexGridConfig, HexGridRenderer, HexGridState, RenderedGrid,
        TextEncoding,
    };

    const TOP: HexGridState = HexGridState {
        top_row: 0,
        cursor: 0,
        selection: None,
        active_pane: ActivePane::Hex,
        nibble_low: false,
        edit_mode: EditMode::Overwrite,
    };

    /// Holds fewer bytes than its length says, like files in `/sys` or one that was cut short.
    struct Short {
        bytes: Vec<u8>,
        len: u64,
    }

    impl ByteSource for Short {
        fn len(&self) -> u64 {
            self.len
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, CoreError> {
            self.bytes.read_at(offset, buf)
        }
    }

    /// Returns the pixels of the byte at `offset` in the hex or the text column.
    fn cell(grid: &RenderedGrid, cfg: &HexGridConfig, offset: usize, pane: ActivePane) -> Vec<u8> {
        let (row, col) = (offset / cfg.bytes_per_row, offset % cfg.bytes_per_row);
        let (first, chars) = match pane {
            ActivePane::Hex => (cfg.hex_byte_col(col), 2),
            ActivePane::Ascii => (cfg.ascii_start_col() + col, 1),
        };
        let left = (cfg.pad_x + first * cfg.cell_w) * 4;
        let top = cfg.pad_y + (row + 1) * cfg.row_height;
        grid.pixels()
            .chunks_exact(grid.width as usize * 4)
            .skip(top)
            .take(cfg.row_height)
            .flat_map(|line| &line[left..left + chars * cfg.cell_w * 4])
            .copied()
            .collect()
    }

    #[test]
    fn renders_1x_and_2x_hidpi_with_exact_logical_hit_test() {
        let src = SliceSource::from((0..64u8).collect::<Vec<u8>>());
        let mut renderer = HexGridRenderer::new();
        let state = HexGridState {
            top_row: 0,
            cursor: 3,
            selection: Some((2, 6)),
            active_pane: ActivePane::Hex,
            nibble_low: false,
            edit_mode: EditMode::Overwrite,
        };

        let cfg1 = HexGridConfig::with_scale(16, 8, 1);
        let cfg2 = HexGridConfig::with_scale(16, 8, 2);

        assert_eq!(cfg1.logical_dimensions(), cfg2.logical_dimensions());
        assert!(cfg2.pixel_dimensions().0 >= cfg1.pixel_dimensions().0 * 2 - 4);
        assert_eq!(cfg2.pixel_dimensions().1, cfg1.pixel_dimensions().1 * 2);

        let g1 = renderer.render(&src, &[], &cfg1, &state);
        let g2 = renderer.render(&src, &[], &cfg2, &state);
        assert_eq!(g1.pixels().len(), (g1.width * g1.height * 4) as usize);
        assert_eq!(g2.pixels().len(), (g2.width * g2.height * 4) as usize);

        // Click byte 5 on row 1 in logical coordinates on both 1x and 2x grids
        let lx = (10 + cfg1.hex_byte_col(5) * cfg1.cell_w + 3) as f32;
        let ly = (6 + 20 * 2 + 5) as f32;
        assert_eq!(
            renderer.hit_test(lx, ly, &cfg1, 0, src.len()),
            Some((21, ActivePane::Hex))
        );
        assert_eq!(
            renderer.hit_test(lx, ly, &cfg2, 0, src.len()),
            Some((21, ActivePane::Hex))
        );

        let asc_lx = (10 + (cfg1.ascii_start_col() + 4) * cfg1.cell_w + 2) as f32;
        assert_eq!(
            renderer.hit_test(asc_lx, ly, &cfg2, 0, src.len()),
            Some((20, ActivePane::Ascii))
        );
    }

    #[test]
    fn missing_bytes_are_neither_those_of_the_previous_view_nor_zeros() {
        // The last byte is the first half of a UTF-16 unit.
        let short = Short {
            bytes: b"only 23 bytes are here.".to_vec(),
            len: 4096,
        };
        let previous = SliceSource::from(vec![b'x'; 4096]);
        for encoding in [
            TextEncoding::Ascii,
            TextEncoding::Latin1,
            TextEncoding::Utf16Le,
            TextEncoding::Utf16Be,
            TextEncoding::Ebcdic,
        ] {
            let mut cfg = HexGridConfig::with_scale(16, 4, 1);
            cfg.text_encoding = encoding;
            let fresh = HexGridRenderer::new().render(&short, &[], &cfg, &TOP);
            let mut renderer = HexGridRenderer::new();
            renderer.render(&previous, &[], &cfg, &TOP);
            let after_other = renderer.render(&short, &[], &cfg, &TOP);
            assert!(fresh.pixels() == after_other.pixels(), "{encoding:?}");
        }

        let cfg = HexGridConfig::with_scale(16, 4, 1);
        let mut renderer = HexGridRenderer::new();
        let grid = renderer.render(&short, &[], &cfg, &TOP);
        let hex = |grid: &RenderedGrid, offset| cell(grid, &cfg, offset, ActivePane::Hex);
        let text = |grid: &RenderedGrid, offset| cell(grid, &cfg, offset, ActivePane::Ascii);
        // The first missing byte, in the row of the last ones that exist, looks like the others,
        // and like no byte value.
        let missing = hex(&grid, 23);
        assert!(missing == hex(&grid, 31));
        for value in 0..=u8::MAX {
            let full = renderer.render(&SliceSource::from(vec![value; 64]), &[], &cfg, &TOP);
            assert!(missing != hex(&full, 23), "looks like {value:02X}");
        }
        // Nothing is in the text column, as for a space.
        let spaces = renderer.render(&SliceSource::from(vec![b' '; 64]), &[], &cfg, &TOP);
        assert!(text(&grid, 23) == text(&spaces, 23));
        // The bytes before are shown as ever.
        let mut padded = short.bytes.clone();
        padded.resize(64, 0);
        let full = renderer.render(&SliceSource::from(padded), &[], &cfg, &TOP);
        for offset in 0..23 {
            assert!(hex(&grid, offset) == hex(&full, offset), "{offset}");
            assert!(text(&grid, offset) == text(&full, offset), "{offset}");
        }
    }

    #[test]
    fn a_missing_byte_can_hold_the_cursor_and_overlays() {
        let short = Short {
            bytes: vec![0x11; 8],
            len: 4096,
        };
        let cfg = HexGridConfig::with_scale(16, 4, 1);
        let mut renderer = HexGridRenderer::new();
        let plain = renderer.render(&short, &[], &cfg, &TOP);
        let at_cursor = HexGridState { cursor: 40, ..TOP };
        let selected = HexGridState {
            selection: Some((40, 44)),
            ..TOP
        };
        let diff_spans = [DiffSpan {
            start: 40,
            end: 44,
            kind: DiffKind::Modified,
        }];
        let with_cursor = renderer.render(&short, &[], &cfg, &at_cursor);
        // The cursor brightens it like any byte. The caret is below the first character only.
        let bright = super::GridOverlays::default().palette.cursor_text;
        let pixels = cell(&with_cursor, &cfg, 40, ActivePane::Hex);
        let mut second_char = pixels.chunks_exact(cfg.cell_w * 4).skip(1).step_by(2);
        assert!(second_char.any(|line| line.windows(3).any(|rgb| rgb == bright)));
        let with_selection = renderer.render(&short, &[], &cfg, &selected);
        let with_diff = renderer.render_with_diff(&short, &[], &diff_spans, &cfg, &TOP);
        for (name, grid) in [
            ("cursor", with_cursor),
            ("selection", with_selection),
            ("difference", with_diff),
        ] {
            for pane in [ActivePane::Hex, ActivePane::Ascii] {
                let differs = cell(&grid, &cfg, 40, pane) != cell(&plain, &cfg, 40, pane);
                assert!(differs, "{name} in {pane:?}");
            }
        }
    }

    #[test]
    fn unsaved_edits_behind_a_cut_are_shown() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cut.bin");
        std::fs::write(&path, vec![0x11; 64]).unwrap();
        let mut doc = Document::open(&path, false).unwrap();
        doc.overwrite(40, b"NEW").unwrap();
        // Nothing was read yet, so no page of the file is cached.
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_len(20).unwrap();

        let cfg = HexGridConfig::with_scale(16, 4, 1);
        let mut renderer = HexGridRenderer::new();
        let grid = renderer.render(&doc, &[], &cfg, &TOP);
        let mut expected = vec![0x11; 64];
        expected[40..43].copy_from_slice(b"NEW");
        let full = renderer.render(&SliceSource::from(expected), &[], &cfg, &TOP);
        for pane in [ActivePane::Hex, ActivePane::Ascii] {
            for offset in 0..64 {
                let same = cell(&grid, &cfg, offset, pane) == cell(&full, &cfg, offset, pane);
                let exists = offset < 20 || (40..43).contains(&offset);
                assert_eq!(same, exists, "{offset} in {pane:?}");
            }
        }
    }

    #[test]
    fn reading_the_window_stops_at_an_error() {
        /// Fails like a disk with a bad sector from the 16th byte on.
        struct Failing(std::sync::atomic::AtomicUsize);

        impl ByteSource for Failing {
            fn len(&self) -> u64 {
                4096
            }

            fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, CoreError> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if offset + buf.len() as u64 > 16 {
                    return Err(std::io::Error::other("bad sector").into());
                }
                buf.fill(0x11);
                Ok(buf.len())
            }
        }

        let source = Failing(0.into());
        let cfg = HexGridConfig::with_scale(16, 4, 1);
        let mut renderer = HexGridRenderer::new();
        renderer.render(&SliceSource::from(vec![0x22; 64]), &[], &cfg, &TOP);
        let grid = renderer.render(&source, &[], &cfg, &TOP);
        assert_eq!(source.0.into_inner(), 1);
        let nothing = Short {
            bytes: Vec::new(),
            len: 4096,
        };
        let expected = renderer.render(&nothing, &[], &cfg, &TOP);
        assert!(grid.pixels() == expected.pixels());
    }

    #[test]
    fn long_container_span_survives_scrolling_past_short_spans() {
        let src = SliceSource::from(vec![0xAAu8; 1024]);
        let mut renderer = HexGridRenderer::new();
        let cfg = HexGridConfig::with_scale(16, 4, 1);
        let state = HexGridState {
            top_row: 4, // offset 64, strictly past [0..32) short span
            cursor: 0,
            selection: None,
            active_pane: ActivePane::Hex,
            nibble_low: false,
            edit_mode: EditMode::Overwrite,
        };
        let spans = vec![
            RegionSpan {
                start: 0,
                end: 1024,
                color: ColorTag::Payload,
                node_id: 1,
                depth: 0,
                label: "Container".to_owned(),
            },
            RegionSpan {
                start: 0,
                end: 32,
                color: ColorTag::Header,
                node_id: 2,
                depth: 1,
                label: "Header".to_owned(),
            },
        ];

        let untinted = renderer.render(&src, &[], &cfg, &state).pixels().to_vec();
        let tinted = renderer
            .render(&src, &spans, &cfg, &state)
            .pixels()
            .to_vec();
        assert_ne!(untinted, tinted);
    }

    #[test]
    fn diff_overlays_tint_modified_runs_and_survive_scrolling() {
        let src = SliceSource::from(vec![0x11u8; 512]);
        let mut renderer = HexGridRenderer::new();
        let cfg = HexGridConfig::with_scale(16, 4, 1);
        let state = HexGridState {
            top_row: 4, // offset 64
            cursor: 0,
            selection: None,
            active_pane: ActivePane::Hex,
            nibble_low: false,
            edit_mode: EditMode::Overwrite,
        };
        let diff_spans = vec![DiffSpan {
            start: 0,
            end: 256,
            kind: DiffKind::Modified,
        }];

        let plain = renderer
            .render_with_diff(&src, &[], &[], &cfg, &state)
            .pixels()
            .to_vec();
        let overlaid = renderer
            .render_with_diff(&src, &[], &diff_spans, &cfg, &state)
            .pixels()
            .to_vec();
        assert_ne!(plain, overlaid);
    }

    #[test]
    fn eof_zero_width_diff_marker_renders_at_row_boundary() {
        let src = SliceSource::from(vec![0x22u8; 16]);
        let mut renderer = HexGridRenderer::new();
        let cfg = HexGridConfig::with_scale(16, 4, 1);
        let state = HexGridState {
            top_row: 0,
            cursor: 0,
            selection: None,
            active_pane: ActivePane::Hex,
            nibble_low: false,
            edit_mode: EditMode::Overwrite,
        };
        let eof_marker = vec![DiffSpan {
            start: 16,
            end: 16,
            kind: DiffKind::Inserted,
        }];

        let plain = renderer
            .render_with_diff(&src, &[], &[], &cfg, &state)
            .pixels()
            .to_vec();
        let marked = renderer
            .render_with_diff(&src, &[], &eof_marker, &cfg, &state)
            .pixels()
            .to_vec();
        assert_ne!(plain, marked);
    }

    #[test]
    fn dirty_bookmark_and_theme_overlays_change_rendered_pixels() {
        let src = SliceSource::from(vec![0x41u8; 64]);
        let mut renderer = HexGridRenderer::new();
        let cfg = HexGridConfig::with_scale(16, 4, 1);
        let state = HexGridState {
            top_row: 0,
            cursor: 0,
            selection: None,
            active_pane: ActivePane::Hex,
            nibble_low: false,
            edit_mode: EditMode::Overwrite,
        };

        let dark_plain = renderer
            .render_with_overlays(
                &src,
                &[],
                super::GridOverlays {
                    palette: crate::theme::GridPalette::for_mode(crate::theme::ThemeMode::Dark),
                    ..Default::default()
                },
                &cfg,
                &state,
            )
            .pixels()
            .to_vec();
        let dark_dirty_bm = renderer
            .render_with_overlays(
                &src,
                &[],
                super::GridOverlays {
                    dirty_ranges: &[(2, 4)],
                    bookmarks: &[super::BookmarkOverlay {
                        start: 5,
                        end_inclusive: 5,
                        color: super::BookmarkColor::Amber,
                    }],
                    palette: crate::theme::GridPalette::for_mode(crate::theme::ThemeMode::Dark),
                    ..Default::default()
                },
                &cfg,
                &state,
            )
            .pixels()
            .to_vec();
        assert_ne!(dark_plain, dark_dirty_bm);

        let light_plain = renderer
            .render_with_overlays(
                &src,
                &[],
                super::GridOverlays {
                    palette: crate::theme::GridPalette::for_mode(crate::theme::ThemeMode::Light),
                    ..Default::default()
                },
                &cfg,
                &state,
            )
            .pixels()
            .to_vec();
        let hc_plain = renderer
            .render_with_overlays(
                &src,
                &[],
                super::GridOverlays {
                    palette: crate::theme::GridPalette::for_mode(
                        crate::theme::ThemeMode::HighContrast,
                    ),
                    ..Default::default()
                },
                &cfg,
                &state,
            )
            .pixels()
            .to_vec();
        assert_ne!(dark_plain, light_plain);
        assert_ne!(light_plain, hc_plain);
    }

    #[test]
    fn byte_grouping_and_virtual_base_address_render_and_hit_test_cleanly() {
        let src = SliceSource::from((0u8..32).collect::<Vec<u8>>());
        let mut renderer = HexGridRenderer::new();
        let state = HexGridState {
            top_row: 0,
            cursor: 0,
            selection: None,
            active_pane: ActivePane::Hex,
            nibble_low: false,
            edit_mode: EditMode::Overwrite,
        };

        for group in [1usize, 2, 4, 8] {
            let mut cfg = HexGridConfig::with_scale(16, 4, 1);
            cfg.byte_group = group;
            cfg.base_address = 0x0800_0000;
            let grid = renderer.render_with_overlays(
                &src,
                &[],
                super::GridOverlays::default(),
                &cfg,
                &state,
            );
            assert!(grid.width > 0 && grid.height > 0);

            for col in [0usize, 1, 7, 8, 15] {
                let cx = (cfg.pad_x + cfg.hex_byte_col(col) * cfg.cell_w + cfg.cell_w) as f32;
                let cy = (cfg.pad_y + cfg.row_height + cfg.row_height / 2) as f32;
                let hit = renderer.hit_test(cx, cy, &cfg, 0, src.len());
                assert_eq!(hit, Some((col as u64, ActivePane::Hex)));
            }
        }

        // Virtual base address changes rendered gutter pixels
        let cfg_zero = HexGridConfig::with_scale(16, 4, 1);
        let mut cfg_rebased = cfg_zero;
        cfg_rebased.base_address = 0x1000_0000;
        let g0 = renderer
            .render_with_overlays(&src, &[], super::GridOverlays::default(), &cfg_zero, &state)
            .pixels()
            .to_vec();
        let g1 = renderer
            .render_with_overlays(
                &src,
                &[],
                super::GridOverlays::default(),
                &cfg_rebased,
                &state,
            )
            .pixels()
            .to_vec();
        assert_ne!(g0, g1);

        // 20-column decimal offset width keeps separator clear even at 20-digit 64-bit VAs
        let mut cfg_dec_va = HexGridConfig::with_scale(16, 4, 1);
        cfg_dec_va.decimal_offsets = true;
        cfg_dec_va.base_address = 0xFFFF_8000_0000_0000;
        assert_eq!(cfg_dec_va.offset_cols(), 20);
        assert!(cfg_dec_va.hex_start_col() >= 23);

        // Empty-document header/negative hit test must return None
        assert_eq!(renderer.hit_test(10.0, 4.0, &cfg_zero, 0, 0), None);
        assert_eq!(renderer.hit_test(-5.0, 30.0, &cfg_zero, 0, 0), None);
        assert!(
            renderer
                .hit_test(
                    10.0,
                    (cfg_zero.pad_y + cfg_zero.row_height + 4) as f32,
                    &cfg_zero,
                    0,
                    0
                )
                .is_some()
        );

        // Latin-1, UTF-16LE, EBCDIC encodings & range bookmark overlays produce distinct frames
        let enc_bytes = vec![
            0xC8, 0x00, 0xE9, 0x00, 0xC1, 0xF0, 0xA9, 0xE2, 0x48, 0x00, 0x69, 0x00, 0x20, 0x20,
            0xFF, 0x00,
        ];
        let enc_src = SliceSource::from(enc_bytes);
        let base_px = renderer
            .render_with_overlays(
                &enc_src,
                &[],
                super::GridOverlays::default(),
                &cfg_zero,
                &state,
            )
            .pixels()
            .to_vec();
        for enc in [
            super::TextEncoding::Latin1,
            super::TextEncoding::Utf16Le,
            super::TextEncoding::Utf16Be,
            super::TextEncoding::Ebcdic,
        ] {
            let mut cfg_enc = cfg_zero;
            cfg_enc.text_encoding = enc;
            let px = renderer
                .render_with_overlays(
                    &enc_src,
                    &[],
                    super::GridOverlays::default(),
                    &cfg_enc,
                    &state,
                )
                .pixels()
                .to_vec();
            assert_ne!(
                px, base_px,
                "encoding {:?} should change rendered text column",
                enc
            );
        }

        let bm_px = renderer
            .render_with_overlays(
                &enc_src,
                &[],
                super::GridOverlays {
                    bookmarks: &[super::BookmarkOverlay {
                        start: 2,
                        end_inclusive: 5,
                        color: super::BookmarkColor::Violet,
                    }],
                    ..Default::default()
                },
                &cfg_zero,
                &state,
            )
            .pixels()
            .to_vec();
        assert_ne!(bm_px, base_px);

        // Latin-1 glyphs rasterize non-empty in GlyphSet, soft hyphen 0xAD decodes as '.', Utf16Le short read returns '.'
        assert!(
            renderer
                .atlas
                .glyph(b'\xe9', false, super::RasterHeight::Size16)
                .is_some()
        );
        assert!(
            renderer
                .atlas
                .glyph(0xA3, false, super::RasterHeight::Size16)
                .is_some()
        );
        assert!(
            renderer
                .atlas
                .glyph(0xA2, false, super::RasterHeight::Size16)
                .is_some()
        );
        assert!(
            renderer
                .atlas
                .glyph(0xAC, false, super::RasterHeight::Size16)
                .is_some()
        );
        assert!(
            renderer
                .atlas
                .glyph(0xA6, false, super::RasterHeight::Size16)
                .is_some()
        );
        assert_eq!(
            super::decode_text_cell(super::TextEncoding::Latin1, 0, 0xAD, None, 10),
            (b'.', false)
        );
        assert_eq!(
            super::decode_text_cell(super::TextEncoding::Utf16Le, 0, b'A', None, 10),
            (b'.', false)
        );
        assert_eq!(
            super::decode_text_cell(super::TextEncoding::Utf16Be, 0, 0x00, Some(b'A'), 10),
            (b'A', true)
        );
        assert_eq!(
            super::decode_text_cell(super::TextEncoding::Utf16Be, 1, b'A', Some(0x00), 10),
            (b' ', false)
        );
        assert_eq!(
            super::decode_text_cell(super::TextEncoding::Utf16Be, 0, 0x00, None, 10),
            (b'.', false)
        );
        // Past-EOF / empty doc bookmark gutter check stays false
        let past_eof_bm = [super::BookmarkOverlay {
            start: 0,
            end_inclusive: 4,
            color: super::BookmarkColor::Amber,
        }];
        assert!(!super::has_row_bookmark(&past_eof_bm, 0, 16, 0));
        assert!(!super::has_row_bookmark(&past_eof_bm, 16, 16, 16));

        // Display flags: lowercase_hex, dim_null_bytes, show_structure_tints, show_text_column
        let mut cfg_opts = super::HexGridConfig::with_scale(16, 4, 1);
        let default_rendered = renderer
            .render(&enc_src, &[], &cfg_opts, &state)
            .pixels()
            .to_vec();
        cfg_opts.lowercase_hex = true;
        cfg_opts.dim_null_bytes = false;
        cfg_opts.show_structure_tints = false;
        let styled_rendered = renderer
            .render(&enc_src, &[], &cfg_opts, &state)
            .pixels()
            .to_vec();
        assert_ne!(default_rendered, styled_rendered);

        let wide_w = cfg_opts.logical_dimensions().0;
        cfg_opts.show_text_column = false;
        let narrow_w = cfg_opts.logical_dimensions().0;
        assert!(narrow_w < wide_w);
        assert!(
            renderer
                .hit_test(wide_w - 15.0, 30.0, &cfg_opts, 0, 16)
                .is_none()
        );

        // Font size zoom presets scale logical dimensions, visible row count, and pixels accurately
        let cfg_norm =
            super::HexGridConfig::with_scale_and_font(16, 4, 1, super::HexFontSize::Normal);
        let cfg_med =
            super::HexGridConfig::with_scale_and_font(16, 4, 1, super::HexFontSize::Medium);
        let cfg_lg = super::HexGridConfig::with_scale_and_font(16, 4, 1, super::HexFontSize::Large);
        assert!(cfg_norm.logical_dimensions().0 < cfg_med.logical_dimensions().0);
        assert!(cfg_med.logical_dimensions().0 < cfg_lg.logical_dimensions().0);
        assert!(cfg_norm.logical_dimensions().1 < cfg_lg.logical_dimensions().1);
        assert!(
            super::HexGridConfig::rows_for_height_with_font(600.0, super::HexFontSize::Normal)
                > super::HexGridConfig::rows_for_height_with_font(600.0, super::HexFontSize::Large)
        );
        let med_rendered = renderer.render(&enc_src, &[], &cfg_med, &state);
        assert_ne!(med_rendered.pixels(), default_rendered);
        let base_cell_w = noto_sans_mono_bitmap::get_raster_width(
            noto_sans_mono_bitmap::FontWeight::Regular,
            super::RasterHeight::Size16,
        );
        let z = super::HexFontSize::Medium.zoom_factor();
        let click_x = (super::BASE_PAD_X + cfg_med.hex_byte_col(3) * base_cell_w + 2) as f32 * z;
        let click_y = (super::BASE_PAD_Y + super::BASE_ROW_H + 4) as f32 * z;
        assert_eq!(
            renderer.hit_test(click_x, click_y, &cfg_med, 0, 16),
            Some((3, super::ActivePane::Hex))
        );
    }
}
