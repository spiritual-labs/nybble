use iced::mouse;
use iced::widget::canvas;
use iced::{Color, Point, Rectangle, Renderer, Size, Theme};
use nybble_core::{DiffKind, MinimapBucket};
use nybble_formats::{ColorTag, RegionSpan};

use crate::hex_grid::DiffSpan;
use crate::theme::GridPalette;

/// 64-bit virtual scrollbar math preserving single-row precision up to multi-terabyte files
/// by computing thumb ratio in `f64` instead of native `f32` scroll containers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtualScrollMath {
    pub top_row: u64,
    pub total_rows: u64,
    pub visible_rows: u64,
}

impl VirtualScrollMath {
    pub fn max_top_row(&self) -> u64 {
        self.total_rows.saturating_sub(self.visible_rows.max(1))
    }

    /// Returns `(thumb_y, thumb_height)` in logical pixels within `track_height`.
    pub fn thumb_metrics(&self, track_height: f32) -> (f32, f32) {
        if track_height <= 0.0 || self.total_rows <= self.visible_rows || self.total_rows == 0 {
            return (0.0, track_height.max(0.0));
        }

        let total = self.total_rows as f64;
        let vis = self.visible_rows.max(1) as f64;
        let max_top = self.max_top_row().max(1) as f64;

        let thumb_h =
            ((vis / total) * (track_height as f64)).clamp(22.0, track_height as f64) as f32;
        let travel = (track_height - thumb_h).max(0.0) as f64;
        let ratio = (self.top_row.min(self.max_top_row()) as f64) / max_top;
        let thumb_y = (ratio * travel) as f32;
        (thumb_y, thumb_h)
    }

    /// Converts a pointer Y coordinate on the track into the corresponding `top_row`.
    pub fn row_for_track_y(&self, y: f32, track_height: f32) -> u64 {
        let max_top = self.max_top_row();
        if max_top == 0 || track_height <= 0.0 {
            return 0;
        }
        let (_, thumb_h) = self.thumb_metrics(track_height);
        let travel = (track_height - thumb_h).max(1.0) as f64;
        let centered_y = (y - thumb_h * 0.5).clamp(0.0, travel as f32) as f64;
        let ratio = (centered_y / travel).clamp(0.0, 1.0);
        (ratio * (max_top as f64)).round() as u64
    }
}

/// CPU-rendered vertical overview minimap data overlaid on [`VirtualScrollbar`].
#[derive(Debug, Clone)]
pub struct MinimapOverlay<'a> {
    pub entropy: &'a [MinimapBucket],
    pub spans: &'a [RegionSpan],
    pub bookmarks: Vec<(u64, [u8; 3])>,
    pub diff_spans: &'a [DiffSpan],
    pub doc_len: u64,
    pub palette: GridPalette,
}

/// Interactive Iced canvas widget implementing the 64-bit virtual scrollbar.
pub struct VirtualScrollbar<'a, Message> {
    pub math: VirtualScrollMath,
    pub on_scroll: Box<dyn Fn(u64) -> Message>,
    pub track_color: Color,
    pub thumb_color: Color,
    pub minimap: Option<MinimapOverlay<'a>>,
}

#[derive(Default)]
pub struct ScrollbarState {
    dragging: bool,
}

impl<Message> canvas::Program<Message> for VirtualScrollbar<'_, Message> {
    type State = ScrollbarState;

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
                    let row = self.math.row_for_track_y(pos.y, bounds.height);
                    return Some(canvas::Action::publish((self.on_scroll)(row)).and_capture());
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
                    let local_y = pos.y - bounds.y;
                    let row = self.math.row_for_track_y(local_y, bounds.height);
                    return Some(canvas::Action::publish((self.on_scroll)(row)).and_capture());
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
        frame.fill_rectangle(Point::ORIGIN, bounds.size(), self.track_color);

        if let Some(mm) = &self.minimap
            && mm.doc_len > 0
            && bounds.height > 0.0
            && bounds.width > 0.0
        {
            let h = bounds.height;
            let w = bounds.width;
            let left_w = (w * 0.5).max(2.0);
            let right_x = left_w;
            let right_w = (w - right_x).max(2.0);
            let doc_f = mm.doc_len as f64;
            let h_f = h as f64;

            // Left strip: sampled Shannon entropy & byte-class heat
            if !mm.entropy.is_empty() {
                let count = mm.entropy.len() as f32;
                let band_h = (h / count).max(1.0);
                for (idx, bucket) in mm.entropy.iter().enumerate() {
                    let y = (idx as f32 / count) * h;
                    let col = entropy_bucket_color(*bucket, &mm.palette);
                    frame.fill_rectangle(Point::new(0.0, y), Size::new(left_w, band_h + 0.5), col);
                }
            }

            // Right strip: parsed container/schema RegionSpan tints (stride-sampled for full coverage)
            let span_step = mm.spans.len().div_ceil(512).max(1);
            for span in mm.spans.iter().step_by(span_step).take(512) {
                if span.end <= span.start {
                    continue;
                }
                let y0_raw = ((span.start as f64 / doc_f) * h_f) as f32;
                let y1_raw = ((span.end as f64 / doc_f) * h_f) as f32;
                let span_h = (y1_raw - y0_raw).max(1.5).min(h);
                let y0 = y0_raw.clamp(0.0, (h - span_h).max(0.0));
                frame.fill_rectangle(
                    Point::new(right_x, y0),
                    Size::new(right_w, span_h),
                    span_tag_color(span.color, &mm.palette),
                );
            }

            // Diff hunk spans across right strip (stride-sampled across full range)
            let diff_step = mm.diff_spans.len().div_ceil(512).max(1);
            for ds in mm.diff_spans.iter().step_by(diff_step).take(512) {
                let y0_raw = ((ds.start as f64 / doc_f) * h_f) as f32;
                let y1_raw = ((ds.end as f64 / doc_f) * h_f) as f32;
                let span_h = (y1_raw - y0_raw).max(2.0).min(h);
                let y0 = y0_raw.clamp(0.0, (h - span_h).max(0.0));
                let rgba = match ds.kind {
                    DiffKind::Modified => mm.palette.diff_modified,
                    DiffKind::Inserted => mm.palette.diff_marker_inserted,
                    DiffKind::Deleted => mm.palette.diff_marker_deleted,
                };
                frame.fill_rectangle(
                    Point::new(right_x, y0),
                    Size::new(right_w, span_h),
                    Color::from_rgba8(rgba[0], rgba[1], rgba[2], 0.9),
                );
            }

            // Bookmark ticks across full track width (stride-sampled across full file)
            let bm_step = mm.bookmarks.len().div_ceil(256).max(1);
            for &(off, bm_rgb) in mm.bookmarks.iter().step_by(bm_step).take(256) {
                let bm_col = Color::from_rgba8(bm_rgb[0], bm_rgb[1], bm_rgb[2], 0.95);
                let y = (((off as f64 / doc_f) * h_f) as f32).clamp(0.0, (h - 2.0).max(0.0));
                frame.fill_rectangle(Point::new(0.0, y), Size::new(w, 2.0), bm_col);
            }
        }

        let (thumb_y, thumb_h) = self.math.thumb_metrics(bounds.height);
        let pad = 2.0;
        let thumb_w = (bounds.width - pad * 2.0).max(4.0);
        let thumb_col = if self.minimap.is_some() {
            Color {
                a: 0.42,
                ..self.thumb_color
            }
        } else {
            self.thumb_color
        };
        frame.fill_rectangle(
            Point::new(pad, thumb_y),
            Size::new(thumb_w, thumb_h),
            thumb_col,
        );
        if self.minimap.is_some() {
            let border_col = Color {
                a: 0.85,
                ..self.thumb_color
            };
            frame.fill_rectangle(
                Point::new(pad, thumb_y),
                Size::new(thumb_w, 1.5),
                border_col,
            );
            frame.fill_rectangle(
                Point::new(pad, (thumb_y + thumb_h - 1.5).max(thumb_y)),
                Size::new(thumb_w, 1.5),
                border_col,
            );
        }

        vec![frame.into_geometry()]
    }
}

fn entropy_bucket_color(bucket: MinimapBucket, palette: &GridPalette) -> Color {
    if bucket.zero_ratio > 0.85 {
        let c = palette.byte_zero;
        return Color::from_rgba8(c[0], c[1], c[2], 0.35);
    }
    if bucket.ascii_ratio > 0.70 && bucket.entropy < 5.2 {
        let c = palette.tag_payload;
        return Color::from_rgba8(c[0], c[1], c[2], 0.65);
    }
    let t = (bucket.entropy / 8.0).clamp(0.0, 1.0);
    if t < 0.5 {
        let c = palette.tag_header;
        Color::from_rgba8(c[0], c[1], c[2], 0.30 + t * 0.7)
    } else {
        let c = palette.diff_modified;
        Color::from_rgba8(c[0], c[1], c[2], 0.45 + (t - 0.5) * 0.9)
    }
}

fn span_tag_color(tag: ColorTag, palette: &GridPalette) -> Color {
    let c = match tag {
        ColorTag::Signature => palette.tag_signature,
        ColorTag::Header => palette.tag_header,
        ColorTag::Metadata => palette.tag_metadata,
        ColorTag::Table => palette.tag_table,
        ColorTag::Directory => palette.tag_directory,
        ColorTag::Payload => palette.tag_payload,
        ColorTag::Footer => palette.tag_footer,
    };
    Color::from_rgba8(c[0], c[1], c[2], 0.75)
}

#[cfg(test)]
mod tests {
    use super::VirtualScrollMath;

    #[test]
    fn maps_fifty_gib_row_offsets_smoothly() {
        // 50 GiB at 16 bytes per row = 3,355,443,200 rows (> 2^31)
        let total_rows = (50u64 * 1024 * 1024 * 1024) / 16;
        let visible_rows = 60;
        let track_h = 800.0;

        for pct in [0.0f64, 0.25, 0.5, 0.75, 1.0] {
            let max_top = total_rows - visible_rows;
            let expected_row = ((max_top as f64) * pct).round() as u64;
            let math = VirtualScrollMath {
                top_row: expected_row,
                total_rows,
                visible_rows,
            };
            let (ty, th) = math.thumb_metrics(track_h);
            assert!(ty.is_finite() && th.is_finite());
            assert!(ty >= 0.0 && ty + th <= track_h + 0.01);

            let roundtrip = math.row_for_track_y(ty + th * 0.5, track_h);
            let diff = roundtrip.abs_diff(expected_row);
            // Precision within 0.2% of total rows over a 800px track
            assert!(diff <= total_rows / 500, "diff {diff} too large at {pct}");
        }
    }
}
