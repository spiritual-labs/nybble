use iced::mouse;
use iced::widget::canvas;
use iced::{Color, Point, Rectangle, Renderer, Size, Theme};

use crate::theme::GridPalette;

const PLOT_PAD_X: f32 = 1.0;
const PLOT_PAD_Y: f32 = 2.0;

/// Interactive CPU-rendered 256-bin byte frequency histogram using Iced canvas (`tiny-skia`).
pub struct ByteHistogramCanvas<'a, Message> {
    pub counts: &'a [u64; 256],
    pub log_scale: bool,
    pub hovered_bin: Option<u8>,
    pub palette: GridPalette,
    pub on_hover: Box<dyn Fn(Option<u8>) -> Message>,
}

/// Computes normalized bar height ratio in `[0.0, 1.0]` for linear or log1p scaling.
pub fn histogram_bar_ratio(count: u64, max_count: u64, log_scale: bool) -> f32 {
    if count == 0 || max_count == 0 {
        return 0.0;
    }
    let ratio = if log_scale {
        let num = (1.0 + count as f64).ln();
        let den = (1.0 + max_count as f64).ln();
        if den <= 0.0 { 0.0 } else { num / den }
    } else {
        (count as f64) / (max_count as f64)
    };
    (ratio as f32).clamp(0.0, 1.0)
}

/// Maps a local X pixel coordinate within `[PLOT_PAD_X, width - PLOT_PAD_X)` onto byte bin `0..=255`.
pub fn bin_for_x(local_x: f32, width: f32) -> Option<u8> {
    let plot_w = width - PLOT_PAD_X * 2.0;
    if plot_w <= 0.0
        || !local_x.is_finite()
        || local_x < PLOT_PAD_X
        || local_x >= width - PLOT_PAD_X
    {
        return None;
    }
    let rel_x = local_x - PLOT_PAD_X;
    let bin = ((rel_x / plot_w) * 256.0).floor().clamp(0.0, 255.0);
    Some(bin as u8)
}

/// Returns the highest-count non-zero bin within `[start, end_exclusive)`.
pub fn dominant_bin_in_range(
    counts: &[u64; 256],
    start: usize,
    end_exclusive: usize,
) -> Option<(u8, u64)> {
    let s = start.min(256);
    let e = end_exclusive.min(256);
    if s >= e {
        return None;
    }
    let mut best: Option<(u8, u64)> = None;
    for (idx, &cnt) in counts[s..e].iter().enumerate() {
        let bin = (s + idx) as u8;
        if cnt > 0 && best.is_none_or(|(_, prev)| cnt > prev) {
            best = Some((bin, cnt));
        }
    }
    best
}

/// Returns the highest-count non-zero byte bin, or `None` when all counts are zero.
pub fn peak_byte(counts: &[u64; 256]) -> Option<(u8, u64)> {
    dominant_bin_in_range(counts, 0, 256)
}

/// Formats a compact human-readable label for a byte histogram bin.
pub fn format_bin_summary(bin: u8, count: u64, total: u64) -> String {
    let tag = match bin {
        0x00 => " (NUL)".to_owned(),
        0x09 => " (TAB)".to_owned(),
        0x0A => " (LF)".to_owned(),
        0x0D => " (CR)".to_owned(),
        0x20..=0x7E => format!(" ('{}')", bin as char),
        _ => String::new(),
    };
    if total == 0 {
        format!("0x{bin:02X}{tag}: {count}")
    } else {
        let pct = (count as f64 * 100.0) / (total as f64);
        format!("0x{bin:02X}{tag}: {count} ({pct:.1}%)")
    }
}

fn rgba_to_color(c: [u8; 4], alpha_override: Option<f32>) -> Color {
    let a = alpha_override.unwrap_or(f32::from(c[3]) / 255.0);
    Color::from_rgba8(c[0], c[1], c[2], a)
}

fn bar_color(bin: u8, hovered: bool, palette: &GridPalette) -> Color {
    if hovered {
        return Color::from_rgb8(
            palette.cursor_ovr_bg[0],
            palette.cursor_ovr_bg[1],
            palette.cursor_ovr_bg[2],
        );
    }
    match bin {
        0x00 => Color::from_rgb8(palette.offset[0], palette.offset[1], palette.offset[2]),
        0x20..=0x7E => Color::from_rgb8(
            palette.byte_ascii[0],
            palette.byte_ascii[1],
            palette.byte_ascii[2],
        ),
        0x01..=0x1F | 0x7F => Color::from_rgb8(
            palette.bookmark_marker[0],
            palette.bookmark_marker[1],
            palette.bookmark_marker[2],
        ),
        0x80..=0xFF => Color::from_rgb8(palette.byte_ff[0], palette.byte_ff[1], palette.byte_ff[2]),
    }
}

impl<Message> canvas::Program<Message> for ByteHistogramCanvas<'_, Message> {
    type State = Option<u8>;

    fn update(
        &self,
        state: &mut Self::State,
        event: &canvas::Event,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Option<canvas::Action<Message>> {
        match event {
            canvas::Event::Mouse(mouse::Event::CursorMoved { .. }) => {
                let next = cursor
                    .position_in(bounds)
                    .and_then(|pos| bin_for_x(pos.x, bounds.width));
                if *state != next || self.hovered_bin != next {
                    *state = next;
                    return Some(canvas::Action::publish((self.on_hover)(next)));
                }
            }
            canvas::Event::Mouse(mouse::Event::CursorLeft)
            | canvas::Event::Mouse(mouse::Event::WheelScrolled { .. })
                if state.is_some() || self.hovered_bin.is_some() =>
            {
                *state = None;
                return Some(canvas::Action::publish((self.on_hover)(None)));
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
        let w = bounds.width;
        let h = bounds.height;
        if w <= 2.0 || h <= 2.0 {
            return vec![frame.into_geometry()];
        }

        frame.fill_rectangle(
            Point::ORIGIN,
            bounds.size(),
            rgba_to_color(self.palette.bg, Some(1.0)),
        );

        let plot_w = (w - PLOT_PAD_X * 2.0).max(1.0);
        let plot_h = (h - PLOT_PAD_Y * 2.0).max(1.0);

        let div_color = rgba_to_color(self.palette.separator, Some(0.55));
        for q in [0.25f32, 0.5, 0.75] {
            let x = (PLOT_PAD_X + plot_w * q).round();
            frame.fill_rectangle(
                Point::new(x, 1.0),
                Size::new(1.0, (h - 2.0).max(1.0)),
                div_color,
            );
        }

        let max_count = self.counts.iter().copied().max().unwrap_or(0);

        // Pass 1: Normal non-zero bars (pixel-column peak aggregation when plot_w < 256px)
        if max_count > 0 {
            if plot_w >= 256.0 {
                for (idx, &count) in self.counts.iter().enumerate() {
                    let ratio = histogram_bar_ratio(count, max_count, self.log_scale);
                    if ratio > 0.0 {
                        let x0 = PLOT_PAD_X + ((idx as f32) / 256.0) * plot_w;
                        let x1 = PLOT_PAD_X + (((idx + 1) as f32) / 256.0) * plot_w;
                        let bar_w = (x1 - x0).max(1.0).min(PLOT_PAD_X + plot_w - x0);
                        let bar_h = (ratio * plot_h).max(1.5).min(plot_h);
                        let y = (h - PLOT_PAD_Y - bar_h).max(PLOT_PAD_Y);
                        frame.fill_rectangle(
                            Point::new(x0, y),
                            Size::new(bar_w, bar_h),
                            bar_color(idx as u8, false, &self.palette),
                        );
                    }
                }
            } else {
                let cols = (plot_w.floor() as usize).max(1);
                for px in 0..cols {
                    let b0 = (px * 256) / cols;
                    let b1 = (((px + 1) * 256) / cols).max(b0 + 1).min(256);
                    if let Some((dom_bin, dom_cnt)) = dominant_bin_in_range(self.counts, b0, b1) {
                        let ratio = histogram_bar_ratio(dom_cnt, max_count, self.log_scale);
                        if ratio > 0.0 {
                            let x = PLOT_PAD_X + (px as f32);
                            let bar_h = (ratio * plot_h).max(1.5).min(plot_h);
                            let y = (h - PLOT_PAD_Y - bar_h).max(PLOT_PAD_Y);
                            frame.fill_rectangle(
                                Point::new(x, y),
                                Size::new(1.0, bar_h),
                                bar_color(dom_bin, false, &self.palette),
                            );
                        }
                    }
                }
            }
        }

        // Pass 2: Hovered bin highlight & high-contrast bar/hairline
        if let Some(hbin) = self.hovered_bin {
            let hl_w = (plot_w / 256.0).max(2.0).min(plot_w);
            let hl_x = (PLOT_PAD_X + ((hbin as f32) / 256.0) * plot_w)
                .clamp(PLOT_PAD_X, PLOT_PAD_X + plot_w - hl_w);
            frame.fill_rectangle(
                Point::new(hl_x, 1.0),
                Size::new(hl_w, (h - 2.0).max(1.0)),
                rgba_to_color(self.palette.selection_tint, Some(0.45)),
            );

            let cnt = self.counts[hbin as usize];
            if cnt > 0 && max_count > 0 {
                let ratio = histogram_bar_ratio(cnt, max_count, self.log_scale);
                let bar_w = (plot_w / 256.0).max(1.0).min(plot_w);
                let bar_x = (PLOT_PAD_X + ((hbin as f32) / 256.0) * plot_w)
                    .clamp(PLOT_PAD_X, PLOT_PAD_X + plot_w - bar_w);
                let bar_h = (ratio * plot_h).max(1.5).min(plot_h);
                let y = (h - PLOT_PAD_Y - bar_h).max(PLOT_PAD_Y);
                frame.fill_rectangle(
                    Point::new(bar_x, y),
                    Size::new(bar_w, bar_h),
                    bar_color(hbin, true, &self.palette),
                );
            } else {
                let hairline_x = (hl_x + (hl_w * 0.5).floor()).min(PLOT_PAD_X + plot_w - 1.0);
                frame.fill_rectangle(
                    Point::new(hairline_x, 1.0),
                    Size::new(1.0, (h - 2.0).max(1.0)),
                    bar_color(hbin, true, &self.palette),
                );
            }
        }

        let border_col = rgba_to_color(self.palette.border, Some(1.0));
        frame.fill_rectangle(Point::new(0.0, 0.0), Size::new(w, 1.0), border_col);
        frame.fill_rectangle(Point::new(0.0, h - 1.0), Size::new(w, 1.0), border_col);
        frame.fill_rectangle(Point::new(0.0, 0.0), Size::new(1.0, h), border_col);
        frame.fill_rectangle(Point::new(w - 1.0, 0.0), Size::new(1.0, h), border_col);

        vec![frame.into_geometry()]
    }
}

#[cfg(test)]
mod tests {
    use super::{
        bin_for_x, dominant_bin_in_range, format_bin_summary, histogram_bar_ratio, peak_byte,
    };

    #[test]
    fn histogram_math_and_summaries_are_accurate() {
        assert_eq!(histogram_bar_ratio(0, 100, false), 0.0);
        assert_eq!(histogram_bar_ratio(10, 0, true), 0.0);
        assert!((histogram_bar_ratio(25, 100, false) - 0.25).abs() < 1e-6);
        let log_small = histogram_bar_ratio(1, 1000, true);
        let lin_small = histogram_bar_ratio(1, 1000, false);
        assert!(log_small > lin_small);
        assert!((histogram_bar_ratio(1000, 1000, true) - 1.0).abs() < 1e-6);

        // Width 258 => inner plot width 256 spanning [1.0, 257.0)
        assert_eq!(bin_for_x(0.0, 258.0), None);
        assert_eq!(bin_for_x(0.9, 258.0), None);
        assert_eq!(bin_for_x(1.0, 258.0), Some(0));
        assert_eq!(bin_for_x(129.0, 258.0), Some(128));
        assert_eq!(bin_for_x(256.9, 258.0), Some(255));
        assert_eq!(bin_for_x(257.0, 258.0), None);
        assert_eq!(bin_for_x(-1.0, 258.0), None);
        assert_eq!(bin_for_x(1.0, 2.0), None);

        let mut counts = [0u64; 256];
        assert_eq!(peak_byte(&counts), None);
        counts[0x40] = 5;
        counts[0x41] = 42;
        counts[0x42] = 3;
        counts[0x00] = 10;
        assert_eq!(peak_byte(&counts), Some((0x41, 42)));
        assert_eq!(dominant_bin_in_range(&counts, 0x40, 0x44), Some((0x41, 42)));

        assert_eq!(format_bin_summary(0x41, 42, 100), "0x41 ('A'): 42 (42.0%)");
        assert_eq!(format_bin_summary(0x00, 10, 40), "0x00 (NUL): 10 (25.0%)");
    }
}
