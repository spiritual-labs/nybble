#![no_main]

use libfuzzer_sys::fuzz_target;
use nybble_core::{PatchFormat, SliceSource, apply_patch, apply_patch_auto};

fuzz_target!(|data: &[u8]| {
    let (left, patch) = if let Some(pos) = data.windows(4).position(|w| w == b"NYB\0") {
        (&data[..pos], &data[pos + 4..])
    } else {
        let mid = data.len() / 2;
        (&data[..mid], &data[mid..])
    };
    let src = SliceSource::from(&left[..left.len().min(64 * 1024)]);
    let _ = apply_patch(&src, patch, PatchFormat::Bps);
    let _ = apply_patch_auto(&src, patch);
});
