#![no_main]

use std::sync::atomic::AtomicBool;

use libfuzzer_sys::fuzz_target;
use nybble_core::{
    DiffMode, DiffOptions, PatchFormat, SliceSource, apply_patch, diff_sources, export_patch,
};

fuzz_target!(|data: &[u8]| {
    let (raw_l, raw_r) = if let Some(pos) = data.windows(4).position(|w| w == b"NYB\0") {
        (&data[..pos], &data[pos + 4..])
    } else {
        let mid = data.len() / 2;
        (&data[..mid], &data[mid..])
    };
    let l = &raw_l[..raw_l.len().min(32 * 1024)];
    let r = &raw_r[..raw_r.len().min(32 * 1024)];
    let ls = SliceSource::from(l);
    let rs = SliceSource::from(r);
    let cancel = AtomicBool::new(false);

    let _ = diff_sources(
        &ls,
        &rs,
        DiffOptions {
            mode: DiffMode::Aligned,
            ..DiffOptions::default()
        },
        &cancel,
        |_| {},
    );
    let _ = diff_sources(
        &ls,
        &rs,
        DiffOptions {
            mode: DiffMode::Structural,
            ..DiffOptions::default()
        },
        &cancel,
        |_| {},
    );
    if let Ok(bps) = export_patch(&ls, &rs, PatchFormat::Bps, &cancel) {
        let applied = apply_patch(&ls, &bps, PatchFormat::Bps).expect("exported BPS must apply");
        assert_eq!(applied, r);
    }
});
