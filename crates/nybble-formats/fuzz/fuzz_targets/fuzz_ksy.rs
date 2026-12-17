#![no_main]

use libfuzzer_sys::fuzz_target;
use nybble_core::SliceSource;
use nybble_formats::{
    LayoutExportFormat, ParseLimits, ParsedDocument, SchemaSpec, export_schema, import_ksy_to_toml,
};

// Input layout: `<.ksy YAML>\0\0<payload>`. The importer's TOML output is compiled, matched,
// parsed and expanded against the payload, then exported in every layout format.
fuzz_target!(|data: &[u8]| {
    let split = data
        .windows(2)
        .position(|w| w == b"\0\0")
        .unwrap_or(data.len());
    let ksy_text = String::from_utf8_lossy(&data[..split]);
    let payload = if split + 2 <= data.len() {
        &data[split + 2..]
    } else {
        data
    };
    if let Ok(report) = import_ksy_to_toml(&ksy_text)
        && let Ok(spec) = SchemaSpec::from_toml(&report.toml)
    {
        let src = SliceSource::from(payload);
        let _ = spec.matches(&src);
        let mut doc = ParsedDocument::parse_with_schema(&src, ParseLimits::default(), &spec);
        doc.expand_to_depth(&src, 12, 2000);
        for format in [
            LayoutExportFormat::CStruct,
            LayoutExportFormat::RustStruct,
            LayoutExportFormat::Csv,
        ] {
            let _ = export_schema(&spec, format);
        }
    }
});
