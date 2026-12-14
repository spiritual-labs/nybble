#![no_main]

use libfuzzer_sys::fuzz_target;
use nybble_core::SliceSource;
use nybble_formats::{FormatKind, ParseLimits, ParsedDocument};

fuzz_target!(|data: &[u8]| {
    // Classic LE PCAP + raw input
    let mut pcap = vec![
        0xD4, 0xC3, 0xB2, 0xA1, 0x02, 0x00, 0x04, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0,
        0, 0x01, 0, 0, 0,
    ];
    pcap.extend_from_slice(data);
    let src1 = SliceSource::from(pcap);
    let mut doc1 =
        ParsedDocument::parse_with_format(&src1, FormatKind::Pcap, ParseLimits::default());
    doc1.expand_to_depth(&src1, 4, 256);

    // PCAPNG SHB prefix + fuzz data
    let mut pcapng = vec![
        0x0A, 0x0D, 0x0D, 0x0A, 0x1C, 0x00, 0x00, 0x00, 0x4D, 0x3C, 0x2B, 0x1A, 0x01, 0x00, 0x00,
        0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x1C, 0x00, 0x00, 0x00,
    ];
    pcapng.extend_from_slice(data);
    let src2 = SliceSource::from(pcapng);
    let mut doc2 =
        ParsedDocument::parse_with_format(&src2, FormatKind::PcapNg, ParseLimits::default());
    doc2.expand_to_depth(&src2, 4, 256);
});
