use std::collections::VecDeque;

use nybble_core::SliceSource;
use nybble_formats::{
    FormatKind, KsyError, LayoutExportFormat, ParseLimits, ParsedDocument, SchemaEndian,
    SchemaRegistry, SchemaSpec, export_layout, generate_starter_schema_toml, import_ksy_file,
    import_ksy_to_toml, sniff, sniff_header,
};

fn expand_all(doc: &mut ParsedDocument, src: &SliceSource, max_expands: usize) {
    let mut queue: VecDeque<u64> = doc.roots.iter().map(|n| n.id).collect();
    let mut count = 0usize;
    while let Some(id) = queue.pop_front() {
        if count >= max_expands {
            break;
        }
        if doc.expand_node(src, id) {
            count += 1;
            if let Some(node) = doc.find_node(id) {
                for child in &node.children {
                    queue.push_back(child.id);
                }
            }
        }
    }
}

fn build_test_png() -> Vec<u8> {
    let mut out = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    let mut push_chunk = |tag: &[u8; 4], data: &[u8]| {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(tag);
        out.extend_from_slice(data);
        out.extend_from_slice(&0x1234_5678u32.to_be_bytes());
    };

    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&640u32.to_be_bytes());
    ihdr.extend_from_slice(&480u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    push_chunk(b"IHDR", &ihdr);
    push_chunk(b"tEXt", b"Comment\0Nybble");
    push_chunk(b"IDAT", &[1, 2, 3, 4, 5, 6]);
    push_chunk(b"IEND", &[]);
    out
}

fn build_test_zip(use_zip64: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let name = b"hello.txt";
    let payload = b"hello nybble";
    let local_offset = 0u32;

    // Local file header (30 bytes) + name + payload
    out.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // store
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(payload);

    let cd_offset = out.len() as u64;
    // Central directory header (46 bytes) + name
    out.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&local_offset.to_le_bytes());
    out.extend_from_slice(name);
    let cd_size = (out.len() as u64) - cd_offset;

    if use_zip64 {
        let z64_eocd_off = out.len() as u64;
        out.extend_from_slice(&[0x50, 0x4B, 0x06, 0x06]);
        out.extend_from_slice(&44u64.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&1u64.to_le_bytes());
        out.extend_from_slice(&1u64.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());

        // ZIP64 EOCD Locator (20 bytes)
        out.extend_from_slice(&[0x50, 0x4B, 0x06, 0x07]);
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&z64_eocd_off.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
    }

    // Standard EOCD (22 bytes)
    out.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    let e16: u16 = if use_zip64 { 0xFFFF } else { 1 };
    let s32: u32 = if use_zip64 {
        0xFFFF_FFFF
    } else {
        cd_size as u32
    };
    let o32: u32 = if use_zip64 {
        0xFFFF_FFFF
    } else {
        cd_offset as u32
    };
    out.extend_from_slice(&e16.to_le_bytes());
    out.extend_from_slice(&e16.to_le_bytes());
    out.extend_from_slice(&s32.to_le_bytes());
    out.extend_from_slice(&o32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn build_test_pe(pe64: bool) -> Vec<u8> {
    let mut out = vec![0u8; 512];
    out[0..2].copy_from_slice(b"MZ");
    let e_lfanew: usize = 0x80;
    out[60..64].copy_from_slice(&(e_lfanew as u32).to_le_bytes());

    out[e_lfanew..e_lfanew + 4].copy_from_slice(b"PE\0\0");
    let coff = e_lfanew + 4;
    let machine: u16 = if pe64 { 0x8664 } else { 0x014C };
    let opt_size: u16 = if pe64 { 128 } else { 112 };
    out[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
    out[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    out[coff + 16..coff + 18].copy_from_slice(&opt_size.to_le_bytes());

    let opt = coff + 20;
    let magic: u16 = if pe64 { 0x020B } else { 0x010B };
    out[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
    out[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry RVA
    let rva_cnt_off = opt + if pe64 { 108 } else { 92 };
    let dir_off = opt + if pe64 { 112 } else { 96 };
    out[rva_cnt_off..rva_cnt_off + 4].copy_from_slice(&1u32.to_le_bytes());
    out[dir_off..dir_off + 4].copy_from_slice(&0x2000u32.to_le_bytes());
    out[dir_off + 4..dir_off + 8].copy_from_slice(&64u32.to_le_bytes());

    let sec = opt + opt_size as usize;
    out[sec..sec + 5].copy_from_slice(b".text");
    out[sec + 8..sec + 12].copy_from_slice(&32u32.to_le_bytes());
    out[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    out[sec + 16..sec + 20].copy_from_slice(&32u32.to_le_bytes());
    out[sec + 20..sec + 24].copy_from_slice(&440u32.to_le_bytes());
    out
}

fn build_test_elf64_le() -> Vec<u8> {
    let mut out = vec![0u8; 512];
    out[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    out[4] = 2; // 64-bit
    out[5] = 1; // LE
    out[6] = 1;
    out[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    out[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86_64
    out[24..32].copy_from_slice(&0x1000u64.to_le_bytes()); // e_entry
    out[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    out[40..48].copy_from_slice(&128u64.to_le_bytes()); // e_shoff
    out[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    out[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    out[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    out[60..62].copy_from_slice(&2u16.to_le_bytes()); // e_shnum
    out[62..64].copy_from_slice(&1u16.to_le_bytes()); // e_shstrndx

    // PHDR at 64
    out[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    out[64 + 8..64 + 16].copy_from_slice(&0u64.to_le_bytes());
    out[64 + 32..64 + 40].copy_from_slice(&256u64.to_le_bytes());

    // Section 0: NULL at 128; Section 1: .shstrtab at 192
    let sh1 = 192;
    out[sh1..sh1 + 4].copy_from_slice(&1u32.to_le_bytes()); // sh_name offset 1
    out[sh1 + 4..sh1 + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
    out[sh1 + 24..sh1 + 32].copy_from_slice(&320u64.to_le_bytes()); // sh_offset
    out[sh1 + 32..sh1 + 40].copy_from_slice(&16u64.to_le_bytes()); // sh_size

    out[320..331].copy_from_slice(b"\0.shstrtab\0");
    out
}

fn build_test_macho_fat_and_thin() -> Vec<u8> {
    let mut out = vec![0u8; 512];
    // Fat header at 0 (1 arch slice at offset 64, size 256)
    out[0..4].copy_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    out[4..8].copy_from_slice(&1u32.to_be_bytes());
    out[8..12].copy_from_slice(&0x0100_000Cu32.to_be_bytes()); // arm64
    out[16..20].copy_from_slice(&64u32.to_be_bytes()); // slice offset
    out[20..24].copy_from_slice(&256u32.to_be_bytes()); // slice size

    // Thin Mach-O 64 LE at offset 64
    let m = 64;
    out[m..m + 4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    out[m + 4..m + 8].copy_from_slice(&0x0100_000Cu32.to_le_bytes());
    out[m + 12..m + 16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    out[m + 16..m + 20].copy_from_slice(&1u32.to_le_bytes()); // 1 load cmd
    out[m + 20..m + 24].copy_from_slice(&152u32.to_le_bytes()); // sizeofcmds = 72 + 80

    // LC_SEGMENT_64 (cmd = 0x19, cmdsize = 152, 1 section)
    let lc = m + 32;
    out[lc..lc + 4].copy_from_slice(&0x19u32.to_le_bytes());
    out[lc + 4..lc + 8].copy_from_slice(&152u32.to_le_bytes());
    out[lc + 8..lc + 14].copy_from_slice(b"__TEXT");
    out[lc + 48..lc + 56].copy_from_slice(&256u64.to_le_bytes()); // filesize
    out[lc + 64..lc + 68].copy_from_slice(&1u32.to_le_bytes()); // nsects

    // Section 64 (80 bytes) at lc + 72
    let sec = lc + 72;
    out[sec..sec + 6].copy_from_slice(b"__text");
    out[sec + 16..sec + 22].copy_from_slice(b"__TEXT");
    out[sec + 40..sec + 48].copy_from_slice(&16u64.to_le_bytes()); // size
    out[sec + 48..sec + 52].copy_from_slice(&220u32.to_le_bytes()); // offset within slice
    out
}

#[test]
fn parses_png_and_lazily_expands_ihdr() {
    let src = SliceSource::from(build_test_png());
    assert_eq!(sniff(&src), FormatKind::Png);

    let mut doc = ParsedDocument::parse(&src, ParseLimits::default());
    assert_eq!(doc.format, FormatKind::Png);
    assert_eq!(doc.roots.len(), 5); // Signature + IHDR + tEXt + IDAT + IEND
    assert_eq!(doc.roots[1].name, "IHDR");
    assert!(doc.roots[1].summary.contains("640x480"));
    assert!(!doc.roots[1].children_loaded);

    let ihdr_id = doc.roots[1].id;
    assert!(doc.expand_node(&src, ihdr_id));
    let ihdr = doc.find_node(ihdr_id).unwrap();
    assert!(ihdr.children_loaded);
    assert_eq!(ihdr.children.len(), 4);
    assert_eq!(ihdr.children[2].children[0].summary, "640 px");
    assert_eq!(ihdr.children[2].children[1].summary, "480 px");

    // Bidirectional sync checks deepest node covering Width bytes
    let width_id = ihdr.children[2].children[0].id;
    assert_eq!(doc.deepest_node_at(16), Some(width_id));
    assert!(!doc.collect_spans().is_empty());
}

#[test]
fn parses_zip_and_zip64_lazily() {
    for use_zip64 in [false, true] {
        let src = SliceSource::from(build_test_zip(use_zip64));
        assert_eq!(sniff(&src), FormatKind::Zip);

        let mut doc = ParsedDocument::parse(&src, ParseLimits::default());
        assert_eq!(doc.format, FormatKind::Zip);
        let cd_id = doc
            .roots
            .iter()
            .find(|n| n.name == "Central Directory")
            .unwrap()
            .id;
        assert!(doc.expand_node(&src, cd_id));
        let cd = doc.find_node(cd_id).unwrap();
        assert_eq!(cd.children.len(), 1);
        assert_eq!(cd.children[0].name, "hello.txt");

        let entry_id = cd.children[0].id;
        assert!(doc.expand_node(&src, entry_id));
        let entry = doc.find_node(entry_id).unwrap();
        assert!(entry.children.iter().any(|c| c.name == "Compressed Data"));
    }
}

#[test]
fn parses_pe32_and_pe64() {
    for pe64 in [false, true] {
        let src = SliceSource::from(build_test_pe(pe64));
        assert_eq!(sniff(&src), FormatKind::Pe);
        let mut doc = ParsedDocument::parse(&src, ParseLimits::default());
        assert!(doc.roots.iter().any(|n| n.name == "PE Signature"));
        let sec_tbl_id = doc
            .roots
            .iter()
            .find(|n| n.name == "Section Table")
            .unwrap()
            .id;
        assert!(doc.expand_node(&src, sec_tbl_id));
        let sec_tbl = doc.find_node(sec_tbl_id).unwrap();
        assert_eq!(sec_tbl.children[0].name, ".text");
    }
}

#[test]
fn parses_elf64_and_resolves_shstrtab() {
    let src = SliceSource::from(build_test_elf64_le());
    assert_eq!(sniff(&src), FormatKind::Elf);
    let mut doc = ParsedDocument::parse(&src, ParseLimits::default());
    let sh_id = doc
        .roots
        .iter()
        .find(|n| n.name == "Section Headers")
        .unwrap()
        .id;
    assert!(doc.expand_node(&src, sh_id));
    let sh = doc.find_node(sh_id).unwrap();
    assert_eq!(sh.children.len(), 2);
    assert_eq!(sh.children[1].name, ".shstrtab");
}

#[test]
fn parses_fat_and_thin_macho_and_current_executable() {
    let src = SliceSource::from(build_test_macho_fat_and_thin());
    assert_eq!(sniff(&src), FormatKind::MachO);
    let mut doc = ParsedDocument::parse(&src, ParseLimits::default());
    expand_all(&mut doc, &src, 32);
    assert!(doc.total_loaded_nodes() >= 5);

    // Also ensure Java .class (0xCAFEBABE + major=65) is NOT misclassified as Fat Mach-O
    let java_class = [0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x41, 0x00, 0x10];
    assert_eq!(sniff_header(&java_class), FormatKind::Unknown);

    // Smoke test parsing our own compiled test binary on macOS (Mach-O) or Linux (ELF) or Windows (PE)
    if let Ok(exe_path) = std::env::current_exe() {
        let paged = nybble_core::PagedFile::open(&exe_path).unwrap();
        let mut real_doc = ParsedDocument::parse(&paged, ParseLimits::default());
        assert_ne!(real_doc.format, FormatKind::Unknown);
        if let Some(first_lazy) = real_doc.roots.iter().find(|n| n.has_children).map(|n| n.id) {
            real_doc.expand_node(&paged, first_lazy);
        }
    }
}

fn build_test_sqlite() -> Vec<u8> {
    let mut out = vec![0u8; 1024];
    out[..16].copy_from_slice(b"SQLite format 3\0");
    out[16..18].copy_from_slice(&1024u16.to_be_bytes());
    out[18] = 1;
    out[19] = 1;
    out[28..32].copy_from_slice(&1u32.to_be_bytes());
    out[56..60].copy_from_slice(&1u32.to_be_bytes());
    out[96..100].copy_from_slice(&3_045_000u32.to_be_bytes());
    // Page 1 B-tree Leaf Table header at offset 100
    out[100] = 0x0D;
    out[103..105].copy_from_slice(&1u16.to_be_bytes()); // 1 cell
    out[105..107].copy_from_slice(&900u16.to_be_bytes());
    out[108..110].copy_from_slice(&900u16.to_be_bytes());
    out
}

fn build_test_mp4() -> Vec<u8> {
    let mut out = Vec::new();
    let push_box = |dst: &mut Vec<u8>, tag: &[u8; 4], body: &[u8]| {
        dst.extend_from_slice(&((8 + body.len()) as u32).to_be_bytes());
        dst.extend_from_slice(tag);
        dst.extend_from_slice(body);
    };
    push_box(&mut out, b"ftyp", b"isom\0\0\x02\0isommp41");

    let mut mvhd_body = vec![0u8; 96];
    mvhd_body[12..16].copy_from_slice(&1000u32.to_be_bytes());
    mvhd_body[16..20].copy_from_slice(&5000u32.to_be_bytes());
    let mut mvhd = Vec::new();
    push_box(&mut mvhd, b"mvhd", &mvhd_body);
    push_box(&mut out, b"moov", &mvhd);

    // 64-bit largesize mdat box
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(b"mdat");
    out.extend_from_slice(&20u64.to_be_bytes());
    out.extend_from_slice(&[1, 2, 3, 4]);
    out
}

fn build_test_pdf() -> Vec<u8> {
    let mut out = b"%PDF-1.7\n".to_vec();
    let obj1_off = out.len();
    out.extend_from_slice(b"1 0 obj\n<< /Length 5 >>\nstream\nHELLO\nendstream\nendobj\n");
    let xref_off = out.len();
    out.extend_from_slice(b"xref\n0 2\n0000000000 65535 f \n");
    out.extend_from_slice(format!("{obj1_off:010} 00000 n \n").as_bytes());
    out.extend_from_slice(b"trailer\n<< /Size 2 /Root 1 0 R >>\nstartxref\n");
    out.extend_from_slice(format!("{xref_off}\n%%EOF\n").as_bytes());
    out
}

fn build_test_wav() -> Vec<u8> {
    let mut body = b"WAVE".to_vec();
    body.extend_from_slice(b"fmt ");
    body.extend_from_slice(&16u32.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes()); // PCM
    body.extend_from_slice(&2u16.to_le_bytes()); // stereo
    body.extend_from_slice(&44100u32.to_le_bytes());
    body.extend_from_slice(&176400u32.to_le_bytes());
    body.extend_from_slice(&4u16.to_le_bytes());
    body.extend_from_slice(&16u16.to_le_bytes());

    body.extend_from_slice(b"LIST");
    let info_chunk = [b"INAM".as_slice(), &6u32.to_le_bytes(), b"Nybble"].concat();
    body.extend_from_slice(&((4 + info_chunk.len()) as u32).to_le_bytes());
    body.extend_from_slice(b"INFO");
    body.extend_from_slice(&info_chunk);

    body.extend_from_slice(b"data");
    body.extend_from_slice(&4u32.to_le_bytes());
    body.extend_from_slice(&[0u8; 4]);

    let mut out = b"RIFF".to_vec();
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

#[test]
fn malformed_and_mutated_inputs_never_panic() {
    let seeds = [
        build_test_png(),
        build_test_zip(false),
        build_test_zip(true),
        build_test_pe(true),
        build_test_elf64_le(),
        build_test_macho_fat_and_thin(),
        build_test_sqlite(),
        build_test_mp4(),
        build_test_pdf(),
        build_test_wav(),
    ];

    let mut rng: u64 = 0x1234_5678_9ABC_DEF0;
    let mut next_u64 = || -> u64 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    for iter in 0..500 {
        let mut data = seeds[iter % seeds.len()].clone();
        // Mutate 1..8 bytes with extremes (0xFF, 0x00, random)
        let mutations = (next_u64() % 8) + 1;
        for _ in 0..mutations {
            if !data.is_empty() {
                let idx = (next_u64() as usize) % data.len();
                data[idx] = match next_u64() % 4 {
                    0 => 0xFF,
                    1 => 0x00,
                    2 => 0x7F,
                    _ => (next_u64() & 0xFF) as u8,
                };
            }
        }
        // Randomly truncate
        if next_u64() % 3 == 0 && !data.is_empty() {
            let new_len = (next_u64() as usize) % data.len();
            data.truncate(new_len);
        }

        let src = SliceSource::from(data);
        let _ = sniff(&src);
        let mut doc = ParsedDocument::parse(&src, ParseLimits::default());
        expand_all(&mut doc, &src, 64);
        assert!(doc.total_loaded_nodes() < 10_000);
    }
}

#[test]
fn fuzz_seeds_are_valid_and_parse_cleanly() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let cases = [
        ("fuzz/seeds/png/minimal.png", FormatKind::Png),
        ("fuzz/seeds/zip/minimal.zip", FormatKind::Zip),
        ("fuzz/seeds/pe/minimal.pe", FormatKind::Pe),
        ("fuzz/seeds/elf/minimal.elf", FormatKind::Elf),
        ("fuzz/seeds/macho/minimal.macho", FormatKind::MachO),
        ("fuzz/seeds/sqlite/minimal.sqlite", FormatKind::Sqlite),
        ("fuzz/seeds/mp4/minimal.mp4", FormatKind::Mp4),
        ("fuzz/seeds/pdf/minimal.pdf", FormatKind::Pdf),
        ("fuzz/seeds/wav/minimal.wav", FormatKind::Wav),
    ];

    for (rel_path, expected_format) in cases {
        let bytes = std::fs::read(manifest_dir.join(rel_path)).expect(rel_path);
        let src = SliceSource::from(bytes);
        assert_eq!(sniff(&src), expected_format, "seed {rel_path}");
        let mut doc = ParsedDocument::parse(&src, ParseLimits::default());
        assert_eq!(doc.format, expected_format, "seed {rel_path}");
        assert!(
            !doc.roots.is_empty(),
            "seed {rel_path} produced no root nodes"
        );
        let initial_nodes = doc.total_loaded_nodes();
        expand_all(&mut doc, &src, 64);
        assert!(
            doc.total_loaded_nodes() > initial_nodes,
            "seed {rel_path} failed to lazily expand child nodes"
        );
    }

    // Schema fuzz seed (`toml\0\0payload`)
    let schema_seed = std::fs::read(manifest_dir.join("fuzz/seeds/schema/qoi_seed"))
        .expect("fuzz/seeds/schema/qoi_seed");
    let split = schema_seed
        .windows(2)
        .position(|w| w == b"\0\0")
        .expect("schema seed separator");
    let toml_text = std::str::from_utf8(&schema_seed[..split]).expect("valid schema utf8");
    let spec = SchemaSpec::from_toml(toml_text).expect("valid schema seed");
    let payload_src = SliceSource::from(&schema_seed[split + 2..]);
    assert!(spec.matches(&payload_src));
    let schema_doc = ParsedDocument::parse_with_schema(&payload_src, ParseLimits::default(), &spec);
    assert!(!schema_doc.roots.is_empty());
}

#[test]
fn parses_sqlite_mp4_pdf_and_wav_lazily_with_breadcrumbs() {
    // SQLite
    let sq_src = SliceSource::from(build_test_sqlite());
    assert_eq!(sniff(&sq_src), FormatKind::Sqlite);
    let mut sq_doc = ParsedDocument::parse(&sq_src, ParseLimits::default());
    expand_all(&mut sq_doc, &sq_src, 32);
    assert!(sq_doc.format_path_at(16).unwrap().contains("Page Size"));
    assert!(
        sq_doc
            .format_path_at(100)
            .unwrap()
            .contains("B-tree Page Header")
    );

    // MP4 (with largesize mdat)
    let mp4_src = SliceSource::from(build_test_mp4());
    assert_eq!(sniff(&mp4_src), FormatKind::Mp4);
    let mut mp4_doc = ParsedDocument::parse(&mp4_src, ParseLimits::default());
    expand_all(&mut mp4_doc, &mp4_src, 32);
    assert!(mp4_doc.roots.iter().any(|n| n.name == "mdat"));
    assert!(mp4_doc.format_path_at(8).unwrap().contains("Major Brand"));

    // PDF (xref + stream object)
    let pdf_src = SliceSource::from(build_test_pdf());
    assert_eq!(sniff(&pdf_src), FormatKind::Pdf);
    let mut pdf_doc = ParsedDocument::parse(&pdf_src, ParseLimits::default());
    expand_all(&mut pdf_doc, &pdf_src, 32);
    assert!(pdf_doc.format_path_at(45).unwrap().contains("Stream Data"));

    // WAV (fmt + LIST/INFO + data)
    let wav_src = SliceSource::from(build_test_wav());
    assert_eq!(sniff(&wav_src), FormatKind::Wav);
    let mut wav_doc = ParsedDocument::parse(&wav_src, ParseLimits::default());
    expand_all(&mut wav_doc, &wav_src, 32);
    assert!(wav_doc.format_path_at(24).unwrap().contains("Sample Rate"));
    assert!(wav_doc.format_path_at(48).unwrap().contains("INAM"));
}

#[test]
fn declarative_schemas_load_match_expand_and_reject_invalid_specs() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let schemas_dir = manifest_dir.join("../../schemas");
    let mut reg = SchemaRegistry::new();
    let count = reg.load_dir(&schemas_dir).unwrap();
    assert!(count >= 2);

    // QOI synthetic image
    let mut qoi = b"qoif".to_vec();
    qoi.extend_from_slice(&320u32.to_be_bytes());
    qoi.extend_from_slice(&240u32.to_be_bytes());
    qoi.push(4); // RGBA
    qoi.push(0); // sRGB
    qoi.extend_from_slice(&[0xFE, 10, 20, 30, 255]);
    qoi.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
    let qoi_src = SliceSource::from(qoi);
    let qoi_doc = ParsedDocument::parse_with_schemas(&qoi_src, ParseLimits::default(), &reg);
    assert_eq!(qoi_doc.format, FormatKind::Custom);
    assert_eq!(qoi_doc.format_label, "QOI Image");
    assert!(qoi_doc.format_path_at(12).unwrap().contains("RGBA (4)"));

    // BMP synthetic image (tests nested struct + switch + offset_from)
    let mut bmp = vec![0u8; 70];
    let bmp_len = bmp.len() as u32;
    bmp[0..2].copy_from_slice(b"BM");
    bmp[2..6].copy_from_slice(&bmp_len.to_le_bytes());
    bmp[10..14].copy_from_slice(&54u32.to_le_bytes()); // PixelOffset
    bmp[14..18].copy_from_slice(&40u32.to_le_bytes()); // DibHeaderSize = 40
    bmp[18..22].copy_from_slice(&4i32.to_le_bytes()); // Width
    bmp[22..26].copy_from_slice(&4i32.to_le_bytes()); // Height
    bmp[26..28].copy_from_slice(&1u16.to_le_bytes()); // Planes
    bmp[28..30].copy_from_slice(&24u16.to_le_bytes()); // BitsPerPixel
    let bmp_src = SliceSource::from(bmp);
    let bmp_doc = ParsedDocument::parse_with_schemas(&bmp_src, ParseLimits::default(), &reg);
    assert_eq!(bmp_doc.format, FormatKind::Custom);
    assert_eq!(bmp_doc.format_label, "Windows Bitmap (BMP)");
    assert!(bmp_doc.format_path_at(60).unwrap().contains("Pixel Data"));

    // Lazy array expansion via inline TOML schema
    let array_toml = r#"
name = "Simple Table"
id = "simple-table"
endian = "little"

[[magics]]
offset = 0
hex = "54 42 4C 31"

[[fields]]
name = "Magic"
kind = "ascii"
len = 4

[[fields]]
name = "Count"
kind = "u16"

[[fields]]
name = "Entries"
kind = "array"
count_from = "Count"

[[fields.item_fields]]
name = "Key"
kind = "u16"

[[fields.item_fields]]
name = "Value"
kind = "u32"
"#;
    let spec = SchemaSpec::from_toml(array_toml).unwrap();
    let mut tbl_bytes = b"TBL1".to_vec();
    tbl_bytes.extend_from_slice(&2u16.to_le_bytes());
    tbl_bytes.extend_from_slice(&10u16.to_le_bytes());
    tbl_bytes.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    tbl_bytes.extend_from_slice(&20u16.to_le_bytes());
    tbl_bytes.extend_from_slice(&0xCAFE_BABEu32.to_le_bytes());
    let tbl_src = SliceSource::from(tbl_bytes);
    let mut tbl_doc = ParsedDocument::parse_with_schema(&tbl_src, ParseLimits::default(), &spec);
    expand_all(&mut tbl_doc, &tbl_src, 16);
    assert!(tbl_doc.format_path_at(14).unwrap().contains("Item #1"));

    // Reject invalid schemas cleanly
    assert!(SchemaSpec::from_toml("name = \"\"\nid = \"x\"").is_err());
    assert!(
        SchemaSpec::from_toml(
            "name = \"Bad\"\nid = \"bad\"\n[[magics]]\nhex = \"ZZ\"\n[[fields]]\nname = \"a\"\nkind = \"u8\""
        )
        .is_err()
    );
    assert!(
        SchemaSpec::from_toml(
            "name = \"Bad\"\nid = \"bad\"\n[[fields]]\nname = \"raw\"\nkind = \"bytes\""
        )
        .is_err()
    );

    // Adversarial malformed TOML + binary fuzz-regression loop
    for i in 0..100u8 {
        let garbage = format!("name = \"x\"\nid = \"x\"\n[[fields]]\nname = \"f\"\nkind = \"{i}\"");
        let _ = SchemaSpec::from_toml(&garbage);
    }
}

#[test]
fn schema_fixed_stride_array_advances_to_trailer_and_zero_advance_terminates() {
    let fixed_toml = r#"
name = "Fixed Table"
id = "fixed-table"
endian = "little"

[[fields]]
name = "Magic"
kind = "ascii"
len = 4

[[fields]]
name = "Count"
kind = "u16"

[[fields]]
name = "Entries"
kind = "array"
count_from = "Count"

[[fields.item_fields]]
name = "Key"
kind = "u16"

[[fields.item_fields]]
name = "Value"
kind = "u32"

[[fields]]
name = "Trailer"
kind = "u32"
format = "hex"
"#;
    let spec = SchemaSpec::from_toml(fixed_toml).unwrap();
    let mut data = b"TBL1".to_vec();
    data.extend_from_slice(&2u16.to_le_bytes());
    data.extend_from_slice(&1u16.to_le_bytes());
    data.extend_from_slice(&100u32.to_le_bytes());
    data.extend_from_slice(&2u16.to_le_bytes());
    data.extend_from_slice(&200u32.to_le_bytes());
    data.extend_from_slice(&0xCAFE_BABEu32.to_le_bytes()); // offset 18

    let src = SliceSource::from(data);
    let mut doc = ParsedDocument::parse_with_schema(&src, ParseLimits::default(), &spec);
    let entries = doc.roots.iter().find(|n| n.name == "Entries").unwrap();
    assert_eq!(entries.offset, 6);
    assert_eq!(entries.length, 12);
    let trailer = doc.roots.iter().find(|n| n.name == "Trailer").unwrap();
    assert_eq!(trailer.offset, 18);
    assert_eq!(trailer.length, 4);
    assert_eq!(trailer.summary, "0xCAFEBABE");
    expand_all(&mut doc, &src, 16);
    assert!(doc.format_path_at(18).unwrap().contains("Trailer"));

    // Zero-advance item schema must terminate immediately rather than duplicating 50 items
    let zero_toml = r#"
name = "Zero Advance"
id = "zero-advance"

[[fields]]
name = "Items"
kind = "array"
count = 50

[[fields.item_fields]]
name = "Empty"
kind = "bytes"
len = 0
"#;
    let zero_spec = SchemaSpec::from_toml(zero_toml).unwrap();
    let z_src = SliceSource::from(vec![1, 2, 3, 4]);
    let mut z_doc = ParsedDocument::parse_with_schema(&z_src, ParseLimits::default(), &zero_spec);
    expand_all(&mut z_doc, &z_src, 128);
    assert!(z_doc.roots[0].children.len() <= 1);

    // CString with max_len = 0 clamps safely to 1 and decodes single-read
    let cstr_toml = r#"
name = "Zero CStr"
id = "zero-cstr"

[[fields]]
name = "Label"
kind = "cstring"
max_len = 0
"#;
    let c_spec = SchemaSpec::from_toml(cstr_toml).unwrap();
    let c_src = SliceSource::from(b"A\0B".to_vec());
    let c_doc = ParsedDocument::parse_with_schema(&c_src, ParseLimits::default(), &c_spec);
    assert_eq!(c_doc.roots[0].length, 1);
    assert!(c_doc.roots[0].summary.contains("\"A\""));
}

#[test]
fn mp4_largesize_leaf_and_quicktime_meta_parse_cleanly() {
    let mut data = Vec::new();
    // 64-bit largesize ftyp box (28 bytes total: 16B header + "isom" + 0 + "isom")
    data.extend_from_slice(&1u32.to_be_bytes());
    data.extend_from_slice(b"ftyp");
    data.extend_from_slice(&28u64.to_be_bytes());
    data.extend_from_slice(b"isom");
    data.extend_from_slice(&0u32.to_be_bytes());
    data.extend_from_slice(b"isom");

    // QuickTime-style meta box (no 4-byte FullBox header, starts directly with hdlr)
    let mut hdlr_qt = Vec::new();
    hdlr_qt.extend_from_slice(&16u32.to_be_bytes());
    hdlr_qt.extend_from_slice(b"hdlr");
    hdlr_qt.extend_from_slice(&[0u8; 8]);
    data.extend_from_slice(&((8 + hdlr_qt.len()) as u32).to_be_bytes());
    data.extend_from_slice(b"meta");
    data.extend_from_slice(&hdlr_qt);

    // ISOBMFF-style meta box (4-byte version/flags header + hdlr child box)
    let mut meta_iso = vec![0u8; 4];
    meta_iso.extend_from_slice(&hdlr_qt);
    data.extend_from_slice(&((8 + meta_iso.len()) as u32).to_be_bytes());
    data.extend_from_slice(b"meta");
    data.extend_from_slice(&meta_iso);

    let src = SliceSource::from(data);
    assert_eq!(sniff(&src), FormatKind::Mp4);
    let mut doc = ParsedDocument::parse(&src, ParseLimits::default());
    expand_all(&mut doc, &src, 32);

    let ftyp = doc.roots.iter().find(|n| n.name == "ftyp").unwrap();
    let large = ftyp
        .children
        .iter()
        .find(|n| n.name == "Large Size")
        .unwrap();
    assert_eq!((large.offset, large.length), (8, 8));
    let brand = ftyp
        .children
        .iter()
        .find(|n| n.name == "Major Brand")
        .unwrap();
    assert_eq!(brand.offset, 16);

    let metas: Vec<_> = doc.roots.iter().filter(|n| n.name == "meta").collect();
    assert_eq!(metas.len(), 2);
    assert!(metas[0].children.iter().any(|c| c.name == "hdlr"));
    assert!(metas[1].children.iter().any(|c| c.name == "hdlr"));
}

#[test]
fn pdf_stream_keyword_ignores_substrings_and_xref_stops_at_trailer() {
    let mut out = b"%PDF-1.7\n".to_vec();
    let obj1_off = out.len();
    out.extend_from_slice(b"1 0 obj\n<< /Filter /Bitstream /Title (downstream) >>\nendobj\n");
    let xref_off = out.len();
    out.extend_from_slice(b"xref\n0 2\n0000000000 65535 f \n");
    out.extend_from_slice(format!("{obj1_off:010} 00000 n \n").as_bytes());
    let trailer_off = out.len();
    out.extend_from_slice(b"trailer\n<< /Size 2 /Root 1 0 R >>\nstartxref\n");
    out.extend_from_slice(format!("{xref_off}\n%%EOF\n").as_bytes());

    let src = SliceSource::from(out);
    assert_eq!(sniff(&src), FormatKind::Pdf);
    let mut doc = ParsedDocument::parse(&src, ParseLimits::default());
    expand_all(&mut doc, &src, 32);

    let xref = doc
        .roots
        .iter()
        .find(|n| n.name == "Cross-Reference Table")
        .unwrap();
    assert_eq!(xref.end_offset(), trailer_off as u64);

    let obj = xref
        .children
        .iter()
        .find(|n| n.name == "Object 1 0 R")
        .unwrap();
    assert!(obj.children.iter().any(|c| c.name == "Indirect Object"));
    assert!(!obj.children.iter().any(|c| c.name == "Stream Data"));
}

#[test]
fn streamed_wav_with_zero_riff_size_parses_chunks() {
    let mut wav = build_test_wav();
    wav[4..8].copy_from_slice(&0u32.to_le_bytes());

    let src = SliceSource::from(wav);
    assert_eq!(sniff(&src), FormatKind::Wav);
    let mut doc = ParsedDocument::parse(&src, ParseLimits::default());
    expand_all(&mut doc, &src, 32);

    assert!(doc.roots.iter().any(|n| n.name == "fmt "));
    assert!(doc.roots.iter().any(|n| n.name == "data"));
    assert!(doc.format_path_at(24).unwrap().contains("Sample Rate"));
}

#[test]
fn specificity_and_sniffer_edge_cases() {
    // SQLite with Database Pages expanded and SQLite Header unexpanded must still
    // resolve offset 16 to SQLite Header (100 B) rather than Page #1 (4096 B).
    let sq_src = SliceSource::from(build_test_sqlite());
    let mut sq_doc = ParsedDocument::parse(&sq_src, ParseLimits::default());
    let db_pages_id = sq_doc
        .roots
        .iter()
        .find(|n| n.name == "Database Pages")
        .unwrap()
        .id;
    assert!(sq_doc.expand_node(&sq_src, db_pages_id));
    assert_eq!(
        sq_doc
            .format_path_at(16)
            .as_deref()
            .map(|s| s.split(" (").next().unwrap_or("")),
        Some("SQLite Header")
    );

    // Arbitrary text mentioning "%PDF-" without X.Y version must not sniff as PDF
    let fake_pdf = SliceSource::from(b"hello %PDF- without version marker\n".to_vec());
    assert_eq!(sniff(&fake_pdf), FormatKind::Unknown);
}

#[test]
fn parses_wasm_sections_lazily() {
    let mut wasm = b"\0asm\x01\x00\x00\x00".to_vec();
    // Custom section (id=0): name_len=4 ("demo") + payload
    wasm.extend_from_slice(&[0x00, 0x09, 0x04]);
    wasm.extend_from_slice(b"demo");
    wasm.extend_from_slice(&[1, 2, 3, 4]);
    // Type section (id=1): 1 func type () -> ()
    wasm.extend_from_slice(&[0x01, 0x04, 0x01, 0x60, 0x00, 0x00]);

    let src = SliceSource::from(wasm);
    assert_eq!(sniff(&src), FormatKind::Wasm);
    let mut doc = ParsedDocument::parse(&src, ParseLimits::default());
    assert_eq!(doc.format, FormatKind::Wasm);
    assert!(
        doc.roots
            .iter()
            .any(|n| n.name == "WASM Version" && n.summary == "v1")
    );
    assert!(
        doc.roots
            .iter()
            .any(|n| n.name == "Section Custom" && n.summary.contains("demo"))
    );

    doc.expand_to_depth(&src, 3, 256);
    let custom = doc
        .roots
        .iter()
        .find(|n| n.name == "Section Custom")
        .unwrap();
    assert!(
        custom
            .children
            .iter()
            .any(|c| c.name == "Custom Name" && c.summary.contains("demo"))
    );
    let type_sec = doc.roots.iter().find(|n| n.name == "Section Type").unwrap();
    assert!(
        type_sec
            .children
            .iter()
            .any(|c| c.name == "Vector Entry Count" && c.summary == "1")
    );
}

#[test]
fn parses_pcap_and_pcapng_captures() {
    // Classic PCAP LE nanosecond
    let mut pcap = Vec::new();
    pcap.extend_from_slice(&0xA1B2_3C4Du32.to_le_bytes()); // ns magic (0x4D 0x3C 0xB2 0xA1)
    pcap.extend_from_slice(&2u16.to_le_bytes());
    pcap.extend_from_slice(&4u16.to_le_bytes());
    pcap.extend_from_slice(&0i32.to_le_bytes());
    pcap.extend_from_slice(&0u32.to_le_bytes());
    pcap.extend_from_slice(&65535u32.to_le_bytes());
    pcap.extend_from_slice(&1u32.to_le_bytes()); // Ethernet
    pcap.extend_from_slice(&1700000000u32.to_le_bytes());
    pcap.extend_from_slice(&500u32.to_le_bytes());
    pcap.extend_from_slice(&4u32.to_le_bytes());
    pcap.extend_from_slice(&4u32.to_le_bytes());
    pcap.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

    let pcap_src = SliceSource::from(pcap);
    assert_eq!(sniff(&pcap_src), FormatKind::Pcap);
    let mut pcap_doc = ParsedDocument::parse(&pcap_src, ParseLimits::default());
    pcap_doc.expand_to_depth(&pcap_src, 3, 256);
    let records = pcap_doc
        .roots
        .iter()
        .find(|n| n.name == "Packet Records")
        .unwrap();
    assert_eq!(records.children.len(), 1);
    assert!(records.children[0].summary.contains("ns"));
    assert!(
        records.children[0]
            .children
            .iter()
            .any(|c| c.name == "Packet Payload")
    );

    // PCAPNG LE SHB + IDB + EPB
    let mut ng = Vec::new();
    // SHB (28 bytes)
    ng.extend_from_slice(&0x0A0D_0D0Au32.to_le_bytes());
    ng.extend_from_slice(&28u32.to_le_bytes());
    ng.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes());
    ng.extend_from_slice(&1u16.to_le_bytes());
    ng.extend_from_slice(&0u16.to_le_bytes());
    ng.extend_from_slice(&(-1i64).to_le_bytes());
    ng.extend_from_slice(&28u32.to_le_bytes());
    // IDB (20 bytes)
    ng.extend_from_slice(&1u32.to_le_bytes());
    ng.extend_from_slice(&20u32.to_le_bytes());
    ng.extend_from_slice(&1u16.to_le_bytes()); // Ethernet
    ng.extend_from_slice(&0u16.to_le_bytes());
    ng.extend_from_slice(&65535u32.to_le_bytes());
    ng.extend_from_slice(&20u32.to_le_bytes());
    // EPB (36 bytes: 28 header + 4 payload + 4 trailing len)
    ng.extend_from_slice(&6u32.to_le_bytes());
    ng.extend_from_slice(&36u32.to_le_bytes());
    ng.extend_from_slice(&0u32.to_le_bytes()); // iface 0
    ng.extend_from_slice(&0u32.to_le_bytes());
    ng.extend_from_slice(&0u32.to_le_bytes());
    ng.extend_from_slice(&4u32.to_le_bytes());
    ng.extend_from_slice(&4u32.to_le_bytes());
    ng.extend_from_slice(b"PKT!");
    ng.extend_from_slice(&36u32.to_le_bytes());

    let ng_src = SliceSource::from(ng);
    assert_eq!(sniff(&ng_src), FormatKind::PcapNg);
    let mut ng_doc = ParsedDocument::parse(&ng_src, ParseLimits::default());
    ng_doc.expand_to_depth(&ng_src, 2, 256);
    assert_eq!(ng_doc.roots.len(), 3);
    assert!(
        ng_doc.roots[2]
            .children
            .iter()
            .any(|c| c.name == "Packet Data")
    );
}

#[test]
fn parses_tar_gzip_and_zstd_archives() {
    // USTAR TAR
    let mut hdr = [0u8; 512];
    hdr[..9].copy_from_slice(b"notes.txt");
    hdr[100..107].copy_from_slice(b"000644 ");
    hdr[108..115].copy_from_slice(b"000000 ");
    hdr[116..123].copy_from_slice(b"000000 ");
    hdr[124..135].copy_from_slice(b"00000000005");
    hdr[136..147].copy_from_slice(b"00000000000");
    hdr[148..156].copy_from_slice(b"        ");
    hdr[156] = b'0';
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let csum: u32 = hdr.iter().map(|&b| b as u32).sum();
    let csum_str = format!("{csum:06o}\0");
    hdr[148..155].copy_from_slice(csum_str.as_bytes());
    let mut tar = hdr.to_vec();
    tar.extend_from_slice(b"hello");
    tar.resize(512 + 512 + 1024, 0);

    let tar_src = SliceSource::from(tar);
    assert_eq!(sniff(&tar_src), FormatKind::Tar);
    let mut tar_doc = ParsedDocument::parse(&tar_src, ParseLimits::default());
    tar_doc.expand_to_depth(&tar_src, 2, 256);
    assert!(tar_doc.roots.iter().any(|n| n.name == "Entry notes.txt"));
    assert!(
        tar_doc.roots[0]
            .children
            .iter()
            .any(|c| c.name == "Entry Data")
    );

    // Corrupting tar header checksum must prevent false-positive TAR sniffing
    let mut bad_tar = vec![0u8; 512];
    bad_tar[257..263].copy_from_slice(b"ustar\0");
    assert_eq!(sniff(&SliceSource::from(bad_tar)), FormatKind::Unknown);

    // GZIP with FNAME + trailer
    let mut gz = vec![0x1F, 0x8B, 0x08, 0x08, 1, 0, 0, 0, 0, 0x03];
    gz.extend_from_slice(b"test.bin\0");
    gz.extend_from_slice(&[0x03, 0x00]); // empty deflate block
    gz.extend_from_slice(&0xCAFE_BABEu32.to_le_bytes());
    gz.extend_from_slice(&123u32.to_le_bytes());
    let gz_src = SliceSource::from(gz);
    assert_eq!(sniff(&gz_src), FormatKind::Gzip);
    let mut gz_doc = ParsedDocument::parse(&gz_src, ParseLimits::default());
    gz_doc.expand_to_depth(&gz_src, 2, 256);
    assert!(
        gz_doc.roots[0]
            .children
            .iter()
            .any(|c| c.name == "FNAME" && c.summary.contains("test.bin"))
    );
    assert!(
        gz_doc
            .roots
            .iter()
            .any(|n| n.name == "GZIP Trailer" && n.summary.contains("0xCAFEBABE"))
    );

    // Zstandard frame (single_segment=1, checksum=1, fcs=1B=3) + Raw last block (size=3) + 4B csum + Skippable frame
    let mut zst = vec![0x28, 0xB5, 0x2F, 0xFD, 0x24, 0x03];
    let blk_hdr: u32 = (3 << 3) | 1; // last=1, raw=0, size=3
    zst.extend_from_slice(&blk_hdr.to_le_bytes()[..3]);
    zst.extend_from_slice(b"abc");
    zst.extend_from_slice(&0x1122_3344u32.to_le_bytes());
    // Skippable frame (magic 0x184D2A55, len=2)
    zst.extend_from_slice(&0x184D_2A55u32.to_le_bytes());
    zst.extend_from_slice(&2u32.to_le_bytes());
    zst.extend_from_slice(&[0xAA, 0xBB]);

    let zst_src = SliceSource::from(zst);
    assert_eq!(sniff(&zst_src), FormatKind::Zstd);
    let mut zst_doc = ParsedDocument::parse(&zst_src, ParseLimits::default());
    zst_doc.expand_to_depth(&zst_src, 2, 256);
    assert_eq!(zst_doc.roots.len(), 2);
    assert!(
        zst_doc.roots[0]
            .children
            .iter()
            .any(|c| c.name == "Block #0 (Raw)")
    );
    assert!(
        zst_doc.roots[0]
            .children
            .iter()
            .any(|c| c.name == "Content Checksum")
    );
}

#[test]
fn parses_jpeg_webp_and_gif_images() {
    // JPEG: SOI + APP0 (JFIF) + SOF0 + SOS + scan + EOI
    let mut jpg = vec![0xFF, 0xD8];
    jpg.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x09]);
    jpg.extend_from_slice(b"JFIF\0\x01\x01");
    jpg.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 8]);
    jpg.extend_from_slice(&240u16.to_be_bytes());
    jpg.extend_from_slice(&320u16.to_be_bytes());
    jpg.extend_from_slice(&[3, 1, 0x11, 0, 0xFF, 0xDA, 0x00, 0x04, 0x00, 0x00]);
    jpg.extend_from_slice(&[0x12, 0xFF, 0x00, 0x34]); // byte-stuffed FF 00 inside scan
    jpg.extend_from_slice(&[0xFF, 0xD9]);
    let jpg_src = SliceSource::from(jpg);
    assert_eq!(sniff(&jpg_src), FormatKind::Jpeg);
    let mut jpg_doc = ParsedDocument::parse(&jpg_src, ParseLimits::default());
    jpg_doc.expand_to_depth(&jpg_src, 2, 256);
    let sof0 = jpg_doc
        .roots
        .iter()
        .find(|n| n.name.starts_with("SOF0"))
        .unwrap();
    assert!(sof0.summary.contains("320x240"));
    assert!(
        sof0.children
            .iter()
            .any(|c| c.name == "Dimensions" && c.summary.contains("320x240"))
    );
    assert!(
        jpg_doc
            .roots
            .iter()
            .any(|n| n.name == "Entropy-Coded Scan Data" && n.length == 4)
    );
    assert!(jpg_doc.roots.iter().any(|n| n.name.starts_with("EOI")));

    // WebP: VP8X chunk
    let mut webp = b"RIFF".to_vec();
    webp.extend_from_slice(&22u32.to_le_bytes());
    webp.extend_from_slice(b"WEBP");
    webp.extend_from_slice(b"VP8X");
    webp.extend_from_slice(&10u32.to_le_bytes());
    webp.extend_from_slice(&0u32.to_le_bytes()); // flags
    webp.extend_from_slice(&[0x3F, 0x01, 0x00]); // width - 1 = 319 -> 320
    webp.extend_from_slice(&[0xEF, 0x00, 0x00]); // height - 1 = 239 -> 240
    let webp_src = SliceSource::from(webp);
    assert_eq!(sniff(&webp_src), FormatKind::Webp);
    let mut webp_doc = ParsedDocument::parse(&webp_src, ParseLimits::default());
    webp_doc.expand_to_depth(&webp_src, 2, 256);
    assert!(webp_doc.roots[1].summary.contains("320x240"));

    // GIF89a with GCT + GCE + Image + Trailer
    let mut gif = b"GIF89a".to_vec();
    gif.extend_from_slice(&64u16.to_le_bytes());
    gif.extend_from_slice(&48u16.to_le_bytes());
    gif.extend_from_slice(&[0x80, 0x00, 0x00]); // GCT=1, 2 entries (6 B)
    gif.extend_from_slice(&[0, 0, 0, 255, 255, 255]);
    gif.extend_from_slice(&[0x21, 0xF9, 0x04, 0, 0, 0, 0, 0x00]); // GCE
    gif.extend_from_slice(&[0x2C, 0, 0, 0, 0]);
    gif.extend_from_slice(&64u16.to_le_bytes());
    gif.extend_from_slice(&48u16.to_le_bytes());
    gif.extend_from_slice(&[0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3B]); // Image + Trailer
    let gif_src = SliceSource::from(gif);
    assert_eq!(sniff(&gif_src), FormatKind::Gif);
    let mut gif_doc = ParsedDocument::parse(&gif_src, ParseLimits::default());
    gif_doc.expand_to_depth(&gif_src, 2, 256);
    assert!(gif_doc.roots.iter().any(|n| n.name == "Global Color Table"));
    assert!(gif_doc.roots.iter().any(|n| n.name == "GIF Trailer"));
}

#[test]
fn protobuf_never_auto_sniffs_and_expands_explicitly() {
    // Field 1 (varint 150), Field 2 (string "hello"), Field 3 (nested { field 1: 7 })
    let raw = vec![
        0x08, 0x96, 0x01, // field 1 = 150
        0x12, 0x05, b'h', b'e', b'l', b'l', b'o', // field 2 = "hello"
        0x1A, 0x02, 0x08, 0x07, // field 3 = nested message { field 1 = 7 }
    ];
    let src = SliceSource::from(raw);
    assert_eq!(
        sniff(&src),
        FormatKind::Unknown,
        "Protobuf must NEVER auto-sniff"
    );

    let mut doc =
        ParsedDocument::parse_with_format(&src, FormatKind::Protobuf, ParseLimits::default());
    assert_eq!(doc.format, FormatKind::Protobuf);
    assert_eq!(doc.roots.len(), 3);
    assert!(doc.roots[0].summary.contains("150"));
    assert!(doc.roots[1].summary.contains("\"hello\""));
    assert!(doc.roots[2].has_children);

    doc.expand_to_depth(&src, 3, 256);
    assert_eq!(doc.roots[2].children.len(), 1);
    assert!(doc.roots[2].children[0].summary.contains("varint=7"));
}

#[test]
fn curated_schemas_validate_and_parse_ico_asset() {
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent().unwrap().parent().unwrap();
    let schemas_dir = repo_root.join("schemas");

    let mut reg = SchemaRegistry::new();
    let loaded = reg
        .load_dir(&schemas_dir)
        .expect("all bundled schemas valid");
    assert!(
        loaded >= 6,
        "expected at least 6 bundled schemas, got {loaded}"
    );

    // Parse real repo ICO asset via schemas/ico.toml
    let ico_bytes = std::fs::read(repo_root.join("packaging/icons/nybble.ico")).unwrap();
    let ico_src = SliceSource::from(ico_bytes);
    let ico_doc = ParsedDocument::parse_with_schemas(&ico_src, ParseLimits::default(), &reg);
    assert_eq!(ico_doc.format, FormatKind::Custom);
    assert_eq!(ico_doc.format_label, "Windows Icon (ICO)");
    assert!(ico_doc.roots.iter().any(|n| n.name == "DirectoryEntries"));

    // Verify upgraded iNES & Ogg schemas unpack bitfields cleanly
    let mut nes_bytes = vec![0u8; 32];
    nes_bytes[..4].copy_from_slice(b"NES\x1A");
    nes_bytes[4] = 2; // 2x 16 KiB PRG
    nes_bytes[5] = 1; // 1x 8 KiB CHR
    nes_bytes[6] = 0x13; // vertical mirroring + battery + mapper low 1
    nes_bytes[7] = 0x28; // NES 2.0 + mapper high 2
    let nes_src = SliceSource::from(nes_bytes);
    let nes_doc = ParsedDocument::parse_with_schemas(&nes_src, ParseLimits::default(), &reg);
    assert_eq!(nes_doc.format_label, "iNES ROM Image");
    let flags6 = nes_doc
        .roots
        .iter()
        .find(|n| n.name.starts_with("Flags 6"))
        .expect("Flags 6 node");
    assert_eq!(flags6.children.len(), 5);

    let mut ogg_bytes = vec![0u8; 36];
    ogg_bytes[..4].copy_from_slice(b"OggS");
    ogg_bytes[5] = 0x02; // BeginningOfStream
    ogg_bytes[26] = 1; // 1 segment
    ogg_bytes[27] = 4; // 4-byte segment payload
    let ogg_src = SliceSource::from(ogg_bytes);
    let ogg_doc = ParsedDocument::parse_with_schemas(&ogg_src, ParseLimits::default(), &reg);
    assert_eq!(ogg_doc.format_label, "Ogg Container Page");
    let hdr_flag = ogg_doc
        .roots
        .iter()
        .find(|n| n.name == "HeaderTypeFlag")
        .expect("HeaderTypeFlag node");
    assert_eq!(hdr_flag.children.len(), 3);
}

#[test]
fn new_parsers_survive_adversarial_mutations_without_panics() {
    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    let formats = [
        FormatKind::Wasm,
        FormatKind::Pcap,
        FormatKind::PcapNg,
        FormatKind::Tar,
        FormatKind::Gzip,
        FormatKind::Zstd,
        FormatKind::Jpeg,
        FormatKind::Webp,
        FormatKind::Gif,
        FormatKind::Protobuf,
    ];
    let prefixes: &[&[u8]] = &[
        b"\0asm\x01\x00\x00\x00",
        &[0xD4, 0xC3, 0xB2, 0xA1],
        &[
            0x0A, 0x0D, 0x0D, 0x0A, 0x1C, 0, 0, 0, 0x4D, 0x3C, 0x2B, 0x1A,
        ],
        b"",
        &[0x1F, 0x8B, 0x08, 0x1F],
        &[0x28, 0xB5, 0x2F, 0xFD],
        &[0xFF, 0xD8, 0xFF, 0xC0],
        b"RIFF\x10\x00\x00\x00WEBP",
        b"GIF89a",
        &[0x08, 0x01],
    ];
    for (fmt, prefix) in formats.iter().zip(prefixes.iter()) {
        for case in 0..32usize {
            let mut buf = prefix.to_vec();
            for _ in 0..(case * 7 + 16) {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                buf.push((rng & 0xFF) as u8);
            }
            let src = SliceSource::from(buf);
            let mut doc = ParsedDocument::parse_with_format(&src, *fmt, ParseLimits::default());
            doc.expand_to_depth(&src, 4, 256);
        }
    }
}

#[test]
fn phase6_sweep_parser_edge_cases() {
    // 1. WASM Start section (id=8) decodes index + over-range 5-byte LEB128 rejects cleanly
    let mut wasm = b"\0asm\x01\x00\x00\x00".to_vec();
    wasm.extend_from_slice(&[0x08, 0x01, 0x03]); // Start func 3
    wasm.extend_from_slice(&[0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0x10]); // overflow LEB128
    let wasm_src = SliceSource::from(wasm);
    let mut wasm_doc = ParsedDocument::parse(&wasm_src, ParseLimits::default());
    wasm_doc.expand_to_depth(&wasm_src, 3, 256);
    assert!(
        wasm_doc.roots[2]
            .children
            .iter()
            .any(|c| c.name == "Index / Count" && c.summary == "3")
    );
    assert!(
        wasm_doc
            .roots
            .iter()
            .any(|n| n.name.starts_with("Truncated Section"))
    );

    // 2. GZIP Latin-1 FNAME (`caf\xe9.txt`) preserves exact raw NUL offset so FHCRC aligns
    let mut gz = vec![0x1F, 0x8B, 0x08, 0x0A, 0, 0, 0, 0, 0, 0x03]; // FNAME | FHCRC
    gz.extend_from_slice(b"caf\xE9.txt\0");
    gz.extend_from_slice(&0x1234u16.to_le_bytes()); // FHCRC
    gz.extend_from_slice(&[0x03, 0x00]); // deflate
    gz.extend_from_slice(&0u64.to_le_bytes()); // trailer
    let gz_src = SliceSource::from(gz);
    let mut gz_doc = ParsedDocument::parse(&gz_src, ParseLimits::default());
    gz_doc.expand_to_depth(&gz_src, 3, 256);
    let fhcrc = gz_doc.roots[0]
        .children
        .iter()
        .find(|c| c.name == "FHCRC")
        .expect("FHCRC aligned after Latin-1 FNAME");
    assert_eq!(fhcrc.offset, 10 + 9);
    assert_eq!(fhcrc.summary, "0x1234");

    // 3. TAR GNU base-256 valid 64-bit size & overflow/negative rejection + zero block cap
    let mut hdr = [0u8; 512];
    hdr[..7].copy_from_slice(b"big.bin");
    hdr[124] = 0x80; // GNU base-256 positive, 10 bytes
    hdr[135] = 10;
    hdr[148..156].copy_from_slice(b"        ");
    hdr[156] = b'0';
    hdr[257..263].copy_from_slice(b"ustar ");
    let csum: u32 = hdr.iter().map(|&b| b as u32).sum();
    hdr[148..155].copy_from_slice(format!("{csum:06o}\0").as_bytes());
    let mut tar = hdr.to_vec();
    tar.extend_from_slice(&[0x41u8; 512]);
    tar.extend_from_slice(&[0u8; 512]); // only 1 zero block, followed by non-zero trailing data
    tar.extend_from_slice(&[0xBBu8; 512]);
    let tar_src = SliceSource::from(tar);
    let tar_doc = ParsedDocument::parse(&tar_src, ParseLimits::default());
    assert!(tar_doc.roots[0].summary.contains("10 B"));
    let zero_node = tar_doc
        .roots
        .iter()
        .find(|n| n.name == "End-of-Archive Zero Blocks")
        .unwrap();
    assert_eq!(zero_node.length, 512);

    // 4. PCAP ns precision uses 9 digits; truncated PCAPNG block omits bogus trailing length
    let mut pcap_ns = Vec::new();
    pcap_ns.extend_from_slice(&0xA1B2_3C4Du32.to_le_bytes());
    pcap_ns.extend_from_slice(&2u16.to_le_bytes());
    pcap_ns.extend_from_slice(&4u16.to_le_bytes());
    pcap_ns.extend_from_slice(&0u64.to_le_bytes());
    pcap_ns.extend_from_slice(&65535u32.to_le_bytes());
    pcap_ns.extend_from_slice(&1u32.to_le_bytes());
    pcap_ns.extend_from_slice(&1u32.to_le_bytes());
    pcap_ns.extend_from_slice(&7u32.to_le_bytes()); // 7 ns -> .000000007ns
    pcap_ns.extend_from_slice(&2u32.to_le_bytes());
    pcap_ns.extend_from_slice(&2u32.to_le_bytes());
    pcap_ns.extend_from_slice(&[0xAA, 0xBB]);
    let p_src = SliceSource::from(pcap_ns);
    let mut p_doc = ParsedDocument::parse(&p_src, ParseLimits::default());
    p_doc.expand_to_depth(&p_src, 3, 256);
    assert!(p_doc.roots[1].children[0].summary.contains(".000000007ns"));

    let mut trunc_ng = Vec::new();
    trunc_ng.extend_from_slice(&0x0A0D_0D0Au32.to_le_bytes());
    trunc_ng.extend_from_slice(&40u32.to_le_bytes()); // declares 40 B, only 16 B present
    trunc_ng.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes());
    trunc_ng.extend_from_slice(&[1, 0, 0, 0]);
    let ng_src = SliceSource::from(trunc_ng);
    let mut ng_doc = ParsedDocument::parse(&ng_src, ParseLimits::default());
    ng_doc.expand_to_depth(&ng_src, 3, 256);
    assert!(
        !ng_doc.roots[0]
            .children
            .iter()
            .any(|c| c.name == "Trailing Block Length")
    );

    // 5. Streamed WebP with riff_size == 0 still parses chunks
    let mut webp0 = b"RIFF\x00\x00\x00\x00WEBP".to_vec();
    webp0.extend_from_slice(b"VP8L");
    webp0.extend_from_slice(&6u32.to_le_bytes());
    webp0.extend_from_slice(&[0x2F, 0x00, 0x00, 0x00, 0x00, 0x00]);
    let webp_src = SliceSource::from(webp0);
    let webp_doc = ParsedDocument::parse(&webp_src, ParseLimits::default());
    assert_eq!(webp_doc.roots.len(), 2);

    // 6. Protobuf ASCII payload shows text preview alongside nested hint, and orphan EGroup isn't nested
    let pb_bytes = vec![
        0x12, 0x04, b'a', b'b', b'c',
        b'd', // printable ASCII; also valid wire bytes? Check preview!
        0x12, 0x02, 0x08, 0x01, // non-printable nested message
        0x1A, 0x02, 0x0C, 0x08, // starts with field 1 wire 4 (orphan EGroup)
    ];
    let pb_src = SliceSource::from(pb_bytes);
    let pb_doc =
        ParsedDocument::parse_with_format(&pb_src, FormatKind::Protobuf, ParseLimits::default());
    assert!(pb_doc.roots[0].summary.contains("\"abcd\""));
    assert!(pb_doc.roots[1].has_children);
    assert!(!pb_doc.roots[2].has_children);

    // 7. expand_to_depth traverses eager parent schema struct to lazy child array
    let schema = SchemaSpec::from_toml(
        r#"
name = "EagerStructLazyArray"
id = "eager-lazy"

[[fields]]
name = "Outer"
kind = "struct"

[[fields.fields]]
name = "Count"
kind = "u8"

[[fields.fields]]
name = "Items"
kind = "array"
count_from = "Count"

[[fields.fields.item_fields]]
name = "Val"
kind = "u8"
"#,
    )
    .unwrap();
    let arr_src = SliceSource::from(vec![2u8, 10, 20]);
    let mut s_doc = ParsedDocument::parse_with_schema(&arr_src, ParseLimits::default(), &schema);
    s_doc.expand_to_depth(&arr_src, 3, 256);
    assert_eq!(s_doc.roots[0].children[1].children.len(), 2);
}

#[test]
fn schema_bitfields_checksum_verify_and_edit_hints_work() {
    let toml_src = r#"
name = "BitfieldCheck"
id = "bitfield-check"
endian = "little"

[[fields]]
name = "Flags"
kind = "u8"
format = "hex"
bits = [
  { name = "Compressed", offset = 0, width = 1 },
  { name = "Mode", offset = 1, width = 3, enum_values = { "2" = "Fast" } },
  { name = "Version", offset = 4, width = 4 },
]

[[fields]]
name = "Payload"
kind = "ascii"
len = 4

[[fields]]
name = "Crc"
kind = "u32"
format = "hex"
verify = { algo = "crc32", start = 0, len = 5 }
"#;
    let spec = SchemaSpec::from_toml(toml_src).unwrap();

    // Valid CRC32 over [flags, 'T', 'E', 'S', 'T']
    let flags = 0x55u8; // bit0=1, bits[3:1]=2 (Fast), bits[7:4]=5
    let mut good = vec![flags, b'T', b'E', b'S', b'T'];
    let expected_crc = nybble_core::crc32_bytes(&good);
    good.extend_from_slice(&expected_crc.to_le_bytes());

    let doc_ok = ParsedDocument::parse_with_schema(
        &SliceSource::from(good.clone()),
        ParseLimits::default(),
        &spec,
    );
    assert_eq!(doc_ok.roots[0].children.len(), 3);
    assert_eq!(doc_ok.roots[0].children[0].name, "Compressed [0]");
    assert_eq!(doc_ok.roots[0].children[0].summary, "1");
    assert_eq!(doc_ok.roots[0].children[1].name, "Mode [3:1]");
    assert_eq!(doc_ok.roots[0].children[1].summary, "Fast (2)");
    assert_eq!(doc_ok.roots[0].children[2].name, "Version [7:4]");
    assert_eq!(doc_ok.roots[0].children[2].summary, "5");

    assert!(doc_ok.roots[1].edit_hint.is_some());
    assert_eq!(doc_ok.roots[1].edit_hint.as_ref().unwrap().seed, "TEST");
    assert!(doc_ok.roots[2].summary.ends_with("[OK]"));
    assert!(doc_ok.roots[2].repair_bytes.is_none());

    // Corrupt CRC produces MISMATCH + repair_bytes
    let mut bad = good.clone();
    bad[5] ^= 0xFF;
    let doc_bad =
        ParsedDocument::parse_with_schema(&SliceSource::from(bad), ParseLimits::default(), &spec);
    assert!(doc_bad.roots[2].summary.contains("[MISMATCH"));
    assert_eq!(
        doc_bad.roots[2].repair_bytes.as_deref(),
        Some(expected_crc.to_le_bytes().as_slice())
    );

    // Invalid bitfield bounds & verify on non-u32 rejected
    let bad_bits = r#"
name = "BadBits"
id = "bad-bits"
[[fields]]
name = "B"
kind = "u8"
bits = [{ name = "TooWide", offset = 6, width = 4 }]
"#;
    assert!(SchemaSpec::from_toml(bad_bits).is_err());

    let bad_verify = r#"
name = "BadVerify"
id = "bad-verify"
[[fields]]
name = "C"
kind = "u16"
verify = { algo = "adler32" }
"#;
    assert!(SchemaSpec::from_toml(bad_verify).is_err());

    let conflict_verify = r#"
name = "ConflictVerify"
id = "conflict-verify"
[[fields]]
name = "C"
kind = "u32"
verify = { algo = "crc32", start = 0, start_from = "Start" }
"#;
    assert!(SchemaSpec::from_toml(conflict_verify).is_err());

    // Lossless fixed-string edit_hint & strict [UNVERIFIED] verify checks
    let edge_toml = r#"
name = "EdgeStringsAndVerify"
id = "edge-strings-verify"
endian = "little"

[[fields]]
name = "TruncPreview"
kind = "ascii"
len = 10
max_len = 4

[[fields]]
name = "EmbeddedNul"
kind = "ascii"
len = 6

[[fields]]
name = "BadUtf8"
kind = "utf8"
len = 4

[[fields]]
name = "BadCrc"
kind = "u32"
verify = { algo = "crc32", len_from = "MissingVar" }
"#;
    let edge_spec = SchemaSpec::from_toml(edge_toml).unwrap();
    let mut edge_buf = Vec::new();
    edge_buf.extend_from_slice(b"ABCDEFGHI\0"); // 10 B, max_len=4 preview
    edge_buf.extend_from_slice(b"HI\0END"); // embedded NUL followed by non-NUL
    edge_buf.extend_from_slice(&[0xFF, 0xFE, b'A', b'B']); // invalid UTF-8
    edge_buf.extend_from_slice(&0u32.to_le_bytes());

    let edge_doc = ParsedDocument::parse_with_schema(
        &SliceSource::from(edge_buf),
        ParseLimits::default(),
        &edge_spec,
    );
    assert_eq!(
        edge_doc.roots[0].edit_hint.as_ref().unwrap().seed,
        "ABCDEFGHI"
    );
    assert!(edge_doc.roots[1].edit_hint.is_none());
    assert!(edge_doc.roots[2].edit_hint.is_none());
    assert!(edge_doc.roots[3].summary.contains("[UNVERIFIED]"));
    assert!(edge_doc.roots[3].repair_bytes.is_none());
}

#[test]
fn integrity_scanner_detects_and_repairs_png_pe_wav_tar_and_schema() {
    use nybble_core::{Document, crc32_bytes};
    use nybble_formats::{compute_pe_checksum, scan_integrity_issues};

    let reg = SchemaRegistry::new();

    // 1. PNG: corrupt IHDR CRC + expand_chunk repair_bytes + batch repair
    let mut png = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    let push_valid_png_chunk = |out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]| {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(tag);
        out.extend_from_slice(data);
        let mut crc_input = Vec::with_capacity(4 + data.len());
        crc_input.extend_from_slice(tag);
        crc_input.extend_from_slice(data);
        out.extend_from_slice(&crc32_bytes(&crc_input).to_be_bytes());
    };
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&32u32.to_be_bytes());
    ihdr.extend_from_slice(&32u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    push_valid_png_chunk(&mut png, b"IHDR", &ihdr);
    push_valid_png_chunk(&mut png, b"IEND", &[]);

    assert!(scan_integrity_issues(&SliceSource::from(png.clone()), None, None, &reg).is_empty());

    // Mutate Width in IHDR without updating CRC32
    png[19] ^= 0x01;
    let mut parsed_png =
        ParsedDocument::parse(&SliceSource::from(png.clone()), ParseLimits::default());
    let ihdr_id = parsed_png.roots[1].id;
    assert!(parsed_png.expand_node(&SliceSource::from(png.clone()), ihdr_id));
    let crc_node = parsed_png
        .find_node(ihdr_id)
        .unwrap()
        .children
        .last()
        .unwrap();
    assert!(crc_node.summary.contains("[MISMATCH"));
    assert!(crc_node.repair_bytes.is_some());

    let issues = scan_integrity_issues(&SliceSource::from(png.clone()), None, None, &reg);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].offset, 29);
    let mut png_doc = Document::from_bytes(png, false);
    png_doc
        .overwrite_spans(&[(issues[0].offset, issues[0].expected_bytes.clone())])
        .unwrap();
    assert!(scan_integrity_issues(&png_doc, None, None, &reg).is_empty());

    // 2. PE: zero CheckSum is ignored; non-zero stale CheckSum is detected & repaired
    let mut pe = vec![0u8; 512];
    pe[0..2].copy_from_slice(b"MZ");
    pe[60..64].copy_from_slice(&0x80u32.to_le_bytes()); // e_lfanew = 0x80
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84usize;
    pe[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader
    let opt = coff + 20; // 0x98
    pe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
    // CheckSum at opt + 64 == 0 => not flagged
    assert!(scan_integrity_issues(&SliceSource::from(pe.clone()), None, None, &reg).is_empty());
    // Set valid non-zero checksum => 0 issues
    let valid_pe_sum =
        compute_pe_checksum(&SliceSource::from(pe.clone()), (opt + 64) as u64).unwrap();
    pe[opt + 64..opt + 68].copy_from_slice(&valid_pe_sum.to_le_bytes());
    assert!(scan_integrity_issues(&SliceSource::from(pe.clone()), None, None, &reg).is_empty());
    // Mutate payload byte => mismatch detected and repaired
    pe[400] = 0xCC;
    let pe_issues = scan_integrity_issues(&SliceSource::from(pe.clone()), None, None, &reg);
    assert_eq!(pe_issues.len(), 1);
    assert_eq!(pe_issues[0].offset, (opt + 64) as u64);
    let mut pe_doc = Document::from_bytes(pe, false);
    pe_doc
        .overwrite_spans(&[(pe_issues[0].offset, pe_issues[0].expected_bytes.clone())])
        .unwrap();
    assert!(scan_integrity_issues(&pe_doc, None, None, &reg).is_empty());

    // 3. WAV: streamed (0) ignored; wrong RIFF chunk size detected & repaired
    let mut wav = vec![0u8; 44];
    wav[0..4].copy_from_slice(b"RIFF");
    wav[4..8].copy_from_slice(&0u32.to_le_bytes());
    wav[8..12].copy_from_slice(b"WAVE");
    assert!(scan_integrity_issues(&SliceSource::from(wav.clone()), None, None, &reg).is_empty());
    wav[4..8].copy_from_slice(&999u32.to_le_bytes());
    let wav_issues = scan_integrity_issues(&SliceSource::from(wav.clone()), None, None, &reg);
    assert_eq!(wav_issues.len(), 1);
    assert_eq!(wav_issues[0].offset, 4);
    assert_eq!(wav_issues[0].expected_bytes, 36u32.to_le_bytes());

    // 4. TAR: USTAR header checksum mismatch detected & repaired
    let mut tar = vec![0u8; 1024];
    tar[0..8].copy_from_slice(b"test.txt");
    tar[100..108].copy_from_slice(b"0000644\0");
    tar[124..136].copy_from_slice(b"00000000000\0");
    tar[148..156].copy_from_slice(b"        ");
    tar[156] = b'0';
    tar[257..263].copy_from_slice(b"ustar\0");
    tar[263..265].copy_from_slice(b"00");
    let tar_sum: u32 = tar[..512].iter().map(|&b| u32::from(b)).sum();
    tar[148..156].copy_from_slice(format!("{tar_sum:06o}\0 ").as_bytes());
    assert!(scan_integrity_issues(&SliceSource::from(tar.clone()), None, None, &reg).is_empty());
    tar[0] = b'X';
    let tar_issues = scan_integrity_issues(&SliceSource::from(tar.clone()), None, None, &reg);
    assert_eq!(tar_issues.len(), 1);
    assert_eq!(tar_issues[0].offset, 148);
    let mut tar_doc = Document::from_bytes(tar, false);
    tar_doc
        .overwrite_spans(&[(tar_issues[0].offset, tar_issues[0].expected_bytes.clone())])
        .unwrap();
    assert!(scan_integrity_issues(&tar_doc, None, None, &reg).is_empty());

    // 5. Declarative TOML Schema verify field
    let schema_toml = r#"
name = "CheckDemo"
id = "check-demo"
endian = "little"
[[fields]]
name = "Magic"
kind = "ascii"
len = 4
[[fields]]
name = "Crc"
kind = "u32"
verify = { algo = "crc32", start = 0, len = 4 }
"#;
    let spec = SchemaSpec::from_toml(schema_toml).unwrap();
    let mut sbuf = b"NYBL".to_vec();
    sbuf.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    let s_issues = scan_integrity_issues(&SliceSource::from(sbuf.clone()), None, Some(&spec), &reg);
    assert_eq!(s_issues.len(), 1);
    assert_eq!(s_issues[0].offset, 4);
    assert_eq!(
        s_issues[0].expected_bytes,
        crc32_bytes(b"NYBL").to_le_bytes()
    );
}

#[test]
fn exports_toml_schema_and_parsed_layout_as_c_rust_and_csv() {
    use nybble_formats::{LayoutExportFormat, export_layout, export_parsed_layout, export_schema};

    let schema_toml = r#"
name = "PacketFrame"
id = "packet-frame"
endian = "big"

[[fields]]
name = "Magic"
kind = "ascii"
len = 4

[[fields]]
name = "Type"
kind = "u16"

[[fields]]
name = "Header"
kind = "struct"
fields = [
  { name = "Flags", kind = "u8" },
  { name = "Ratio", kind = "f32" },
]

[[fields]]
name = "Entries"
kind = "array"
count = 2
item_fields = [
  { name = "Id", kind = "u32" },
]

[[fields]]
name = "Payload"
kind = "bytes"
len_from = "Type"

[[fields]]
name = "FrameCrc"
kind = "u32"
verify = { algo = "crc32", start = 0, len = 4 }
"#;
    let spec = SchemaSpec::from_toml(schema_toml).unwrap();

    // Schema -> C struct
    let c_schema = export_schema(&spec, LayoutExportFormat::CStruct);
    assert!(c_schema.contains("#pragma pack(push, 1)"));
    assert!(c_schema.contains("typedef struct {"));
    assert!(c_schema.contains("} PacketFrameHeader;"));
    assert!(c_schema.contains("} PacketFrameEntriesItem;"));
    assert!(c_schema.contains("char magic[4];"));
    assert!(c_schema.contains("uint16_t type_;")); // sanitized reserved keyword
    assert!(c_schema.contains("PacketFrameHeader header;"));
    assert!(c_schema.contains("PacketFrameEntriesItem entries[2];"));
    assert!(c_schema.contains("dynamic bytes field \"Payload\""));
    assert!(c_schema.contains("verify:crc32"));

    // Schema -> Rust #[repr(C)]
    let rs_schema = export_schema(&spec, LayoutExportFormat::RustStruct);
    assert!(rs_schema.contains("#[repr(C, packed)]"));
    assert!(rs_schema.contains("pub struct PacketFrameHeader"));
    assert!(rs_schema.contains("pub struct PacketFrame {"));
    assert!(rs_schema.contains("pub magic: [u8; 4],"));
    assert!(rs_schema.contains("pub type_: u16,"));
    assert!(rs_schema.contains("pub ratio: f32,"));
    assert!(rs_schema.contains("pub entries: [PacketFrameEntriesItem; 2],"));
    assert!(rs_schema.contains("// dynamic bytes field \"Payload\""));

    // Schema -> CSV
    let csv_schema = export_schema(&spec, LayoutExportFormat::Csv);
    assert!(csv_schema.starts_with("path,kind,endian,offset,length,details\n"));
    assert!(csv_schema.contains("Header.Ratio,f32,big-endian,sequential,4,"));
    assert!(csv_schema.contains("FrameCrc,u32,big-endian,sequential,4,verify=crc32"));

    // Built-in parsed PNG layout (expanded to depth 2)
    let png_bytes = build_test_png();
    let src = SliceSource::from(png_bytes);
    let mut parsed = ParsedDocument::parse(&src, ParseLimits::default());
    parsed.expand_to_depth(&src, 2, 1024);

    let c_png = export_parsed_layout(&parsed, "sample.png", LayoutExportFormat::CStruct);
    assert!(c_png.contains("uint8_t png_signature[8];"));
    assert!(c_png.contains("uint32_t ihdr_chunk_data_width;"));
    assert!(c_png.contains("uint32_t ihdr_chunk_data_height;"));

    let rs_png = export_parsed_layout(&parsed, "sample.png", LayoutExportFormat::RustStruct);
    assert!(rs_png.contains("#[repr(C, packed)]"));
    assert!(rs_png.contains("pub struct SamplePng {"));
    assert!(rs_png.contains("pub ihdr_chunk_data_width: u32,"));

    let csv_png = export_layout(&parsed, Some(&spec), "sample.png", LayoutExportFormat::Csv);
    assert!(
        csv_png.starts_with("depth,path,name,offset_hex,offset_dec,end_hex,length,color,summary\n")
    );
    assert!(csv_png.contains("IHDR/Chunk Data/Width,Width,0x10,16,0x14,4,header,640 px"));
    // For C/Rust, active schema overrides parsed tree in export_layout
    let c_via_active = export_layout(
        &parsed,
        Some(&spec),
        "sample.png",
        LayoutExportFormat::CStruct,
    );
    assert!(c_via_active.contains("PacketFrame"));
}

#[test]
fn schema_extensions_override_builtin_and_starter_template_work() {
    use nybble_formats::{SchemaEndian, generate_starter_schema_toml};
    use std::path::Path;

    let mut reg = SchemaRegistry::new();
    // 1. Extension-only schema auto-matches `.sav`, ignores `.bin`
    reg.register_toml(
        r#"
name = "SaveSlot"
id = "save-slot"
endian = "little"
extensions = [".SAV"]

[[fields]]
name = "Level"
kind = "u16"
"#,
    )
    .unwrap();

    let raw = SliceSource::from(vec![7, 0, 1, 2]);
    let doc_sav = ParsedDocument::parse_with_schemas_for_path(
        &raw,
        Some(Path::new("slot1.sav")),
        ParseLimits::default(),
        &reg,
    );
    assert_eq!(doc_sav.format_label, "SaveSlot");
    assert_eq!(doc_sav.roots[0].summary, "7");

    let doc_bin = ParsedDocument::parse_with_schemas_for_path(
        &raw,
        Some(Path::new("slot1.bin")),
        ParseLimits::default(),
        &reg,
    );
    assert!(doc_bin.roots.is_empty());

    // Magic-rule schema beats extension-only schema when both could match
    reg.register_toml(
        r#"
name = "MagicSave"
id = "magic-save"
extensions = ["sav"]
[[magics]]
offset = 0
hex = "4D 53 41 56"
[[fields]]
name = "Magic"
kind = "ascii"
len = 4
"#,
    )
    .unwrap();
    let msav = SliceSource::from(b"MSAV1234".to_vec());
    let doc_magic = ParsedDocument::parse_with_schemas_for_path(
        &msav,
        Some(Path::new("game.sav")),
        ParseLimits::default(),
        &reg,
    );
    assert_eq!(doc_magic.format_label, "MagicSave");

    // 2. Built-in override priority: without override_builtin, built-in PNG wins; with override_builtin=true, schema wins
    let png = SliceSource::from(build_test_png());
    reg.register_toml(
        r#"
name = "PngNoOverride"
id = "png-no-ov"
[[magics]]
offset = 0
hex = "89 50 4E 47"
[[fields]]
name = "Head"
kind = "u32"
"#,
    )
    .unwrap();
    let built = ParsedDocument::parse_with_schemas_for_path(
        &png,
        Some(Path::new("a.png")),
        ParseLimits::default(),
        &reg,
    );
    assert_eq!(built.format, FormatKind::Png);

    reg.register_toml(
        r#"
name = "CustomPng"
id = "custom-png"
override_builtin = true
[[magics]]
offset = 0
hex = "89 50 4E 47"
[[fields]]
name = "Head"
kind = "u32"
"#,
    )
    .unwrap();
    let overridden = ParsedDocument::parse_with_schemas_for_path(
        &png,
        Some(Path::new("a.png")),
        ParseLimits::default(),
        &reg,
    );
    assert_eq!(overridden.format_label, "CustomPng");

    // 3. Starter schema generator emits valid auto-detectable TOML
    let toml_txt = generate_starter_schema_toml(
        "MyGame",
        "my-game",
        0,
        b"MYGM",
        Some("gm"),
        SchemaEndian::Little,
        false,
    );
    let parsed_spec = SchemaSpec::from_toml(&toml_txt).unwrap();
    assert_eq!(parsed_spec.extensions, vec!["gm"]);
    let sample = SliceSource::from(b"MYGM_DATA".to_vec());
    assert!(parsed_spec.matches_with_path(&sample, Some(Path::new("save.gm"))));
}

#[test]
fn formats_loose_ends_export_integrity_and_schema_validation() {
    // 1. Explicit schema suppresses built-in PNG container issues
    let mut bad_png = build_test_png();
    // Corrupt PNG IHDR CRC (offset 29..33) so built-in scan_png_issues would flag it
    if let Some(b) = bad_png.get_mut(30) {
        *b ^= 0xFF;
    }
    let png_src = SliceSource::from(bad_png);
    let mut reg = SchemaRegistry::new();
    let custom_spec = SchemaSpec::from_toml(
        r#"
name = "self"
id = "  self-id  "
[[fields]]
name = "as"
kind = "u32"
verify = { algo = "crc32", start = 4, len = 4 }
"#,
    )
    .unwrap();
    // SchemaSpec::validate trimmed id & name
    assert_eq!(custom_spec.id, "self-id");
    assert_eq!(custom_spec.name, "self");

    let explicit_issues = nybble_formats::scan_integrity_issues_for_path(
        &png_src,
        None,
        None,
        Some(&custom_spec),
        &reg,
    );
    // Built-in PNG IHDR CRC error is NOT mixed in when an explicit schema is active
    assert!(!explicit_issues.iter().any(|i| i.offset == 29));

    // 2. Rust export avoids `pub struct Self`, escapes `as`, sanitizes newlines, and collapses bitfields
    let bit_spec = SchemaSpec::from_toml(
        r#"
name = "self"
id = "bit-ov"
[[fields]]
name = "Flags"
kind = "u8"
bits = [{ name = "Ready", offset = 0, width = 1 }, { name = "Err", offset = 1, width = 1 }]
[[fields]]
name = "as"
kind = "u16"
"#,
    )
    .unwrap();
    let bit_buf = [0x03u8, 0x34, 0x12];
    let parsed_bits = ParsedDocument::parse_with_schema(
        &SliceSource::from(bit_buf.to_vec()),
        ParseLimits::default(),
        &bit_spec,
    );
    let rust_out = export_layout(
        &parsed_bits,
        None,
        "line1\nfn evil() {}\r",
        LayoutExportFormat::RustStruct,
    );
    assert!(
        !rust_out
            .lines()
            .any(|l| l.trim_start().starts_with("fn evil()"))
    );
    assert!(rust_out.lines().next().unwrap().starts_with("// "));
    assert!(!rust_out.contains("overlapping span"));
    assert!(rust_out.contains("pub flags: u8"));
    assert!(rust_out.contains("pub as_: u16"));

    let schema_rust = export_layout(
        &parsed_bits,
        Some(&bit_spec),
        "self",
        LayoutExportFormat::RustStruct,
    );
    assert!(schema_rust.contains("pub struct SelfLayout"));
    assert!(!schema_rust.contains("pub struct Self "));

    // 3. C export for dynamic-only struct emits `uint8_t _empty;` instead of empty `struct {}`
    let dyn_spec = SchemaSpec::from_toml(
        r#"
name = "DynOnly"
id = "dyn-only"
[[fields]]
name = "Tail"
kind = "bytes"
len_to_eof = true
"#,
    )
    .unwrap();
    let c_empty = export_layout(
        &ParsedDocument::empty(),
        Some(&dyn_spec),
        "dyn",
        LayoutExportFormat::CStruct,
    );
    assert!(c_empty.contains("uint8_t _empty;"));

    // 4. Starter schema TOML escapes control characters and rejects whitespace extensions cleanly
    let ctrl_toml = generate_starter_schema_toml(
        "Ctrl\x07\tName\nLine",
        "ctrl\x08id",
        0,
        b"ABCD",
        Some("bad\text"),
        SchemaEndian::Little,
        false,
    );
    let parsed_ctrl = SchemaSpec::from_toml(&ctrl_toml).unwrap();
    assert!(parsed_ctrl.extensions.is_empty());
    reg.register_toml(&ctrl_toml).unwrap();
}

#[test]
fn bundled_schemas_including_flac_dds_uf2_mbr_tga_validate_and_parse() {
    let schemas_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas");
    let mut reg = SchemaRegistry::new();
    let loaded_count = reg.load_dir(&schemas_dir).unwrap();
    assert!(
        loaded_count >= 11,
        "expected >= 11 bundled schemas, found {loaded_count}"
    );

    // 1. FLAC magic match + STREAMINFO struct
    let mut flac = b"fLaC".to_vec();
    flac.push(0x80); // IsLastBlock=1, BlockType=0 (STREAMINFO)
    flac.extend_from_slice(&[0x00, 0x00, 0x22]); // 34 bytes
    flac.extend_from_slice(&4096u16.to_be_bytes());
    flac.extend_from_slice(&4096u16.to_be_bytes());
    flac.extend_from_slice(&[0; 30]);
    let flac_src = SliceSource::from(flac);
    let flac_spec = reg
        .find_matching_for_path(&flac_src, None)
        .expect("flac schema match");
    assert_eq!(flac_spec.id, "flac");
    let parsed_flac =
        ParsedDocument::parse_with_schema(&flac_src, ParseLimits::default(), &flac_spec);
    assert!(
        parsed_flac
            .roots
            .iter()
            .any(|r| r.name.contains("STREAMINFO"))
    );

    // 2. UF2 dual magic match
    let mut uf2 = vec![0u8; 512];
    uf2[0..4].copy_from_slice(&0x0A32_4655u32.to_le_bytes());
    uf2[4..8].copy_from_slice(&0x9E5D_5157u32.to_le_bytes());
    uf2[8..12].copy_from_slice(&0x0000_2000u32.to_le_bytes()); // FamilyIdPresent
    uf2[28..32].copy_from_slice(&0xE48B_FF56u32.to_le_bytes()); // RP2040
    uf2[508..512].copy_from_slice(&0x0AB1_6F30u32.to_le_bytes());
    let uf2_src = SliceSource::from(uf2);
    let uf2_spec = reg
        .find_matching_for_path(&uf2_src, None)
        .expect("uf2 schema match");
    assert_eq!(uf2_spec.id, "uf2");
    let parsed_uf2 = ParsedDocument::parse_with_schema(&uf2_src, ParseLimits::default(), &uf2_spec);
    assert!(
        parsed_uf2
            .roots
            .iter()
            .any(|r| r.summary.contains("RP2040"))
    );

    // 3. MBR 55 AA signature @ 510 + 4-entry partition array
    let mut mbr = vec![0u8; 512];
    mbr[446 + 4] = 0x83; // Linux Native in first partition entry
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    let mbr_src = SliceSource::from(mbr);
    let mbr_spec = reg
        .find_matching_for_path(&mbr_src, None)
        .expect("mbr schema match");
    assert_eq!(mbr_spec.id, "mbr");
    let parsed_mbr = ParsedDocument::parse_with_schema(&mbr_src, ParseLimits::default(), &mbr_spec);
    assert!(
        parsed_mbr
            .roots
            .iter()
            .any(|r| r.name.contains("PartitionTable"))
    );

    // 4. TGA extension auto-detect + dynamic IDLength
    let mut tga = vec![0u8; 24];
    tga[0] = 4; // IDLength = 4
    tga[2] = 2; // Uncompressed True-Color
    let tga_src = SliceSource::from(tga);
    let tga_spec = reg
        .find_matching_for_path(&tga_src, Some(std::path::Path::new("sprite.tga")))
        .expect("tga schema match by extension");
    assert_eq!(tga_spec.id, "tga");
    let parsed_tga = ParsedDocument::parse_with_schema(&tga_src, ParseLimits::default(), &tga_spec);
    assert!(
        parsed_tga
            .roots
            .iter()
            .any(|r| r.name == "ImageID" && r.length == 4)
    );

    // 5. DDS magic match
    let mut dds = vec![0u8; 128];
    dds[0..4].copy_from_slice(b"DDS ");
    dds[4..8].copy_from_slice(&124u32.to_le_bytes());
    let dds_src = SliceSource::from(dds);
    let dds_spec = reg
        .find_matching_for_path(&dds_src, None)
        .expect("dds schema match");
    assert_eq!(dds_spec.id, "dds");
}

#[test]
fn ksy_importer_converts_real_world_specs_and_warns_on_dynamic_features() {
    let ksy = r#"
meta:
  id: custom_pack
  title: Custom Resource Pack
  file-extension:
    - crp
    - pak
  endian: le
enums:
  chunk_kind:
    1: texture
    2: audio
seq:
  - id: magic
    contents: "CRPK"
  - id: version
    type: u2
  - id: entry_count
    type: u4
  - id: is_compressed
    type: b1
  - id: flags_reserved
    type: b7
  - id: header_info
    type: hdr_block
  - id: entries
    type: entry_rec
    repeat: expr
    repeat-expr: entry_count
  - id: footer_note
    type: strz
  - id: optional_tail
    size-eos: true
    if: version >= 2
types:
  hdr_block:
    endian: be
    seq:
      - id: crc32_tag
        type: u4
      - id: label
        type: str
        size: 8
        encoding: ASCII
  entry_rec:
    seq:
      - id: kind
        type: u1
        enum: chunk_kind
      - id: name_len
        type: u1
      - id: payload_name
        type: str
        size: name_len
        encoding: UTF-8
instances:
  tail_view:
    pos: 0
    size: 4
"#;

    let report = import_ksy_to_toml(ksy).unwrap();
    assert_eq!(report.id, "custom_pack");
    assert_eq!(report.name, "Custom Resource Pack");
    assert!(report.warnings.iter().any(|w| w.contains("instances")));
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("conditional `if`"))
    );

    let spec = SchemaSpec::from_toml(&report.toml).unwrap();
    assert!(spec.has_magic_rules());
    assert!(spec.has_auto_detect_rules());

    // Verify converted schema parses a binary buffer matching the .ksy structure
    let mut bin = Vec::new();
    bin.extend_from_slice(b"CRPK");
    bin.extend_from_slice(&2u16.to_le_bytes()); // version
    bin.extend_from_slice(&1u32.to_le_bytes()); // entry_count = 1
    bin.push(0x80); // is_compressed = 1
    bin.extend_from_slice(&0x12345678u32.to_be_bytes()); // hdr_block.crc32_tag (be)
    bin.extend_from_slice(b"RESOURCE"); // hdr_block.label
    bin.push(2); // entry[0].kind = audio
    bin.push(3); // entry[0].name_len = 3
    bin.extend_from_slice(b"sfx"); // entry[0].payload_name
    bin.extend_from_slice(b"done\0"); // footer_note
    bin.extend_from_slice(&[0xAA, 0xBB]); // optional_tail

    let src = SliceSource::from(bin);
    assert!(spec.matches(&src));
    let mut parsed = ParsedDocument::parse_with_schema(&src, ParseLimits::default(), &spec);
    expand_all(&mut parsed, &src, 16);
    assert!(
        parsed
            .roots
            .iter()
            .any(|r| r.name == "magic" && r.summary.contains("CRPK"))
    );
    assert!(
        parsed
            .roots
            .iter()
            .any(|r| r.name == "footer_note" && r.summary.contains("done"))
    );

    // Invalid YAML returns clean error
    assert!(matches!(
        import_ksy_to_toml(""),
        Err(KsyError::YamlParse(_))
    ));
}

#[test]
fn ksy_importer_sweep_binary_escapes_bitfields_quotes_and_yaml_edges() {
    let ksy = r#"
meta:
  id: ""
  title: Bob's Binary # stripped comment
  file-extension: [bin, dat]
  endian: le
seq:
  - doc: |2
      multiline doc block inside seq entry
    id: hdr_magic
    contents: "\x89PNG\r\n\x1a\n"
  - contents:
      - 0xAA
      - 0xBB
    id: sub_magic
  - id: ""
    type: b4
  - id: flags_lo
    type: b12
  - id: streaminfo_bits
    type: b20
  - id: chans
    type: b3
  - id: bps
    type: b5
  - id: total_samples
    type: b36
  - id: sub
    type: nested_le
  - id: skipped_empty
    contents: ""
types:
  nested_le:
    meta:
      endian: be
    seq:
      - id: tag
        type: u2
"#;
    let report = import_ksy_to_toml(ksy).unwrap();
    assert_eq!(report.id, "imported_ksy");
    assert_eq!(report.name, "Bob's Binary");
    // extensions omitted so magic auto-detects even with None path / renamed file
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("omitted `extensions"))
    );

    let spec = SchemaSpec::from_toml(&report.toml).unwrap();
    assert!(spec.extensions.is_empty());

    let mut sample = b"\x89PNG\r\n\x1a\n\xAA\xBB".to_vec();
    sample.extend_from_slice(&[0x12, 0x34]); // bitfields u16 BE: 0x1 and 0x234
    sample.extend_from_slice(&[0xAA; 8]); // u64 bitfield (b20+b3+b5+b36)
    sample.extend_from_slice(&0xCAFEu16.to_be_bytes()); // nested_le meta.endian: be
    let src = SliceSource::from(sample);
    assert!(spec.matches_with_path(&src, None));

    let mut parsed = ParsedDocument::parse_with_schema(&src, ParseLimits::default(), &spec);
    expand_all(&mut parsed, &src, 8);
    assert!(
        parsed
            .roots
            .iter()
            .any(|r| r.name == "hdr_magic" && r.length == 8)
    );
    assert!(
        parsed
            .roots
            .iter()
            .any(|r| r.name == "sub_magic" && r.length == 2)
    );
    assert!(
        parsed
            .roots
            .iter()
            .any(|r| r.name == "bit_0_bits" && r.length == 2)
    );
    assert!(
        parsed
            .roots
            .iter()
            .any(|r| r.name == "streaminfo_bits_bits" && r.length == 8)
    );
}

#[test]
fn ksy_importer_keeps_escaped_multibyte_chars_without_panicking() {
    // Regression (found by fuzzing): `\` followed by a multi-byte UTF-8 character used to
    // advance a single byte and then slice the string at a non-char boundary, panicking.
    let ksy = "meta:\n  id: esc\n  title: \"caf\\é \\\u{FFFD} done\"\nseq:\n  - id: magic\n    contents: \"\\é\"\n";
    let report = import_ksy_to_toml(ksy).unwrap();
    assert_eq!(report.name, "café \u{FFFD} done");

    let spec = SchemaSpec::from_toml(&report.toml).unwrap();
    let src = SliceSource::from("é".as_bytes().to_vec());
    assert!(spec.matches_with_path(&src, None));

    // Minimized fuzzer reproducer: must return Ok or Err instead of panicking.
    let _ = import_ksy_to_toml("\u{2}\"n:\n\"l?\u{FFFD}W\\\u{FFFD}2\0\u{FFFD}\" :");
}

#[test]
fn ksy_importer_decodes_yaml_unicode_and_control_escapes() {
    // `\u`/`\U` code points used to be kept verbatim ("caf\u00e9" imported as "cafu00e9").
    // String `contents` are UTF-8 encoded, matching Kaitai Struct.
    let ksy = "meta:\n  id: uni\n  title: \"caf\\u00e9 \\U0001F600 a\\/b\\ttab \\e\\N end\"\nseq:\n  - id: magic\n    contents: \"\\u00e9\\e\\a\\_\"\n";
    let report = import_ksy_to_toml(ksy).unwrap();
    assert_eq!(report.name, "café \u{1F600} a/b\ttab \u{1B}\u{85} end");

    let spec = SchemaSpec::from_toml(&report.toml).unwrap();
    assert_eq!(spec.name, report.name);
    let src = SliceSource::from(vec![0xC3, 0xA9, 0x1B, 0x07, 0xC2, 0xA0]);
    assert!(spec.matches_with_path(&src, None));

    // Truncated, non-hex, surrogate and out-of-range code points are errors, as in YAML.
    for bad in [r"\u00e", r"\u00zz", r"\uD800", r"\U00110000"] {
        let ksy = format!("meta:\n  id: bad\n  title: \"{bad}\"\nseq:\n  - id: x\n    type: u1\n");
        assert!(
            import_ksy_to_toml(&ksy).is_err(),
            "{bad} should be rejected"
        );
    }
}

#[test]
fn ksy_importer_rejects_deeply_nested_yaml_without_overflowing_the_stack() {
    // Regression: `[`/`{` flow collections and indented blocks recursed once per level with no
    // cap, so ~32 KB of `[` overflowed the stack and aborted the whole process.
    let flow = |open: &str, close: &str, levels: usize| {
        format!(
            "meta:\n  id: deep\n  title: {}{}\nseq:\n  - id: a\n    type: u1\n",
            open.repeat(levels),
            close.repeat(levels)
        )
    };
    let block = |levels: usize| {
        let mut ksy = String::from("meta:\n  id: deep\n  doc-ref:\n");
        for level in 0..levels {
            ksy.push_str(&" ".repeat(level + 4));
            ksy.push_str("k:\n");
        }
        ksy.push_str("seq:\n  - id: a\n    type: u1\n");
        ksy
    };
    fn is_nesting_error<T>(res: Result<T, KsyError>) -> bool {
        matches!(res, Err(KsyError::YamlParse(msg)) if msg.contains("nesting"))
    }

    for (open, close) in [("[", "]"), ("{a: ", "}")] {
        for levels in [100, 10_000] {
            let res = import_ksy_to_toml(&flow(open, close, levels));
            assert!(is_nesting_error(res), "{levels} levels of {open:?}");
        }
        // Realistic nesting is still accepted.
        assert!(import_ksy_to_toml(&flow(open, close, 20)).is_ok());
    }
    assert!(is_nesting_error(import_ksy_to_toml(&block(100))));
    assert!(import_ksy_to_toml(&block(20)).is_ok());
}

#[test]
fn ksy_importer_ignores_a_leading_byte_order_mark() {
    // Saved with a UTF-8 byte order mark, a spec keeps its `meta` section, so it stays big-endian
    // and gets no warnings about a missing byte order or license.
    let ksy = "meta:\n  id: be_spec\n  title: Big Endian Spec\n  license: MIT\n  endian: be\n\
               seq:\n  - id: magic\n    contents: [0xCA, 0xFE]\n  - id: size\n    type: u4\n";
    let plain = import_ksy_to_toml(ksy).unwrap();
    assert_eq!(plain.id, "be_spec");
    assert!(
        plain.toml.contains("\nendian = \"big\"\n"),
        "{}",
        plain.toml
    );
    assert!(plain.warnings.is_empty(), "{:?}", plain.warnings);
    assert_eq!(
        import_ksy_to_toml(&format!("\u{FEFF}{ksy}")).unwrap(),
        plain
    );

    let path = std::env::temp_dir().join(format!("nybble-ksy-bom-{}.ksy", std::process::id()));
    std::fs::write(&path, [b"\xEF\xBB\xBF", ksy.as_bytes()].concat()).unwrap();
    let from_file = import_ksy_file(&path);
    std::fs::remove_file(&path).unwrap();
    assert_eq!(from_file.unwrap(), plain);
}

#[test]
fn ksy_parse_errors_quote_at_most_100_characters_of_the_input() {
    let yaml_error = |ksy: &str| match import_ksy_to_toml(ksy) {
        Err(KsyError::YamlParse(msg)) => msg,
        other => panic!("expected a YAML parse error, got {other:?}"),
    };
    let not_a_mapping = |line: &str| yaml_error(&format!("meta:\n  id: x\n{line}\nseq: []\n"));
    let bad_flow_entry =
        |entry: &str| yaml_error(&format!("meta:\n  id: x\n  title: {{{entry}}}\n"));

    // Up to 100 characters are quoted as they are.
    let hundred = "x".repeat(100);
    assert_eq!(
        not_a_mapping(&hundred),
        format!("line 3: expected 'key: value' mapping entry, found '{hundred}'")
    );
    assert_eq!(
        bad_flow_entry(&hundred),
        format!("line 3: invalid flow mapping entry '{hundred}'")
    );

    // A 1 MiB line or entry is cut after 100 characters, here of two bytes each.
    let long = "\u{e9}".repeat(1 << 19);
    let quoted = format!("{}...", "\u{e9}".repeat(100));
    assert_eq!(
        not_a_mapping(&long),
        format!("line 3: expected 'key: value' mapping entry, found '{quoted}'")
    );
    assert_eq!(
        bad_flow_entry(&long),
        format!("line 3: invalid flow mapping entry '{quoted}'")
    );
}

#[test]
fn ksy_file_import_rejects_files_over_the_size_limit() {
    // Regression: import_ksy_file read the whole file into memory with no size cap, and FIFOs or
    // character devices (metadata length 0) could stream until memory ran out.
    const LIMIT: usize = 4 * 1024 * 1024;
    let spec = "meta:\n  id: capped\n  endian: le\nseq:\n  - id: a\n    type: u1\n";
    let path = std::env::temp_dir().join(format!("nybble-ksy-size-cap-{}.ksy", std::process::id()));

    std::fs::write(&path, spec).unwrap();
    assert_eq!(import_ksy_file(&path).unwrap().id, "capped");

    // The same spec padded with YAML comments to one byte over the limit.
    let mut padded = spec.to_owned();
    while padded.len() < LIMIT {
        padded.push_str("# padding padding padding padding padding padding padding padding\n");
    }
    padded.truncate(LIMIT);
    padded.push('\n');
    std::fs::write(&path, &padded).unwrap();
    let res = import_ksy_file(&path);
    std::fs::remove_file(&path).unwrap();
    assert!(matches!(res, Err(KsyError::TooLarge(_))), "{res:?}");

    // An endless character device is cut off after the limit instead of exhausting memory.
    #[cfg(unix)]
    assert!(matches!(
        import_ksy_file("/dev/zero"),
        Err(KsyError::TooLarge(_))
    ));
}

/// The root `seq` holds `fan_out` fields of type `t1`, `t1`..`t4` each hold `fan_out` fields of the
/// next type and `t5` holds `fan_out` `u1` fields: `fan_out^6` leaves in all.
fn ksy_fan_out_document(fan_out: usize) -> String {
    let mut ksy = String::from("meta:\n  id: fan_out\n  endian: le\n  license: CC0-1.0\nseq:\n");
    for i in 0..fan_out {
        ksy.push_str(&format!("  - id: f{i}\n    type: t1\n"));
    }
    ksy.push_str("types:\n");
    for level in 1..=5 {
        ksy.push_str(&format!("  t{level}:\n    seq:\n"));
        let child = if level < 5 {
            format!("t{}", level + 1)
        } else {
            "u1".to_owned()
        };
        for i in 0..fan_out {
            ksy.push_str(&format!("      - id: f{i}\n        type: {child}\n"));
        }
    }
    ksy
}

#[test]
fn ksy_importer_rejects_user_type_fan_out_bombs() {
    // Regression: user types are expanded inline at every use, so this 4 KB document (20^6
    // fields) exhausted memory, and 8^6 fields "succeeded" with a 9.5 MB schema.
    for fan_out in [8, 20] {
        let res = import_ksy_to_toml(&ksy_fan_out_document(fan_out));
        assert!(
            matches!(&res, Err(KsyError::TooLarge(msg)) if msg.contains("16384 fields")),
            "fan-out {fan_out}: {res:?}"
        );
    }
    // A modest fan-out still converts completely: 3^6 leaves.
    let report = import_ksy_to_toml(&ksy_fan_out_document(3)).unwrap();
    assert_eq!(report.toml.matches("kind = \"u8\"").count(), 729);
    assert!(report.warnings.is_empty());
}

#[test]
fn ksy_importer_bounds_per_field_enum_copies() {
    // Regression: every enum-typed field rendered its own copy of the enum, so 4,000 fields using
    // a 4,000-entry enum exhausted memory. 512 labels of 1,000 bytes make the same amplification
    // cheap here; the cap on enum entries is covered by the unit tests in `ksy.rs`.
    let label = |i: usize| format!("l{i:03}{}", "x".repeat(996));
    let ksy_with_fields = |fields: usize| {
        let mut ksy = String::from("meta:\n  id: enum_amp\n  endian: le\n  license: MIT\nseq:\n");
        for i in 0..fields {
            ksy.push_str(&format!("  - id: f{i}\n    type: u1\n    enum: e\n"));
        }
        ksy.push_str("enums:\n  e:\n");
        for i in 0..512 {
            ksy.push_str(&format!("    {i}: {}\n", label(i)));
        }
        ksy
    };
    let report = import_ksy_to_toml(&ksy_with_fields(2)).unwrap();
    assert_eq!(report.toml.matches(label(511).as_str()).count(), 2);
    assert!(report.warnings.is_empty());
    let res = import_ksy_to_toml(&ksy_with_fields(9));
    assert!(
        matches!(&res, Err(KsyError::TooLarge(msg)) if msg.contains("4194304 bytes of TOML")),
        "{res:?}"
    );
}

#[test]
fn ksy_importer_shortens_enum_labels_over_the_schema_limit() {
    // Schemas reject enum labels over 1 KiB. The importer shortens them at a character boundary
    // (2-byte 'é' characters straddle byte 1,024 here) instead of producing a schema that fails.
    let long = format!("a{}", "é".repeat(2000));
    let ksy = format!(
        "meta:\n  id: long_labels\n  endian: le\n  license: MIT\nseq:\n  - id: kind\n    \
         type: u1\n    enum: k\nenums:\n  k:\n    0: short\n    1: \"{long}\"\n"
    );
    let report = import_ksy_to_toml(&ksy).unwrap();
    assert_eq!(
        report.warnings,
        vec!["shortened 1 enum label(s) to the schema limit of 1024 bytes".to_owned()]
    );
    let shortened = format!("a{}", "é".repeat(511));
    assert!(report.toml.contains(&format!("\"{shortened}\"")));
    assert!(!report.toml.contains(&format!("{shortened}é")));
    SchemaSpec::from_toml(&report.toml).unwrap();
}

fn build_ustar_entry(name: &[u8], size_field: &[u8; 12], total_len: usize) -> Vec<u8> {
    let mut hdr = [0u8; 512];
    hdr[..name.len()].copy_from_slice(name);
    hdr[100..107].copy_from_slice(b"000644 ");
    hdr[124..136].copy_from_slice(size_field);
    hdr[148..156].copy_from_slice(b"        ");
    hdr[156] = b'0';
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let csum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    hdr[148..155].copy_from_slice(format!("{csum:06o}\0").as_bytes());
    let mut tar = hdr.to_vec();
    tar.resize(total_len, 0);
    tar
}

#[test]
fn tar_size_field_shows_the_declared_size_of_truncated_entries() {
    // Regression: the Size Field showed the size clamped to the bytes present, while the entry
    // summary showed the declared one.
    let mut huge = [0u8; 12];
    huge[0] = 0x80; // GNU base-256
    huge[4..].copy_from_slice(&u64::MAX.to_be_bytes());
    for (size_field, entry_summary, size_summary) in [
        (*b"00000000005\0", "Regular File, 5 B", "5 B"),
        (
            huge,
            "Regular File, 18446744073709551615 B (truncated)",
            "18446744073709551615 B (clamped to 1024 B available)",
        ),
    ] {
        let src = SliceSource::from(build_ustar_entry(b"data.bin", &size_field, 512 + 1024));
        assert_eq!(sniff(&src), FormatKind::Tar);
        let mut doc = ParsedDocument::parse(&src, ParseLimits::default());
        let entry = &doc.roots[0];
        assert_eq!(entry.name, "Entry data.bin");
        assert_eq!(entry.summary, entry_summary);
        let entry_id = entry.id;
        assert!(doc.expand_node(&src, entry_id));
        let entry = doc.find_node(entry_id).unwrap();
        let size = entry
            .children
            .iter()
            .find(|c| c.name == "Size Field")
            .unwrap();
        assert_eq!(size.summary, size_summary);
    }
}

/// Thin 64-bit Mach-O with an `LC_SEGMENT_64` of `cmdsize` declaring `nsects` sections, followed
/// by an `LC_UUID`.
fn build_macho_segment(cmdsize: u32, nsects: u32) -> Vec<u8> {
    let mut out = vec![0u8; 512];
    out[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    out[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes()); // arm64
    out[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    out[16..20].copy_from_slice(&2u32.to_le_bytes()); // 2 load cmds
    out[20..24].copy_from_slice(&(cmdsize + 24).to_le_bytes()); // sizeofcmds

    let lc = 32;
    out[lc..lc + 4].copy_from_slice(&0x19u32.to_le_bytes());
    out[lc + 4..lc + 8].copy_from_slice(&cmdsize.to_le_bytes());
    out[lc + 8..lc + 14].copy_from_slice(b"__TEXT");
    out[lc + 64..lc + 68].copy_from_slice(&nsects.to_le_bytes());
    for i in 0..nsects as usize {
        let sec = lc + 72 + i * 80;
        if sec + 80 > lc + cmdsize as usize {
            break;
        }
        out[sec..sec + 6].copy_from_slice(b"__text");
        out[sec + 16..sec + 22].copy_from_slice(b"__TEXT");
    }

    let uuid = lc + cmdsize as usize;
    out[uuid..uuid + 4].copy_from_slice(&0x1Bu32.to_le_bytes()); // LC_UUID
    out[uuid + 4..uuid + 8].copy_from_slice(&24u32.to_le_bytes());
    out
}

#[test]
fn macho_sections_stay_inside_their_segment_command() {
    // Regression: `nsects` section headers were drawn even past the segment's cmdsize, on top of
    // the next load command.
    for (cmdsize, shown, note) in [
        (72 + 2 * 80, 2, ""),
        (72 + 80, 1, " (only 1 fit in cmdsize)"),
        (80, 0, " (only 0 fit in cmdsize)"),
    ] {
        let src = SliceSource::from(build_macho_segment(cmdsize, 2));
        assert_eq!(sniff(&src), FormatKind::MachO);
        let mut doc = ParsedDocument::parse(&src, ParseLimits::default());
        let cmds_id = doc
            .roots
            .iter()
            .find(|n| n.name == "Load Commands")
            .unwrap()
            .id;
        assert!(doc.expand_node(&src, cmds_id));
        let cmds = doc.find_node(cmds_id).unwrap();
        assert_eq!(cmds.children[1].name, "LC_UUID");
        let seg = &cmds.children[0];
        assert_eq!(seg.name, "LC_SEGMENT_64 __TEXT");
        assert_eq!(seg.summary, format!("file @ 0x0 (0 B), 2 sections{note}"));
        assert_eq!(seg.has_children, shown > 0);
        let seg_id = seg.id;
        doc.expand_node(&src, seg_id);
        let seg = doc.find_node(seg_id).unwrap();
        assert_eq!(seg.children.len(), shown);
        for sect in &seg.children {
            assert_eq!(sect.name, "__TEXT,__text");
            assert!(sect.offset + sect.length <= seg.offset + seg.length);
        }
    }
}

#[test]
fn pe_data_directories_stay_inside_the_optional_header() {
    // Regression: NumberOfRvaAndSizes was capped at 16 but not by SizeOfOptionalHeader, so
    // section table bytes were shown as data directories.
    for pe64 in [false, true] {
        let mut pe = build_test_pe(pe64);
        // The optional header of the test image has room for two directories.
        let opt = 0x80 + 4 + 20;
        let rva_cnt_off = opt + if pe64 { 108 } else { 92 };
        let dir_off = opt + if pe64 { 112 } else { 96 };
        pe[rva_cnt_off..rva_cnt_off + 4].copy_from_slice(&16u32.to_le_bytes());
        pe[dir_off + 8..dir_off + 12].copy_from_slice(&0x3000u32.to_le_bytes());
        pe[dir_off + 12..dir_off + 16].copy_from_slice(&40u32.to_le_bytes());

        let src = SliceSource::from(pe);
        let mut doc = ParsedDocument::parse(&src, ParseLimits::default());
        let opt_id = doc
            .roots
            .iter()
            .find(|n| n.name == "Optional Header")
            .unwrap()
            .id;
        assert!(doc.expand_node(&src, opt_id));
        let opt_node = doc.find_node(opt_id).unwrap();
        let names: Vec<&str> = opt_node.children.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["Export Table", "Import Table"]);
        for dir in &opt_node.children {
            assert!(dir.offset + dir.length <= opt_node.offset + opt_node.length);
        }
    }
}

#[test]
fn ksy_importer_keeps_license_and_attribution_as_comments() {
    // Regression: meta.license, meta.xref and copyright lines were dropped without a warning, so a
    // converted schema lost the terms of the spec it came from.
    let ksy = "# Copyright (c) 2019 Spec Author\n\
               meta:\n  id: sample\n  title: Sample Format\n  license: GPL-3.0-or-later\n  endian: le\n\
               \x20 xref:\n    wikidata: Q123\n    rfc: [1950, 1951]\n\
               doc: |\n  A sample format.\n  Copyright (c) 2020 Example Author\n\
               seq:\n  - id: a\n    type: u1\n";
    let report = import_ksy_to_toml(ksy).unwrap();
    for line in [
        "# Source: Sample Format (id: sample)",
        "# License: GPL-3.0-or-later",
        "# Reference: wikidata: Q123",
        "# Reference: rfc: 1950",
        "# Reference: rfc: 1951",
        "# Copyright (c) 2020 Example Author",
        "# Copyright (c) 2019 Spec Author",
    ] {
        assert!(
            report.toml.contains(line),
            "missing {line:?} in:\n{}",
            report.toml
        );
    }
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("meta.license `GPL-3.0-or-later` is not one of")),
        "{:?}",
        report.warnings
    );

    let spec = |license: &str| {
        format!("meta:\n  id: lic\n  endian: le\n{license}seq:\n  - id: a\n    type: u1\n")
    };
    let license_warnings = |ksy: &str| {
        import_ksy_to_toml(ksy)
            .unwrap()
            .warnings
            .into_iter()
            .filter(|w| w.starts_with("meta.license"))
            .collect::<Vec<_>>()
    };
    assert!(license_warnings(&spec("  license: CC0-1.0\n")).is_empty());
    assert!(license_warnings(&spec("  license: GPL-2.0-only OR MIT\n")).is_empty());
    assert_eq!(
        license_warnings(&spec("  license: MIT AND GPL-2.0-only\n")).len(),
        1
    );
    let missing = license_warnings(&spec(""));
    assert_eq!(missing.len(), 1);
    assert!(
        missing[0].starts_with("meta.license is missing"),
        "{missing:?}"
    );
}

#[test]
fn ksy_importer_escapes_invisible_and_bidi_characters_in_its_output() {
    // Regression: TOML strings escaped only control characters, comments blanked only some
    // formatting characters and notes quoted ids as they were, so `import-ksy` printed raw bidi
    // overrides, U+2028/U+2029 and other invisible characters that make text read differently
    // from what it contains.
    let hidden: String = ['\u{061C}', '\u{2028}', '\u{2029}', '\u{FEFF}']
        .into_iter()
        .chain('\u{200B}'..='\u{200F}')
        .chain('\u{202A}'..='\u{202E}')
        .chain('\u{2060}'..='\u{2064}')
        .chain('\u{2066}'..='\u{2069}')
        .collect();
    assert_eq!(hidden.chars().count(), 23);
    let title = format!("Title {hidden} end");
    let field = format!("f{hidden}1");
    let bit = format!("b{hidden}2");
    let inner = format!("i{hidden}3");
    let labels = [format!("zero{hidden}"), format!("one{hidden}")];
    let ksy = format!(
        "meta:\n  id: \"id{hidden}x\"\n  title: \"{title}\"\n  license: \"Custom{hidden}License\"\n\
         \x20 endian: le\n  xref:\n    spec: \"r{hidden}r\"\n\
         doc: \"Copyright (c) {hidden} Author\"\n\
         seq:\n\
         \x20 - id: \"{field}\"\n    type: u1\n    enum: e\n    if: x > 0\n\
         \x20 - id: \"{bit}\"\n    type: b4\n    enum: e\n\
         \x20 - id: low\n    type: b4\n\
         \x20 - id: sub\n    type: inner\n\
         \x20 - id: ext\n    type: \"t{hidden}t\"\n    size: 2\n\
         types:\n  inner:\n    seq:\n      - id: \"{inner}\"\n        type: u1\n        enum: e\n\
         enums:\n  e:\n    0: \"{}\"\n    1: \"{}\"\n",
        labels[0], labels[1]
    );
    let report = import_ksy_to_toml(&ksy).unwrap();

    let raw = |text: &str| -> String {
        text.chars()
            .filter(|&c| hidden.contains(c) || (c.is_control() && c != '\n'))
            .collect()
    };
    assert_eq!(raw(&report.toml), "", "{}", report.toml);
    for warning in &report.warnings {
        assert_eq!(raw(warning), "", "{warning}");
    }
    // Comments keep the text with the characters blanked, and notes show them as escapes.
    let blanked = " ".repeat(23);
    assert!(
        report
            .toml
            .contains(&format!("\n# License: Custom{blanked}License\n")),
        "{}",
        report.toml
    );
    let escaped: String = field
        .chars()
        .map(|c| {
            if hidden.contains(c) {
                c.escape_unicode().to_string()
            } else {
                c.to_string()
            }
        })
        .collect();
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.starts_with(&format!("field '{escaped}': conditional `if`"))),
        "{:?}",
        report.warnings
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.starts_with("meta.license `Custom\\u{61c}\\u{2028}")),
        "{:?}",
        report.warnings
    );

    // TOML escapes leave the parsed names and labels unchanged.
    let spec = SchemaSpec::from_toml(&report.toml).unwrap();
    assert_eq!(report.name, title);
    assert_eq!(spec.name, title);
    let label_map = |values: &std::collections::HashMap<String, String>| {
        let mut entries: Vec<(String, String)> =
            values.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        entries.sort();
        entries
    };
    let expected_labels = vec![
        ("0".to_owned(), labels[0].clone()),
        ("1".to_owned(), labels[1].clone()),
    ];
    assert_eq!(spec.fields[0].name, field);
    assert_eq!(label_map(&spec.fields[0].enum_values), expected_labels);
    assert_eq!(spec.fields[1].name, format!("{bit}_bits"));
    assert_eq!(spec.fields[1].bits[0].name, bit);
    assert_eq!(
        label_map(&spec.fields[1].bits[0].enum_values),
        expected_labels
    );
    assert_eq!(spec.fields[2].fields[0].name, inner);
    assert_eq!(
        label_map(&spec.fields[2].fields[0].enum_values),
        expected_labels
    );
}

#[test]
fn ksy_importer_limits_user_type_expansion_to_64_mib_of_yaml() {
    // `import_ksy_to_toml` documents this limit: expanding user types, which are inlined at every
    // use, may re-read at most 64 MiB of YAML. Each use of `big` re-reads its `seq`, which weighs
    // 65,536: 19 for the keys and short values plus the 65,517-byte doc.
    let ksy_with_uses = |uses: usize| {
        let mut ksy = String::from("meta:\n  id: work\n  endian: le\n  license: MIT\nseq:\n");
        for i in 0..uses {
            ksy.push_str(&format!("  - id: f{i}\n    type: big\n"));
        }
        ksy.push_str(&format!(
            "types:\n  big:\n    seq:\n      - id: v\n        type: u1\n        doc: {}\n",
            "d".repeat(65_517)
        ));
        ksy
    };
    let report = import_ksy_to_toml(&ksy_with_uses(1024)).unwrap();
    assert_eq!(report.field_count, 1024);
    let res = import_ksy_to_toml(&ksy_with_uses(1025));
    assert!(
        matches!(&res, Err(KsyError::TooLarge(msg))
            if msg.contains("re-read more than 67108864 bytes of YAML")),
        "{res:?}"
    );
}
