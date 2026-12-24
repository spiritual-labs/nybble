use std::path::Path;
use std::sync::Arc;

use nybble_core::ByteSource;

use crate::schema::{FieldSpec, SchemaEndian, SchemaSpec};
use crate::{
    FormatKind, elf, gif, gzip, jpeg, macho, mp4, pcap, pdf, pe, png, protobuf, schema, sniff,
    sqlite, tar, wasm, wav, webp, zip, zstd,
};

/// Semantic color category for subtle pastel background tinting in the hex grid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ColorTag {
    /// Magic signature / identification bytes.
    Signature,
    /// Primary file or chunk header.
    Header,
    /// Auxiliary metadata / stub / optional header.
    Metadata,
    /// Offset table / section table / program header table.
    Table,
    /// Directory / container index (e.g., ZIP Central Directory, Load Commands).
    Directory,
    /// Data payload / raw section bytes.
    Payload,
    /// Footer / checksum / EOCD.
    Footer,
}

impl ColorTag {
    /// Lowercase machine-readable identifier for JSON output.
    pub fn cli_name(self) -> &'static str {
        match self {
            Self::Signature => "signature",
            Self::Header => "header",
            Self::Metadata => "metadata",
            Self::Table => "table",
            Self::Directory => "directory",
            Self::Payload => "payload",
            Self::Footer => "footer",
        }
    }
}

/// Resource bounds protecting parsers against malformed or hostile binaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseLimits {
    /// Maximum recursive tree expansion depth.
    pub max_depth: usize,
    /// Maximum sibling nodes parsed in a single top-level or lazy expansion call.
    pub max_nodes_per_expand: usize,
    /// Maximum tail window scanned backward for ZIP End of Central Directory / PDF EOF.
    pub max_eocd_scan: u64,
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self {
            max_depth: 8,
            max_nodes_per_expand: 1024,
            max_eocd_scan: 65_557,
        }
    }
}

/// Highlight span flattened from a [`ParsedDocument`] for fast hex-grid lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionSpan {
    /// Inclusive start byte offset.
    pub start: u64,
    /// Exclusive end byte offset.
    pub end: u64,
    /// Pastel tint category.
    pub color: ColorTag,
    /// Tree node ID owning this span.
    pub node_id: u64,
    /// Tree depth (deeper spans take visual precedence).
    pub depth: usize,
    /// Short label for tooltips/status.
    pub label: String,
}

#[derive(Debug, Clone)]
pub(crate) enum ExpandToken {
    PngChunk {
        offset: u64,
        payload_len: u32,
        chunk_type: [u8; 4],
    },
    ZipCentralDir {
        cd_offset: u64,
        cd_size: u64,
        entry_count: u64,
    },
    ZipLocalEntry {
        local_header_offset: u64,
        compressed_size: u64,
    },
    PeDataDirs {
        offset: u64,
        count: u32,
    },
    PeSections {
        table_offset: u64,
        count: u16,
    },
    ElfProgramHeaders {
        offset: u64,
        entsize: u16,
        count: u16,
        is_64: bool,
        is_le: bool,
    },
    ElfSectionHeaders {
        offset: u64,
        entsize: u16,
        count: u16,
        shstrndx: u16,
        is_64: bool,
        is_le: bool,
    },
    MachoThinRoot {
        base_offset: u64,
        slice_size: u64,
    },
    MachoLoadCommands {
        offset: u64,
        ncmds: u32,
        sizeofcmds: u32,
        is_64: bool,
        is_le: bool,
        base_offset: u64,
    },
    MachoSegmentSections {
        offset: u64,
        nsects: u32,
        is_64: bool,
        is_le: bool,
        base_offset: u64,
    },
    SqliteHeader,
    SqlitePages {
        page_size: u64,
        page_count: u64,
    },
    SqliteBtreePage {
        page_offset: u64,
        hdr_offset: u64,
        page_len: u64,
    },
    Mp4Container {
        start: u64,
        end: u64,
    },
    Mp4LeafBox {
        offset: u64,
        header_len: u64,
        box_size: u64,
        box_type: [u8; 4],
    },
    PdfXref {
        offset: u64,
    },
    PdfObject {
        offset: u64,
    },
    WavFmt {
        offset: u64,
        size: u64,
    },
    WavList {
        start: u64,
        end: u64,
    },
    WasmSection {
        section_id: u8,
        offset: u64,
        header_len: u64,
        payload_len: u64,
    },
    PcapHeader {
        is_le: bool,
    },
    PcapPackets {
        start: u64,
        is_le: bool,
        is_ns: bool,
    },
    PcapPacket {
        offset: u64,
        incl_len: u64,
        orig_len: u64,
        is_le: bool,
    },
    PcapNgBlock {
        offset: u64,
        block_type: u32,
        total_len: u64,
        is_le: bool,
    },
    TarEntry {
        header_offset: u64,
        payload_offset: u64,
        payload_len: u64,
        padded_len: u64,
    },
    GzipHeader {
        flags: u8,
        hdr_end: u64,
    },
    GzipTrailer {
        offset: u64,
    },
    ZstdFrame {
        offset: u64,
        frame_end: u64,
    },
    JpegSegment {
        offset: u64,
        marker: u8,
        seg_len: u64,
    },
    WebpChunk {
        offset: u64,
        fourcc: [u8; 4],
        payload_len: u64,
    },
    GifLsd,
    GifImage {
        offset: u64,
        lct_len: u64,
        data_offset: u64,
        data_len: u64,
    },
    ProtobufMessage {
        start: u64,
        end: u64,
    },
    SchemaArray {
        offset: u64,
        count: u64,
        /// Whether `count` comes from the file, which should then hold that many items.
        counted: bool,
        default_endian: SchemaEndian,
        item_fields: Arc<[FieldSpec]>,
        vars: Option<Arc<schema::VarLayer>>,
    },
}

/// Monotonic node ID generator shared across top-level parse and lazy expansions.
pub(crate) struct IdGen {
    next: u64,
}

impl IdGen {
    pub(crate) fn new(start: u64) -> Self {
        Self { next: start }
    }

    pub(crate) fn next_id(&mut self) -> u64 {
        let id = self.next;
        self.next = self.next.saturating_add(1);
        id
    }

    pub(crate) fn current(&self) -> u64 {
        self.next
    }
}

/// Two-way edit metadata attached to editable scalar or short-text schema nodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeEditHint {
    pub field: nybble_core::InspectorField,
    pub endian: nybble_core::Endianness,
    pub seed: String,
}

/// Node in the parsed binary structure tree.
#[derive(Debug, Clone)]
pub struct StructureNode {
    /// Unique stable node identifier within a [`ParsedDocument`].
    pub id: u64,
    /// Display title (e.g., `"IHDR"`, `"Section .text"`, `"Central Directory"`).
    pub name: String,
    /// Concise detail summary (dimensions, count, size, flags).
    pub summary: String,
    /// Starting byte offset in the document.
    pub offset: u64,
    /// Byte length of this structure.
    pub length: u64,
    /// Semantic color tag.
    pub color: ColorTag,
    /// Tree nesting depth (0 for top-level roots).
    pub depth: usize,
    /// Whether this node can be expanded lazily.
    pub has_children: bool,
    /// Whether children have already been populated.
    pub children_loaded: bool,
    /// Child nodes (populated immediately or via [`ParsedDocument::expand_node`]).
    pub children: Vec<StructureNode>,
    /// Optional two-way editor metadata for declarative schema fields.
    pub edit_hint: Option<NodeEditHint>,
    /// Optional replacement bytes to repair a mismatched checksum/invariant.
    pub repair_bytes: Option<Vec<u8>>,
    pub(crate) expand_token: Option<ExpandToken>,
}

impl StructureNode {
    pub(crate) fn leaf(
        ids: &mut IdGen,
        name: impl Into<String>,
        summary: impl Into<String>,
        offset: u64,
        length: u64,
        color: ColorTag,
        depth: usize,
    ) -> Self {
        Self {
            id: ids.next_id(),
            name: name.into(),
            summary: summary.into(),
            offset,
            length,
            color,
            depth,
            has_children: false,
            children_loaded: true,
            children: Vec::new(),
            edit_hint: None,
            repair_bytes: None,
            expand_token: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn lazy(
        ids: &mut IdGen,
        name: impl Into<String>,
        summary: impl Into<String>,
        offset: u64,
        length: u64,
        color: ColorTag,
        depth: usize,
        token: ExpandToken,
    ) -> Self {
        Self {
            id: ids.next_id(),
            name: name.into(),
            summary: summary.into(),
            offset,
            length,
            color,
            depth,
            has_children: true,
            children_loaded: false,
            children: Vec::new(),
            edit_hint: None,
            repair_bytes: None,
            expand_token: Some(token),
        }
    }

    /// Exclusive end offset (saturating at `u64::MAX`).
    pub fn end_offset(&self) -> u64 {
        self.offset.saturating_add(self.length)
    }
}

/// Parsed top-level structure of a binary document with lazy child expansion.
#[derive(Debug, Clone)]
pub struct ParsedDocument {
    /// Detected format category.
    pub format: FormatKind,
    /// Human-readable format label (includes declarative schema name for `FormatKind::Custom`).
    pub format_label: String,
    /// Top-level structure nodes.
    pub roots: Vec<StructureNode>,
    next_id: u64,
    limits: ParseLimits,
}

impl ParsedDocument {
    /// Creates an empty parsed document for [`FormatKind::Unknown`].
    pub fn empty() -> Self {
        Self {
            format: FormatKind::Unknown,
            format_label: FormatKind::Unknown.display_name().to_owned(),
            roots: Vec::new(),
            next_id: 1,
            limits: ParseLimits::default(),
        }
    }

    /// Sniffs `source` and parses top-level structure headers within `limits`
    /// using only built-in parsers.
    pub fn parse(source: &dyn ByteSource, limits: ParseLimits) -> Self {
        let registry = schema::SchemaRegistry::new();
        Self::parse_with_schemas(source, limits, &registry)
    }

    /// Sniffs built-in formats first (unless an `override_builtin = true` schema matches);
    /// falls back to matching declarative TOML schemas from `registry` when built-in sniffing
    /// returns [`FormatKind::Unknown`].
    pub fn parse_with_schemas(
        source: &dyn ByteSource,
        limits: ParseLimits,
        registry: &schema::SchemaRegistry,
    ) -> Self {
        Self::parse_with_schemas_for_path(source, None, limits, registry)
    }

    /// Path-aware variant of [`Self::parse_with_schemas`] supporting schema `extensions` rules.
    pub fn parse_with_schemas_for_path(
        source: &dyn ByteSource,
        path: Option<&Path>,
        limits: ParseLimits,
        registry: &schema::SchemaRegistry,
    ) -> Self {
        if let Some(matched) = registry.find_override_matching(source, path) {
            return Self::parse_with_schema(source, limits, &matched);
        }

        let format = sniff(source);
        if format != FormatKind::Unknown {
            return Self::parse_with_format(source, format, limits);
        }

        if let Some(matched) = registry.find_matching_for_path(source, path) {
            return Self::parse_with_schema(source, limits, &matched);
        }

        Self::empty()
    }

    /// Parses `source` directly using a specific [`FormatKind`] parser (including
    /// explicit-only parsers such as [`FormatKind::Protobuf`]).
    pub fn parse_with_format(
        source: &dyn ByteSource,
        format: FormatKind,
        limits: ParseLimits,
    ) -> Self {
        let mut ids = IdGen::new(1);
        let roots = match format {
            FormatKind::Png => png::parse_top(source, &mut ids, &limits),
            FormatKind::Zip => zip::parse_top(source, &mut ids, &limits),
            FormatKind::Pe => pe::parse_top(source, &mut ids, &limits),
            FormatKind::Elf => elf::parse_top(source, &mut ids, &limits),
            FormatKind::MachO => macho::parse_top(source, &mut ids, &limits),
            FormatKind::Sqlite => sqlite::parse_top(source, &mut ids, &limits),
            FormatKind::Mp4 => mp4::parse_top(source, &mut ids, &limits),
            FormatKind::Pdf => pdf::parse_top(source, &mut ids, &limits),
            FormatKind::Wav => wav::parse_top(source, &mut ids, &limits),
            FormatKind::Wasm => wasm::parse_top(source, &mut ids, &limits),
            FormatKind::Pcap => pcap::parse_pcap_top(source, &mut ids),
            FormatKind::PcapNg => pcap::parse_pcapng_top(source, &mut ids, &limits),
            FormatKind::Tar => tar::parse_top(source, &mut ids, &limits),
            FormatKind::Gzip => gzip::parse_top(source, &mut ids),
            FormatKind::Zstd => zstd::parse_top(source, &mut ids, &limits),
            FormatKind::Jpeg => jpeg::parse_top(source, &mut ids, &limits),
            FormatKind::Webp => webp::parse_top(source, &mut ids, &limits),
            FormatKind::Gif => gif::parse_top(source, &mut ids, &limits),
            FormatKind::Protobuf => protobuf::parse_top(source, &mut ids, &limits),
            FormatKind::Custom | FormatKind::Unknown => Vec::new(),
        };
        Self {
            format,
            format_label: format.display_name().to_owned(),
            roots,
            next_id: ids.current(),
            limits,
        }
    }

    /// Parses `source` directly using a specific declarative [`SchemaSpec`].
    pub fn parse_with_schema(
        source: &dyn ByteSource,
        limits: ParseLimits,
        schema: &SchemaSpec,
    ) -> Self {
        let mut ids = IdGen::new(1);
        let roots = schema::parse_top(
            source,
            schema,
            &mut ids,
            &limits,
            &mut schema::EvalBudget::default(),
        );
        Self {
            format: FormatKind::Custom,
            format_label: schema.name.clone(),
            roots,
            next_id: ids.current(),
            limits,
        }
    }

    /// Lazily expands the node with `node_id` using `source`.
    ///
    /// Returns `true` if new children were loaded, or `false` if already loaded,
    /// not found, or depth-capped.
    pub fn expand_node(&mut self, source: &dyn ByteSource, node_id: u64) -> bool {
        self.expand_node_with_budget(source, node_id, &mut schema::EvalBudget::default())
    }

    fn expand_node_with_budget(
        &mut self,
        source: &dyn ByteSource,
        node_id: u64,
        budget: &mut schema::EvalBudget,
    ) -> bool {
        let mut ids = IdGen::new(self.next_id);
        let limits = self.limits;
        let expanded = expand_in_slice(&mut self.roots, source, node_id, &mut ids, &limits, budget);
        self.next_id = ids.current();
        expanded
    }

    /// Expands all expandable nodes shallower than `max_depth` (up to `max_total_nodes`).
    ///
    /// Schema `verify` checksums and variable-width array measuring draw on one budget for the
    /// whole call, so expanding many arrays costs no more of either than expanding one.
    pub fn expand_to_depth(
        &mut self,
        source: &dyn ByteSource,
        max_depth: usize,
        max_total_nodes: usize,
    ) {
        self.expand_to_depth_with_budget(
            source,
            max_depth,
            max_total_nodes,
            &mut schema::EvalBudget::default(),
        );
    }

    pub(crate) fn expand_to_depth_with_budget(
        &mut self,
        source: &dyn ByteSource,
        max_depth: usize,
        max_total_nodes: usize,
        budget: &mut schema::EvalBudget,
    ) {
        if max_depth == 0 {
            return;
        }
        let mut queue: std::collections::VecDeque<(u64, usize)> =
            self.roots.iter().map(|n| (n.id, n.depth)).collect();
        while let Some((id, depth)) = queue.pop_front() {
            if depth >= max_depth || self.total_loaded_nodes() >= max_total_nodes {
                continue;
            }
            // Each expansion displays as much as it would on its own; only the pools are shared.
            budget.refill_steps();
            let _ = self.expand_node_with_budget(source, id, budget);
            if let Some(node) = self.find_node(id) {
                let next_ids: Vec<(u64, usize)> =
                    node.children.iter().map(|c| (c.id, c.depth)).collect();
                queue.extend(next_ids);
            }
        }
    }

    /// Finds a node by ID.
    pub fn find_node(&self, node_id: u64) -> Option<&StructureNode> {
        find_in_slice(&self.roots, node_id)
    }

    /// Returns total number of loaded nodes across the tree.
    pub fn total_loaded_nodes(&self) -> usize {
        count_nodes(&self.roots)
    }

    /// Collects all non-empty spans sorted by `(start, depth)` for hex-grid tinting.
    pub fn collect_spans(&self) -> Vec<RegionSpan> {
        let mut spans = Vec::new();
        collect_spans_rec(&self.roots, &mut spans);
        spans.sort_by_key(|s| (s.start, s.depth, s.end));
        spans
    }

    /// Returns the ID of the deepest loaded node whose `[offset, offset + length)`
    /// contains `cursor_offset` (for bidirectional cursor <-> structure tree sync).
    pub fn deepest_node_at(&self, cursor_offset: u64) -> Option<u64> {
        self.node_path_at(cursor_offset).last().map(|n| n.id)
    }

    /// Returns the root-to-deepest chain of loaded nodes enclosing `offset`.
    pub fn node_path_at(&self, offset: u64) -> Vec<&StructureNode> {
        best_path_in_slice(&self.roots, offset).unwrap_or_default()
    }

    /// Returns a formatted hierarchical breadcrumb (e.g., `"IHDR > Chunk Data > Width (1280 px)"`)
    /// for the deepest loaded region enclosing `offset`.
    pub fn format_path_at(&self, offset: u64) -> Option<String> {
        let path = self.node_path_at(offset);
        if path.is_empty() {
            return None;
        }
        let mut parts: Vec<String> = path.iter().map(|n| n.name.clone()).collect();
        if let Some(last) = path.last()
            && !last.summary.is_empty()
            && let Some(last_part) = parts.last_mut()
        {
            *last_part = format!("{} ({})", last.name, last.summary);
        }
        Some(parts.join(" > "))
    }
}

fn find_in_slice(nodes: &[StructureNode], node_id: u64) -> Option<&StructureNode> {
    for node in nodes {
        if node.id == node_id {
            return Some(node);
        }
        if let Some(found) = find_in_slice(&node.children, node_id) {
            return Some(found);
        }
    }
    None
}

fn count_nodes(nodes: &[StructureNode]) -> usize {
    nodes.iter().map(|n| 1 + count_nodes(&n.children)).sum()
}

fn collect_spans_rec(nodes: &[StructureNode], out: &mut Vec<RegionSpan>) {
    for node in nodes {
        if node.length > 0 {
            out.push(RegionSpan {
                start: node.offset,
                end: node.end_offset(),
                color: node.color,
                node_id: node.id,
                depth: node.depth,
                label: node.name.clone(),
            });
        }
        if !node.children.is_empty() {
            collect_spans_rec(&node.children, out);
        }
    }
}

fn best_path_in_slice<'a>(
    nodes: &'a [StructureNode],
    offset: u64,
) -> Option<Vec<&'a StructureNode>> {
    let mut best: Option<(std::cmp::Reverse<u64>, usize, Vec<&'a StructureNode>)> = None;

    for node in nodes {
        let contains = node.length > 0 && offset >= node.offset && offset < node.end_offset();
        let child_path = if !node.children.is_empty() {
            best_path_in_slice(&node.children, offset)
        } else {
            None
        };

        let cand = if let Some(mut cp) = child_path {
            let mut full = Vec::with_capacity(1 + cp.len());
            full.push(node);
            full.append(&mut cp);
            Some(full)
        } else if contains {
            Some(vec![node])
        } else {
            None
        };

        if let Some(path) = cand
            && let Some(leaf) = path.last()
        {
            let key = (std::cmp::Reverse(leaf.length), path.len());
            let is_better = match &best {
                None => true,
                Some((best_rev_len, best_depth, _)) => key > (*best_rev_len, *best_depth),
            };
            if is_better {
                best = Some((key.0, key.1, path));
            }
        }
    }

    best.map(|(_, _, path)| path)
}

fn expand_in_slice(
    nodes: &mut [StructureNode],
    source: &dyn ByteSource,
    node_id: u64,
    ids: &mut IdGen,
    limits: &ParseLimits,
    budget: &mut schema::EvalBudget,
) -> bool {
    for node in nodes {
        if node.id == node_id {
            if node.children_loaded || !node.has_children || node.depth >= limits.max_depth {
                node.children_loaded = true;
                return false;
            }
            let Some(token) = node.expand_token.take() else {
                node.children_loaded = true;
                return false;
            };
            let child_depth = node.depth + 1;
            let children = match token {
                ExpandToken::PngChunk {
                    offset,
                    payload_len,
                    chunk_type,
                } => png::expand_chunk(source, ids, offset, payload_len, chunk_type, child_depth),
                ExpandToken::ZipCentralDir {
                    cd_offset,
                    cd_size,
                    entry_count,
                } => zip::expand_central_dir(
                    source,
                    ids,
                    limits,
                    cd_offset,
                    cd_size,
                    entry_count,
                    child_depth,
                ),
                ExpandToken::ZipLocalEntry {
                    local_header_offset,
                    compressed_size,
                } => zip::expand_local_entry(
                    source,
                    ids,
                    local_header_offset,
                    compressed_size,
                    child_depth,
                ),
                ExpandToken::PeDataDirs { offset, count } => {
                    pe::expand_data_dirs(source, ids, limits, offset, count, child_depth)
                }
                ExpandToken::PeSections {
                    table_offset,
                    count,
                } => pe::expand_sections(source, ids, limits, table_offset, count, child_depth),
                ExpandToken::ElfProgramHeaders {
                    offset,
                    entsize,
                    count,
                    is_64,
                    is_le,
                } => elf::expand_program_headers(
                    source,
                    ids,
                    limits,
                    offset,
                    entsize,
                    count,
                    is_64,
                    is_le,
                    child_depth,
                ),
                ExpandToken::ElfSectionHeaders {
                    offset,
                    entsize,
                    count,
                    shstrndx,
                    is_64,
                    is_le,
                } => elf::expand_section_headers(
                    source,
                    ids,
                    limits,
                    offset,
                    entsize,
                    count,
                    shstrndx,
                    is_64,
                    is_le,
                    child_depth,
                ),
                ExpandToken::MachoThinRoot {
                    base_offset,
                    slice_size,
                } => macho::expand_thin_root(source, ids, base_offset, slice_size, child_depth),
                ExpandToken::MachoLoadCommands {
                    offset,
                    ncmds,
                    sizeofcmds,
                    is_64,
                    is_le,
                    base_offset,
                } => macho::expand_load_commands(
                    source,
                    ids,
                    limits,
                    offset,
                    ncmds,
                    sizeofcmds,
                    is_64,
                    is_le,
                    base_offset,
                    child_depth,
                ),
                ExpandToken::MachoSegmentSections {
                    offset,
                    nsects,
                    is_64,
                    is_le,
                    base_offset,
                } => macho::expand_segment_sections(
                    source,
                    ids,
                    limits,
                    offset,
                    nsects,
                    is_64,
                    is_le,
                    base_offset,
                    child_depth,
                ),
                ExpandToken::SqliteHeader => sqlite::expand_header(source, ids, child_depth),
                ExpandToken::SqlitePages {
                    page_size,
                    page_count,
                } => sqlite::expand_pages(source, ids, limits, page_size, page_count, child_depth),
                ExpandToken::SqliteBtreePage {
                    page_offset,
                    hdr_offset,
                    page_len,
                } => sqlite::expand_btree_page(
                    source,
                    ids,
                    page_offset,
                    hdr_offset,
                    page_len,
                    child_depth,
                ),
                ExpandToken::Mp4Container { start, end } => {
                    mp4::parse_boxes(source, ids, limits, start, end, child_depth)
                }
                ExpandToken::Mp4LeafBox {
                    offset,
                    header_len,
                    box_size,
                    box_type,
                } => mp4::expand_leaf_box(
                    source,
                    ids,
                    offset,
                    header_len,
                    box_size,
                    box_type,
                    child_depth,
                ),
                ExpandToken::PdfXref { offset } => {
                    pdf::expand_xref(source, ids, limits, offset, child_depth)
                }
                ExpandToken::PdfObject { offset } => {
                    pdf::expand_object(source, ids, offset, child_depth)
                }
                ExpandToken::WavFmt { offset, size } => {
                    wav::expand_fmt(source, ids, offset, size, child_depth)
                }
                ExpandToken::WavList { start, end } => {
                    wav::parse_chunks(source, ids, limits, start, end, child_depth)
                }
                ExpandToken::WasmSection {
                    section_id,
                    offset,
                    header_len,
                    payload_len,
                } => wasm::expand_section(
                    source,
                    ids,
                    section_id,
                    offset,
                    header_len,
                    payload_len,
                    child_depth,
                ),
                ExpandToken::PcapHeader { is_le } => {
                    pcap::expand_pcap_header(source, ids, is_le, child_depth)
                }
                ExpandToken::PcapPackets {
                    start,
                    is_le,
                    is_ns,
                } => {
                    pcap::expand_pcap_packets(source, ids, limits, start, is_le, is_ns, child_depth)
                }
                ExpandToken::PcapPacket {
                    offset,
                    incl_len,
                    orig_len,
                    is_le,
                } => pcap::expand_pcap_packet(
                    source,
                    ids,
                    offset,
                    incl_len,
                    orig_len,
                    is_le,
                    child_depth,
                ),
                ExpandToken::PcapNgBlock {
                    offset,
                    block_type,
                    total_len,
                    is_le,
                } => pcap::expand_pcapng_block(
                    source,
                    ids,
                    offset,
                    block_type,
                    total_len,
                    is_le,
                    child_depth,
                ),
                ExpandToken::TarEntry {
                    header_offset,
                    payload_offset,
                    payload_len,
                    padded_len,
                } => tar::expand_entry(
                    source,
                    ids,
                    header_offset,
                    payload_offset,
                    payload_len,
                    padded_len,
                    child_depth,
                ),
                ExpandToken::GzipHeader { flags, hdr_end } => {
                    gzip::expand_header(source, ids, flags, hdr_end, child_depth)
                }
                ExpandToken::GzipTrailer { offset } => {
                    gzip::expand_trailer(source, ids, offset, child_depth)
                }
                ExpandToken::ZstdFrame { offset, frame_end } => {
                    zstd::expand_frame(source, ids, limits, offset, frame_end, child_depth)
                }
                ExpandToken::JpegSegment {
                    offset,
                    marker,
                    seg_len,
                } => jpeg::expand_segment(source, ids, offset, marker, seg_len, child_depth),
                ExpandToken::WebpChunk {
                    offset,
                    fourcc,
                    payload_len,
                } => webp::expand_chunk(source, ids, offset, fourcc, payload_len, child_depth),
                ExpandToken::GifLsd => gif::expand_lsd(source, ids, child_depth),
                ExpandToken::GifImage {
                    offset,
                    lct_len,
                    data_offset,
                    data_len,
                } => gif::expand_image(
                    source,
                    ids,
                    offset,
                    lct_len,
                    data_offset,
                    data_len,
                    child_depth,
                ),
                ExpandToken::ProtobufMessage { start, end } => {
                    protobuf::parse_message(source, ids, limits, start, end, child_depth)
                }
                ExpandToken::SchemaArray {
                    offset,
                    count,
                    counted,
                    default_endian,
                    item_fields,
                    vars,
                } => schema::expand_array(
                    source,
                    ids,
                    limits,
                    offset,
                    count,
                    counted,
                    default_endian,
                    &item_fields,
                    vars.as_ref(),
                    child_depth,
                    budget,
                ),
            };
            node.children = children;
            node.has_children = !node.children.is_empty();
            node.children_loaded = true;
            return true;
        }
        if expand_in_slice(&mut node.children, source, node_id, ids, limits, budget) {
            return true;
        }
    }
    false
}
