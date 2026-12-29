# Schema reference

Nybble describes binary formats with declarative schemas: TOML files that list the fields of a format in the order they appear in a file. A schema has no expressions, loops or code. Each field has a kind, and takes its size, count or position from a number in the schema or from an integer field read earlier. Parsing stays within fixed [limits](#limits), whatever the schema and the file contain.

This page covers the whole schema language, how Nybble decides which schema to use for a file, the limits that apply, and how to test a schema. The [11 schemas in `schemas/`](../schemas) are real-world examples, and the [`.ksy` importer](#importing-kaitai-struct-ksy-files) can produce a first draft from a Kaitai Struct spec.

Contents:

- [Quick start](#quick-start)
- [Schema files and top-level keys](#schema-files-and-top-level-keys)
- [Detection](#detection)
- [Fields](#fields)
- [Validation and error messages](#validation-and-error-messages)
- [Limits](#limits)
- [Testing a schema](#testing-a-schema)
- [Importing Kaitai Struct (`.ksy`) files](#importing-kaitai-struct-ksy-files)

## Quick start

This schema describes a made-up "Sprite Pack" format, used again further down: a 4-byte signature, a version, a flags byte, a list of sprites and a CRC-32 over everything before it.

```toml
# sprite-pack.toml
name = "Sprite Pack"
id = "sprite-pack"
endian = "little"

[magic]
offset = 0
hex = "53 50 4B 21"   # "SPK!"

[[fields]]
name = "Magic"
kind = "ascii"
len = 4
color = "signature"

[[fields]]
name = "Version"
kind = "u16"
enum_values = { "1" = "v1", "2" = "v2" }

[[fields]]
name = "Flags"
kind = "u8"
format = "hex"
bits = [
  { name = "Compressed", offset = 0, width = 1 },
  { name = "Palette", offset = 1, width = 2, enum_values = { "0" = "none", "1" = "16 colors", "2" = "256 colors" } },
]

[[fields]]
name = "SpriteCount"
kind = "u8"

[[fields]]
name = "Sprites"
kind = "array"
count_from = "SpriteCount"
item_fields = [
  { name = "Width", kind = "u8" },
  { name = "Height", kind = "u8" },
  { name = "Name", kind = "ascii", len = 6 },
]

[[fields]]
name = "Checksum"
kind = "u32"
format = "hex"
verify = { algo = "crc32" }   # CRC-32 of every byte before this field
```

Create a sample file, check the schema, and apply it:

```console
$ python3 -c "import struct,zlib; b=b'SPK!'+struct.pack('<HBB',2,5,2)+bytes([16,16])+b'hero\0\0'+bytes([8,8])+b'coin\0\0'; open('demo.spk','wb').write(b+struct.pack('<I',zlib.crc32(b)))"
$ nybble validate-schema sprite-pack.toml
OK sprite-pack.toml: Sprite Pack (id=sprite-pack, 1 magic(s), 6 root field(s))
$ nybble inspect demo.spk --schema sprite-pack.toml
File: demo.spk (28 bytes)
Format: Sprite Pack (custom)
Nodes: 16
- [0x0..0x4 (4 B)] Magic: "SPK!" (4 B)
- [0x4..0x6 (2 B)] Version: v2 (2)
- [0x6..0x7 (1 B)] Flags: 0x5
  - [0x6..0x7 (1 B)] Compressed [0]: 1
  - [0x6..0x7 (1 B)] Palette [2:1]: 256 colors (2)
- [0x7..0x8 (1 B)] SpriteCount: 2
- [0x8..0x18 (16 B)] Sprites: 2 items
  - [0x8..0x10 (8 B)] Item #0: 8 B
    - [0x8..0x9 (1 B)] Width: 16
    - [0x9..0xA (1 B)] Height: 16
    - [0xA..0x10 (6 B)] Name: "hero" (6 B)
  - [0x10..0x18 (8 B)] Item #1: 8 B
    - [0x10..0x11 (1 B)] Width: 8
    - [0x11..0x12 (1 B)] Height: 8
    - [0x12..0x18 (6 B)] Name: "coin" (6 B)
- [0x18..0x1C (4 B)] Checksum: 0x6A90429E [OK]
```

Each line of the tree shows the byte range `[start..end (length)]`, the field name, and the decoded value. To have Nybble detect the format by itself, put `sprite-pack.toml` in the `schemas/` folder of your [config directory](../README.md#configuration--data), or use a separate config directory while you work on it:

```console
$ mkdir -p my-config/schemas
$ cp sprite-pack.toml my-config/schemas/
$ NYBBLE_CONFIG_DIR=my-config nybble inspect demo.spk --depth 0
File: demo.spk (28 bytes)
Format: Sprite Pack (custom)
Nodes: 8
Schema: sprite-pack (user)
- [0x0..0x4 (4 B)] Magic: "SPK!" (4 B)
- [0x4..0x6 (2 B)] Version: v2 (2)
- [0x6..0x7 (1 B)] Flags: 0x5
  - [0x6..0x7 (1 B)] Compressed [0]: 1
  - [0x6..0x7 (1 B)] Palette [2:1]: 256 colors (2)
- [0x7..0x8 (1 B)] SpriteCount: 2
- [0x8..0x18 (16 B)] Sprites: 2 items
- [0x18..0x1C (4 B)] Checksum: 0x6A90429E [OK]
```

## Schema files and top-level keys

A schema is one UTF-8 TOML file of at most 8 MiB, usually named after its `id`, such as `sprite-pack.toml`.

| Key | Type | Default | Meaning |
| :--- | :--- | :--- | :--- |
| `name` | string | required | Name shown as the format, for example `Format: Sprite Pack (custom)`. Surrounding whitespace is removed, and what is left must not be empty or longer than 1,024 bytes. |
| `id` | string | required | Stable identifier. Surrounding whitespace is removed, and what is left must not be empty or longer than 256 bytes. A schema loaded later with the same `id` replaces the earlier one, and a schema of yours with the `id` of a built-in schema replaces the built-in schema. The GUI also names installed files after it. |
| `endian` | `"little"` or `"big"` | `"little"` | Byte order of multi-byte numbers. Fields and containers can override it, see [Endianness](#endianness). |
| `magic` | table | none | One [magic rule](#magic-rules): `{ offset, hex }`. |
| `magics` | array of tables | `[]` | More magic rules, written as `[[magics]]`. `magic` and `magics` can be combined, and all rules must match. |
| `extensions` | array of strings | `[]` | At most 32 file extensions for [detection](#extensions), for example `["sav", "sav0"]`. |
| `override_builtin` | boolean | `false` | Try this schema before Nybble's built-in parsers, see [Overriding a built-in parser](#overriding-a-built-in-parser). |
| `fields` | array of tables | `[]` | The fields, written as `[[fields]]`. Reading starts at offset 0. |

A schema needs no detection rules: without `magic`, `magics` or `extensions` it is only used when you select it yourself.

Keys that Nybble does not know are ignored without a warning, at the top level and in fields, so a misspelled key behaves as if it were missing: `colour = "signature"` or `endain = "big"` passes validation and has no effect, and `lenght = 4` on an `ascii` field leaves the field without a length, which validation reports. Check the result with [`nybble inspect`](#inspect).

## Detection

### Magic rules

A magic rule is a byte pattern that must appear at a fixed offset:

| Key | Type | Default | Meaning |
| :--- | :--- | :--- | :--- |
| `offset` | integer | `0` | Absolute file offset of the first byte. |
| `hex` | string | required | The bytes, written in hex. At most 256 bytes, in a text of at most 2,048 bytes. |

Write each byte as two hex digits. Spaces, commas, semicolons, braces and square brackets between bytes are ignored, and each group may start with `0x` or `0X`; a single digit after `0x` is a whole byte (`0x5` is `05`). These all mean the same four bytes:

```text
"53 50 4B 21"   "53504B21"   "0x53 0x50 0x4B 0x21"   "53,50,4b,21"   "{0x53, 0x50, 0x4B, 0x21}"   "[53 50 4B 21]"   "53;50;4B;21"
```

There are no wildcards: every byte of the pattern must match. A file that is too short for a rule does not match it.

When a schema has several rules (`magic` plus `[[magics]]`), all of them must match:

```toml
# sprite-pack-riff.toml
name = "Sprite Pack (RIFF container)"
id = "sprite-pack-riff"

# Both rules must match.
[[magics]]
offset = 0
hex = "52 49 46 46"   # "RIFF"

[[magics]]
offset = 8
hex = "53 50 4B 21"   # "SPK!"

[[fields]]
name = "RIFF"
kind = "ascii"
len = 4
color = "signature"

[[fields]]
name = "RiffSize"
kind = "u32"

[[fields]]
name = "FormType"
kind = "ascii"
len = 4
color = "signature"
```

### Extensions

`extensions` lists up to 32 file extensions without the dot. Each entry is trimmed, leading dots are removed, and its ASCII letters are stored in lower case, so `".SAV0"` becomes `sav0`. What is left must not be empty, be longer than 255 bytes, or contain whitespace, control characters, `/` or `\`.

Only the last extension of a file name is compared, ignoring the case of ASCII letters: `slot1.SAV0` and `backup.tar.sav` match, `slot1.sav.bak` does not. Data read from standard input (`nybble inspect -`) has no extension.

```toml
# save-slot.toml
name = "Save Slot"
id = "save-slot"
extensions = ["sav", ".SAV0"]   # stored as "sav" and "sav0"

[[fields]]
name = "Slot"
kind = "u8"

[[fields]]
name = "Data"
kind = "bytes"
len_to_eof = true
```

### Combining magic and extensions

| Schema has | It matches a file when |
| :--- | :--- |
| magic rules only | every magic rule matches |
| `extensions` only | the file's extension is in the list |
| both | every magic rule matches **and** the extension is in the list, so files with another name and data from standard input never match |
| neither | never; select the schema yourself |

### How Nybble picks a parser

When a file is opened in the GUI, or `nybble inspect` runs without `--schema FILE`, Nybble tries in this order and uses the first match:

1. Schemas with `override_builtin = true`.
2. The built-in parsers (PNG, ZIP, PE, ELF, Mach-O, SQLite, MP4, PDF, WAV, WebAssembly, PCAP, PCAPNG, TAR, GZIP, Zstandard, JPEG, WebP, GIF), which recognize their formats by signature. Protobuf has no signature and is never detected.
3. All other schemas.
4. Nothing matched: the file is shown without structure (`Format: Raw (unknown)`).

In steps 1 and 3, every schema of yours is tried before any built-in schema. Among your schemas, those with magic rules come before those that only have `extensions`, and otherwise the load order applies; the same goes for the built-in schemas. So even an extension-only schema of yours wins over a built-in schema whose magic matches. Your schemas are, in load order:

- in the GUI: the `schemas/` folder of your config directory, then the folder or file passed with `nybble --schema`, then the files opened with **Tools > Load Custom Schema (.toml)...**;
- for `nybble inspect`, and `nybble diff --attribute-sections`, without `--schema`: the `schemas/` folder of your config directory;
- for these commands with `--schema DIR`: the files in `DIR`. Your `schemas/` folder is not read.

From a folder, Nybble loads the files whose extension is `.toml` in any letter case, in file-name order (byte order, so `B.toml` comes before `a.toml`), and reads at most 16 MiB of them in all (see [Limits](#limits)); subfolders are not read. A schema whose `id` is already loaded replaces the earlier schema at the earlier schema's position. A built-in schema whose `id` you already loaded is not added at all, so your schema replaces it.

For example, a schema of yours for `.ico` files, without magic rules, takes files named `*.ico` away from the built-in ICO schema, which still parses the same bytes under another name:

```toml
# my-icon.toml
name = "My Icon Layout"
id = "my-icon"
extensions = ["ico"]   # no magic rules

[[fields]]
name = "Header"
kind = "bytes"
len = 6
```

```console
$ mkdir -p icon-config/schemas
$ cp my-icon.toml icon-config/schemas/
$ python3 -c "open('app.ico','wb').write(bytes([0,0,1,0,1,0]))"
$ cp app.ico app.bin
$ NYBBLE_CONFIG_DIR=icon-config nybble inspect app.ico
File: app.ico (6 bytes)
Format: My Icon Layout (custom)
Nodes: 1
Schema: my-icon (user)
- [0x0..0x6 (6 B)] Header: 6 B
$ NYBBLE_CONFIG_DIR=icon-config nybble inspect app.bin
File: app.bin (6 bytes)
Format: Windows Icon (ICO) (custom)
Nodes: 3
Schema: ico (built-in)
- [0x0..0x2 (2 B)] Reserved: 0
- [0x2..0x4 (2 B)] ImageType: Icon (.ICO) (1)
- [0x4..0x6 (2 B)] ImageCount: 1
```

You can also skip detection and apply a schema to a file yourself:

- `nybble inspect FILE --schema my.toml` applies `my.toml` to the whole file. Its magic and extension rules are ignored, which is useful while you write a schema. `--format NAME` does the same with a built-in parser; the two options cannot be combined.
- In the GUI: start with `nybble --schema my.toml FILE`, use **Tools > Load Custom Schema (.toml)...**, choose the schema in the parser list of the Structure panel, or click **Apply** in the Schema Manager. **Tools > Reset Parser to Auto** returns to detection.

### Overriding a built-in parser

A schema without `override_builtin` is only tried when no built-in parser recognizes the file, so a schema for a PNG-based format is ignored for files that start with the PNG signature. Set `override_builtin = true` to try the schema first. Add `extensions` to limit the override to your own files; other PNG files then keep the built-in PNG parser. A schema also replaces the built-in integrity checks, even if you select it yourself: for a PNG, PE, WAV or TAR file, the integrity check then only compares the schema's own [`verify` fields](#checksums-verify), and reports itself as incomplete.

```toml
# png-sprites.toml
name = "PNG Sprite Sheet"
id = "png-sprites"
endian = "big"
override_builtin = true
extensions = ["sprites"]   # only *.sprites files; other PNGs keep the built-in parser

[magic]
hex = "89 50 4E 47 0D 0A 1A 0A"

[[fields]]
name = "Signature"
kind = "bytes"
len = 8
color = "signature"

[[fields]]
name = "HeaderLength"
kind = "u32"

[[fields]]
name = "HeaderType"
kind = "ascii"
len = 4
```

```console
$ python3 -c "import struct,zlib; c=lambda t,d: struct.pack('>I',len(d))+t+d+struct.pack('>I',zlib.crc32(t+d)); open('sheet.sprites','wb').write(b'\x89PNG\r\n\x1a\n'+c(b'IHDR',struct.pack('>IIBBBBB',1,1,8,0,0,0,0))+c(b'IEND',b''))"
$ cp sheet.sprites plain.png
$ mkdir -p my-schemas
$ cp png-sprites.toml my-schemas/
$ nybble inspect sheet.sprites --schema my-schemas --depth 0
File: sheet.sprites (45 bytes)
Format: PNG Sprite Sheet (custom)
Nodes: 3
Schema: png-sprites (--schema)
- [0x0..0x8 (8 B)] Signature: 8 B
- [0x8..0xC (4 B)] HeaderLength: 13
- [0xC..0x10 (4 B)] HeaderType: "IHDR" (4 B)
$ nybble inspect plain.png --schema my-schemas --depth 0
File: plain.png (45 bytes)
Format: PNG (png)
Nodes: 3
- [0x0..0x8 (8 B)] PNG Signature: 89 50 4E 47 0D 0A 1A 0A
- [0x8..0x21 (25 B)] IHDR: 1x1, 13 B
- [0x21..0x2D (12 B)] IEND: 0 B
```

None of the built-in schemas sets `override_builtin`.

## Fields

Every entry of `fields` is a table with at least a `name` and a `kind`. In TOML, write fields as `[[fields]]` tables, or as inline tables in an array (`fields = [ { name = "A", kind = "u8" } ]`). Nested lists work the same way: `[[fields.fields]]` adds a field to the struct defined by the last `[[fields]]` table, `[[fields.item_fields]]` adds an item field to the last array, and `[[fields.cases.1]]` adds a field to case 1 of the last switch. Keys written after such a header belong to the nested field, so give a container all of its own keys before its first nested header. An inline table must fit on one line in TOML 1.0; Nybble's parser also accepts the multi-line inline tables of TOML 1.1, but other tools may not.

### Field keys

| Key | Kinds | Type | Default | Meaning |
| :--- | :--- | :--- | :--- | :--- |
| `name` | all | string | required | Label in the tree, and the [variable](#variables-and-references) name of integer fields. Must not be empty or only whitespace, and at most 256 bytes long. |
| `kind` | all | string | required | One of the [kinds](#kinds) below. |
| `endian` | numbers, `struct`, `array`, `switch` | `"little"` or `"big"` | inherited | Byte order of this field; on a struct, array or switch, the default for the fields inside. |
| `color` | all | string | by kind | Highlight [color](#colors) in the hex view and the tree. |
| `format` | integers | `"dec"` or `"hex"` | `"dec"` | Show the value in decimal or hex, see [Numbers](#numbers). |
| `enum_values` | integers | table | `{}` | Labels for values, see [Enums](#enums). |
| `offset` | all | integer | none | Read the field at this absolute file offset, see [Position](#position-offset-offset_from-restore_cursor). |
| `offset_from` | all | string | none | Read the field at the absolute offset held in this variable. |
| `restore_cursor` | all | boolean | `false` | After the field, go back to where reading was before it. |
| `len` | `bytes`, `ascii`, `utf8` | integer | none | Length in bytes. |
| `len_from` | `bytes`, `ascii`, `utf8` | string | none | Length from a variable. |
| `len_to_eof` | `bytes`, `ascii`, `utf8` | boolean | `false` | Length is the rest of the file. |
| `trim_end` | `bytes`, `ascii`, `utf8` | integer | `0` | With `len_to_eof`: stop this many bytes before the end of the file. |
| `max_len` | `ascii`, `utf8`, `cstring` | integer | `256` | Text preview length; for `cstring`, how far to look for the terminating NUL. |
| `fields` | `struct` | array of fields | `[]` | The fields of the struct. |
| `count` | `array` | integer | none | Number of items. |
| `count_from` | `array` | string | none | Number of items from a variable. |
| `item_fields` | `array` | array of fields | required | The fields of one item. |
| `switch_on` | `switch` | string | required | Variable that selects the case. |
| `cases` | `switch` | table of field arrays | `{}` | Fields for each value of the variable. |
| `default` | `switch` | array of fields | `[]` | Fields when no case matches. |
| `bits` | `u8`, `u16`, `u32`, `u64` | array of tables | `[]` | Named bit ranges, see [Bitfields](#bitfields). |
| `verify` | `u32` | table | none | Checksum check, see [Checksums](#checksums-verify). |

A key that does not apply to a field's kind is ignored, for example `len` on a `u32` or `trim_end` without `len_to_eof`. The exceptions are `bits` and `verify`, which are rejected on other kinds, and `enum_values`, whose keys and labels are [checked](#validation-and-error-messages) on every kind. The [length limit](#limits) of the variable names in references also applies on every kind. The values of keys that do not apply must still have the right type, and fields listed under them must still have a `name` and a `kind`.

### Kinds

| Kind | Size | Shown as |
| :--- | :--- | :--- |
| `u8`, `i8` | 1 byte | unsigned or signed integer |
| `u16`, `i16` | 2 bytes | unsigned or signed integer |
| `u32`, `i32` | 4 bytes | unsigned or signed integer |
| `u64`, `i64` | 8 bytes | unsigned or signed integer |
| `f32`, `f64` | 4 or 8 bytes | IEEE 754 floating-point number |
| `bytes` | `len`, `len_from` or `len_to_eof` | its length, such as `13 B` |
| `ascii` | `len`, `len_from` or `len_to_eof` | text up to the first NUL byte; other bytes outside `0x20`-`0x7E` appear as `.` |
| `utf8` | `len`, `len_from` or `len_to_eof` | UTF-8 text; invalid sequences appear as U+FFFD, and NUL bytes do not end the text |
| `cstring` | up to and including the first NUL byte | text up to the NUL |
| `struct` | the sum of its fields | `N fields, M B` |
| `array` | `count` or `count_from` items | `N items` |
| `switch` | the fields of the selected case | `case V (M B)` or `default (M B)` |

### How fields are read

Nybble keeps a cursor, a file offset that starts at 0. Fields are read in the order they are listed: each one starts at the cursor (unless it sets `offset` or `offset_from`) and moves the cursor past the bytes it used.

A field is skipped, with no tree node and no variable, when:

- it starts at or after the end of the file;
- it is a number that needs more bytes than are left;
- a variable it refers to with `len_from`, `count_from` or `offset_from` is not defined or is negative;
- it is an array with a count of 0.

A skipped field does not move the cursor, so the next field starts where the skipped one would have; only a jump with `offset` or `offset_from` [moves it anyway](#position-offset-offset_from-restore_cursor). A `bytes`, `ascii` or `utf8` field that runs past the end of the file is cut short instead: its node covers the bytes that are there.

### Position: `offset`, `offset_from`, `restore_cursor`

- `offset` moves the cursor to an absolute file offset before the field is read. Reading continues after the field from there.
- `offset_from` does the same with the value of a variable. If both are set, `offset` wins.
- `restore_cursor = true` puts the cursor back after the field, to where it was before the field, including before an `offset` or `offset_from` jump. Use it to read a table elsewhere in the file and then carry on.

If `offset` or `offset_from` points at or past the end of the file, the field is skipped and the cursor stays there, so the following fields are skipped as well, unless the field also has `restore_cursor`.

```toml
# toc-demo.toml
name = "TOC Demo"
id = "toc-demo"

[[fields]]
name = "TocOffset"
kind = "u32"
format = "hex"

[[fields]]
name = "TocCount"
kind = "u16"

[[fields]]
name = "Toc"
kind = "array"
offset_from = "TocOffset"   # jump to the absolute offset stored in TocOffset
count_from = "TocCount"
restore_cursor = true       # then come back to where we were
item_fields = [
  { name = "Id", kind = "u16" },
  { name = "Size", kind = "u16" },
]

[[fields]]
name = "Version"            # read at offset 6, right after TocCount
kind = "u16"

[[fields]]
name = "Footer"
kind = "ascii"
len = 4
offset = 20                 # absolute offset; reading would continue at 24
```

```console
$ python3 -c "import struct; open('toc.bin','wb').write(struct.pack('<IHH',12,2,3)+bytes(4)+struct.pack('<HHHH',1,100,2,200)+b'END!')"
$ nybble inspect toc.bin --schema toc-demo.toml
File: toc.bin (24 bytes)
Format: TOC Demo (custom)
Nodes: 11
- [0x0..0x4 (4 B)] TocOffset: 0xC
- [0x4..0x6 (2 B)] TocCount: 2
- [0xC..0x14 (8 B)] Toc: 2 items
  - [0xC..0x10 (4 B)] Item #0: 4 B
    - [0xC..0xE (2 B)] Id: 1
    - [0xE..0x10 (2 B)] Size: 100
  - [0x10..0x14 (4 B)] Item #1: 4 B
    - [0x10..0x12 (2 B)] Id: 2
    - [0x12..0x14 (2 B)] Size: 200
- [0x6..0x8 (2 B)] Version: 3
- [0x14..0x18 (4 B)] Footer: "END!" (4 B)
```

There is no arithmetic: a length or offset must be stored in the file as an integer field, or written in the schema as a number.

### Variables and references

Every integer field (`u8` to `i64`) that is read stores its value in a variable named exactly like the field: same letter case, same spaces. `len_from`, `count_from`, `offset_from`, `switch_on`, `verify.start_from` and `verify.len_from` refer to these variables by name.

- Only integer fields create variables: floats, strings, structs, arrays, switches and [bitfields](#bitfields) do not.
- A field can only use variables of fields read before it.
- If two fields have the same name, the later value replaces the earlier one.
- Fields inside a struct or a switch case set variables for the fields after the struct or switch too.
- Each array item starts with the variables that existed before the array. The variables an item sets are only visible inside that item: not to the next item, and not to the fields after the array.
- A reference to a variable that does not exist is not an error. The field is skipped, or the switch takes its default case, or the checksum shows `[UNVERIFIED]`. Check names carefully, because validation does not catch these mistakes.

### Numbers

Integers are read in the field's byte order and shown in decimal. With `format = "hex"`, values of 0 and more are shown in upper-case hex with a `0x` prefix and no padding (`0x5`, `0xDEADBEEF`); negative values stay decimal. `f32` and `f64` values are shown in the shortest decimal form that reads back as the same number. In the GUI tree, number fields have an **Edit** button that writes a new value in the field's byte order, unless the file is open read-only.

### Strings and byte blocks: `bytes`, `ascii`, `utf8`, `cstring`

`bytes`, `ascii` and `utf8` need a length, from the first of these that is set:

1. `len_to_eof = true`: the rest of the file, minus `trim_end` bytes.
2. `len`: a fixed number of bytes.
3. `len_from`: the value of a variable.

`cstring` reads up to and including the first NUL byte, looking at most `max_len` bytes ahead (default 256, from 1 to 4096). Without a NUL in that range it takes `max_len` bytes, or the rest of the file if that is shorter.

For `ascii` and `utf8`, the tree shows at most the first `max_len` bytes as text (default 256, at most 1024), followed by the full length. Their GUI **Edit** button appears for values of up to 256 bytes that the editor can write back unchanged: text followed only by NUL padding, which for `ascii` must be printable.

```toml
# strings-demo.toml
name = "Strings Demo"
id = "strings-demo"

[[fields]]
name = "Title"
kind = "ascii"
len = 8            # fixed size; shown up to the first NUL

[[fields]]
name = "Author"
kind = "cstring"
max_len = 64       # look at most 64 bytes ahead for the NUL

[[fields]]
name = "NoteLen"
kind = "u8"

[[fields]]
name = "Note"
kind = "utf8"
len_from = "NoteLen"

[[fields]]
name = "Body"
kind = "bytes"
len_to_eof = true
trim_end = 4       # stop 4 bytes before the end of the file

[[fields]]
name = "Trailer"
kind = "u32"
format = "hex"
```

```console
$ python3 -c "open('strings.bin','wb').write(b'Demo\0\0\0\0'+b'Ada\0'+bytes([5])+b'caf\xc3\xa9'+bytes([1,2,3])+bytes.fromhex('efbeadde'))"
$ nybble inspect strings.bin --schema strings-demo.toml
File: strings.bin (25 bytes)
Format: Strings Demo (custom)
Nodes: 6
- [0x0..0x8 (8 B)] Title: "Demo" (8 B)
- [0x8..0xC (4 B)] Author: "Ada" (4 B)
- [0xC..0xD (1 B)] NoteLen: 5
- [0xD..0x12 (5 B)] Note: "café" (5 B)
- [0x12..0x15 (3 B)] Body: 3 B
- [0x15..0x19 (4 B)] Trailer: 0xDEADBEEF
```

### Structs

A `struct` groups the fields listed in its `fields` key. Its node covers the bytes from where it starts to where its last field leaves the cursor, and its summary counts the child nodes that were read. An `endian` on the struct becomes the default for the fields inside it:

```toml
# struct-demo.toml
name = "Struct Demo"
id = "struct-demo"
endian = "little"

[[fields]]
name = "Header"
kind = "struct"
endian = "big"          # inherited by the fields inside

[[fields.fields]]
name = "Width"
kind = "u16"

[[fields.fields]]
name = "Height"
kind = "u16"

[[fields.fields]]
name = "Depth"
kind = "u16"
endian = "little"       # a field can still override it

[[fields]]
name = "Palette"
kind = "struct"
fields = [
  { name = "Count", kind = "u8" },
  { name = "Format", kind = "u8", enum_values = { "0" = "RGB", "1" = "RGBA" } },
]

[[fields]]
name = "Area"           # top-level default: little-endian
kind = "u32"
```

```console
$ python3 -c "import struct; open('struct.bin','wb').write(struct.pack('>HH',640,480)+struct.pack('<H',24)+bytes([16,1])+struct.pack('<I',307200))"
$ nybble inspect struct.bin --schema struct-demo.toml
File: struct.bin (12 bytes)
Format: Struct Demo (custom)
Nodes: 8
- [0x0..0x6 (6 B)] Header: 3 fields, 6 B
  - [0x0..0x2 (2 B)] Width: 640
  - [0x2..0x4 (2 B)] Height: 480
  - [0x4..0x6 (2 B)] Depth: 24
- [0x6..0x8 (2 B)] Palette: 2 fields, 2 B
  - [0x6..0x7 (1 B)] Count: 16
  - [0x7..0x8 (1 B)] Format: RGBA (1)
- [0x8..0xC (4 B)] Area: 307200
```

### Arrays

An `array` repeats `item_fields` (required, not empty) `count` times, or as many times as the variable named in `count_from` says. If both are set, `count` wins. A count of 0, or an undefined or negative `count_from` variable, skips the array.

Items are read one after the other and shown as `Item #0`, `Item #1` and so on, each with its own fields. Arrays are loaded lazily: the tree shows `N items` until you expand the node in the GUI, or until `nybble inspect --depth` expands it. One expansion shows at most 1,024 items. It stops early at the end of the file, or after an item that used no bytes.

The array node covers all of its items, and the cursor continues after the last one:

- If the size of an item is known from the schema alone (numbers, `bytes`/`ascii`/`utf8` with a fixed `len`, and structs or arrays with a fixed `count` made of such fields; a field with `restore_cursor` adds nothing to it), the array covers `count` times the item size, cut short at the end of the file.
- Otherwise, for example when items contain `cstring`, `len_from`, `len_to_eof`, a `switch`, an array with `count_from`, or a field with `offset` or `offset_from`, Nybble measures the array by reading through its items before showing it.

If the items cannot be measured, the array covers the rest of the file, and its summary ends in `(extent unknown: measure budget)` when the measuring budget ran out (see [Limits](#limits)), or in `(extent unknown)` when a field inside the items jumps backwards with `offset` or `offset_from`, the items are nested too deeply, or an array inside the items has an unknown extent itself. These three causes do not count inside a field with `restore_cursor` (the jumping field itself, or a struct, switch or array around it in the item), because such a field cannot move the end of the item. Measuring skips arrays with `restore_cursor` in the items, but it reads the fields of a struct or switch with `restore_cursor`, and they take from the measuring budget like any other. Fields after an array of unknown extent are skipped, unless they set their own `offset` or `offset_from`, or `restore_cursor` on the array, or on a struct or switch around it, puts the cursor back.

```toml
# records-demo.toml
name = "Records Demo"
id = "records-demo"

[[fields]]
name = "RecordCount"
kind = "u8"

[[fields]]
name = "Records"
kind = "array"
count_from = "RecordCount"

[[fields.item_fields]]
name = "Len"
kind = "u8"

[[fields.item_fields]]
name = "Data"
kind = "ascii"
len_from = "Len"        # each item has its own Len

[[fields]]
name = "End"
kind = "u16"
format = "hex"
```

```console
$ python3 -c "open('records.bin','wb').write(bytes([3,2])+b'hi'+bytes([5])+b'there'+bytes([1])+b'!'+bytes([255,255]))"
$ nybble inspect records.bin --schema records-demo.toml
File: records.bin (14 bytes)
Format: Records Demo (custom)
Nodes: 12
- [0x0..0x1 (1 B)] RecordCount: 3
- [0x1..0xC (11 B)] Records: 3 items
  - [0x1..0x4 (3 B)] Item #0: 3 B
    - [0x1..0x2 (1 B)] Len: 2
    - [0x2..0x4 (2 B)] Data: "hi" (2 B)
  - [0x4..0xA (6 B)] Item #1: 6 B
    - [0x4..0x5 (1 B)] Len: 5
    - [0x5..0xA (5 B)] Data: "there" (5 B)
  - [0xA..0xC (2 B)] Item #2: 2 B
    - [0xA..0xB (1 B)] Len: 1
    - [0xB..0xC (1 B)] Data: "!" (1 B)
- [0xC..0xE (2 B)] End: 0xFFFF
```

### Switches

A `switch` reads one of several field lists, chosen by the value of the variable named in `switch_on`:

- `cases` maps values to field lists. The keys are integers written as TOML keys: decimal (`1`, `-1`) or hex (`0x10`).
- If no key equals the value, or the variable is not defined, the fields in `default` are read. Without `default`, nothing is read.
- The node is labelled `case V (M B)` with the variable's value, even when the default fields were used, or `default (M B)` when the variable is not defined. It covers the bytes its fields used.
- Variables set inside the chosen fields stay visible after the switch.

A record list where each record has a type, a length and a type-specific value:

```toml
# tlv-demo.toml
name = "TLV Demo"
id = "tlv-demo"

[[fields]]
name = "Count"
kind = "u8"

[[fields]]
name = "Records"
kind = "array"
count_from = "Count"

[[fields.item_fields]]
name = "Type"
kind = "u8"
enum_values = { "1" = "Text", "2" = "Point" }

[[fields.item_fields]]
name = "Len"
kind = "u8"

[[fields.item_fields]]
name = "Value"
kind = "switch"
switch_on = "Type"

[[fields.item_fields.cases.1]]
name = "Text"
kind = "utf8"
len_from = "Len"

[[fields.item_fields.cases.2]]
name = "X"
kind = "i16"

[[fields.item_fields.cases.2]]
name = "Y"
kind = "i16"

[[fields.item_fields.default]]
name = "Raw"
kind = "bytes"
len_from = "Len"
```

```console
$ python3 -c "import struct; open('tlv.bin','wb').write(bytes([3,1,2])+b'hi'+bytes([2,4])+struct.pack('<hh',-5,7)+bytes([9,3,0xAA,0xBB,0xCC]))"
$ nybble inspect tlv.bin --schema tlv-demo.toml
File: tlv.bin (16 bytes)
Format: TLV Demo (custom)
Nodes: 18
- [0x0..0x1 (1 B)] Count: 3
- [0x1..0x10 (15 B)] Records: 3 items
  - [0x1..0x5 (4 B)] Item #0: 4 B
    - [0x1..0x2 (1 B)] Type: Text (1)
    - [0x2..0x3 (1 B)] Len: 2
    - [0x3..0x5 (2 B)] Value: case 1 (2 B)
      - [0x3..0x5 (2 B)] Text: "hi" (2 B)
  - [0x5..0xB (6 B)] Item #1: 6 B
    - [0x5..0x6 (1 B)] Type: Point (2)
    - [0x6..0x7 (1 B)] Len: 4
    - [0x7..0xB (4 B)] Value: case 2 (4 B)
      - [0x7..0x9 (2 B)] X: -5
      - [0x9..0xB (2 B)] Y: 7
  - [0xB..0x10 (5 B)] Item #2: 5 B
    - [0xB..0xC (1 B)] Type: 9
    - [0xC..0xD (1 B)] Len: 3
    - [0xD..0x10 (3 B)] Value: case 9 (3 B)
      - [0xD..0x10 (3 B)] Raw: 3 B
```

Do not give two case keys the same value (such as `1` and `0x01`): which of them is used is not defined.

### Enums

`enum_values` gives labels to the values of an integer field. The keys are TOML keys holding a decimal integer (`"3"`, `"-1"`) or a hex integer (`"0x10"`, `"0X10"`); negative keys must be decimal. The values are strings. When the field's value has a label, the tree shows `Label (value)` with the value in decimal; other values are shown as usual. As with case keys, do not give two keys the same value.

```toml
# enum-demo.toml
name = "Enum Demo"
id = "enum-demo"

[[fields]]
name = "Compression"
kind = "u8"
enum_values = { "0" = "None", "1" = "RLE", "0x10" = "LZ4" }

[[fields]]
name = "Kind"
kind = "u16"
format = "hex"
enum_values = { "0xFFFE" = "Directory" }

[[fields]]
name = "Delta"
kind = "i8"
enum_values = { "-1" = "Unknown" }

[[fields]]
name = "Mode"
kind = "u8"

[fields.enum_values]   # table syntax; applies to the last [[fields]] entry
0 = "Read"
1 = "Write"
0x02 = "Append"
```

```console
$ python3 -c "import struct; open('enum.bin','wb').write(bytes([0x10])+struct.pack('<Hb',0x1234,-1)+bytes([2]))"
$ nybble inspect enum.bin --schema enum-demo.toml
File: enum.bin (5 bytes)
Format: Enum Demo (custom)
Nodes: 4
- [0x0..0x1 (1 B)] Compression: LZ4 (16)
- [0x1..0x3 (2 B)] Kind: 0x1234
- [0x3..0x4 (1 B)] Delta: Unknown (-1)
- [0x4..0x5 (1 B)] Mode: Append (2)
```

### Bitfields

`bits` splits a `u8`, `u16`, `u32` or `u64` field into named bit ranges, at most 64 per field. Each entry has:

| Key | Type | Default | Meaning |
| :--- | :--- | :--- | :--- |
| `name` | string | required | Label of the bit range. Must not be empty, and at most 256 bytes long. |
| `offset` | integer, 0-255 | required | Lowest bit of the range; bit 0 is the least significant bit of the value. |
| `width` | integer, 0-255 | required | Number of bits, at least 1. `offset + width` must not exceed the field's size in bits. |
| `enum_values` | table | `{}` | Labels, as for [Enums](#enums). |

The bits are counted in the field's value after its bytes have been put in order, so the same `bits` work for both byte orders. Each range becomes a child node named `Name [bit]` or `Name [high:low]` that covers the bytes of the whole field and shows its value in decimal. Bitfields do not create variables, and overlapping ranges are allowed. One parse or array expansion builds at most 16,384 bitfield nodes: a field whose bitfields do not all fit in what is left is shown without them, and its value is followed by `(bitfields not shown: budget)`.

```toml
# bits-demo.toml
name = "Bits Demo"
id = "bits-demo"
endian = "big"

[[fields]]
name = "Flags"
kind = "u16"
format = "hex"
bits = [
  { name = "Visible", offset = 0, width = 1 },
  { name = "Layer", offset = 1, width = 3, enum_values = { "0" = "Background", "5" = "UI" } },
  { name = "Version", offset = 12, width = 4 },
]

[[fields]]
name = "Channels"
kind = "u8"

[[fields.bits]]
name = "Red"
offset = 0
width = 1

[[fields.bits]]
name = "Green"
offset = 1
width = 1

[[fields.bits]]
name = "Blue"
offset = 2
width = 1
```

```console
$ python3 -c "open('bits.bin','wb').write(bytes([0xA0,0x0B,0x05]))"
$ nybble inspect bits.bin --schema bits-demo.toml
File: bits.bin (3 bytes)
Format: Bits Demo (custom)
Nodes: 8
- [0x0..0x2 (2 B)] Flags: 0xA00B
  - [0x0..0x2 (2 B)] Visible [0]: 1
  - [0x0..0x2 (2 B)] Layer [3:1]: UI (5)
  - [0x0..0x2 (2 B)] Version [15:12]: 10
- [0x2..0x3 (1 B)] Channels: 5
  - [0x2..0x3 (1 B)] Red [0]: 1
  - [0x2..0x3 (1 B)] Green [1]: 0
  - [0x2..0x3 (1 B)] Blue [2]: 1
```

### Checksums (`verify`)

A `u32` field can hold a checksum of a range of the file. Nybble computes the checksum when it reads the field and compares it with the stored value.

| Key | Type | Default | Meaning |
| :--- | :--- | :--- | :--- |
| `algo` | `"crc32"`, `"crc32c"` or `"adler32"` | required | CRC-32 (the zlib and PNG checksum), CRC-32C (Castagnoli) or Adler-32. |
| `start` | integer | `0` | Absolute offset of the first checked byte. |
| `start_from` | string | none | The start offset from a variable. Cannot be combined with `start`. |
| `len` | integer | up to the checksum | Number of checked bytes. Without `len` and `len_from`, the range ends where the checksum field starts. |
| `len_from` | string | none | The length from a variable. Cannot be combined with `len`. |

Offsets are absolute file offsets. A range must not include the checksum field itself, because changing the checksum would change what it covers: a schema whose range is fixed and covers its own field is rejected, and when the overlap depends on the data, the field shows `[UNVERIFIED: range covers field]`. For the same reason, checksums must not depend on each other in a loop: a checksum field is left unverified when it shares bytes with another checksum field checked before it, or when its range covers a checked checksum field whose range covers it in turn, directly or through further checksum fields. Nested checksums, such as a checksum over records that carry their own, are checked as usual.

The result is added to the value:

| Result | Meaning |
| :--- | :--- |
| `[OK]` | The stored value matches. |
| `[MISMATCH expected 0x0A1F01FF]` | The stored value is wrong; the correct value is shown. |
| `[UNVERIFIED]` | The range could not be checked: a variable is not defined or is negative, the range ends past the end of the file, it is longer than 16 MiB, or it starts after the checksum field and has no length. |
| `[UNVERIFIED: range covers field]` | The range includes the checksum field itself. |
| `[UNVERIFIED: range covers checksum field]` | The range covers a checksum field checked before this one whose range covers this field, directly or through further checksum fields. |
| `[UNVERIFIED: overlaps checksum field]` | The field shares bytes with a checksum field checked before it that is not the same check (another position, range, algorithm or byte order). |
| `[UNVERIFIED: budget]` | Checking the range would take the checksums of this parse or expansion past 64 MiB of data, or the search for checksums that depend on each other reached its limit (see [Limits](#limits)). |

For a mismatch, the GUI tree shows a **Fix** button that writes the expected value in the field's byte order, and **Tools > Check / Repair Integrity...** and the Pre-Save Integrity Repair Checklist list the field as `Schema: path/to/field`, including checksum fields inside arrays. Neither is offered for read-only files. The integrity check only passes when it could check every checksum. It reports itself as incomplete when a field is marked `[UNVERIFIED]`, for whatever reason, and when a [limit](#limits), the end of the file or array items that jump backwards leave checksum fields out. Two kinds of fields may be missing: the items of an array with a fixed `count` at the end of the file, so a large `count` can stand for "up to the end of the file", and fields that are [skipped](#how-fields-are-read) because a variable is not defined or is negative, so a checksum can be optional. A checksum field that is skipped because of a misspelled variable name therefore goes unnoticed; look for it in the tree.

Repairing a checksum changes what the checksums that cover it should be. The integrity check therefore repairs the ticked checksums from the inside out, however many levels there are: it computes each one after those in its range, and all of them are one undo step. Then it checks the file again. If another checksum is wrong now, such as one that was right until a checksum in its range was repaired, the list comes back with it, and a save waits for your answer. Checksums that you unticked are not changed and do not bring the list back, but the status bar says how many of them are still wrong. The **Fix** button writes only its own checksum, so use it on inner checksums first.

```toml
# verify-demo.toml
name = "Verify Demo"
id = "verify-demo"

[[fields]]
name = "DataOffset"
kind = "u32"

[[fields]]
name = "DataSize"
kind = "u32"

[[fields]]
name = "DataCrc"
kind = "u32"
format = "hex"
verify = { algo = "crc32c", start_from = "DataOffset", len_from = "DataSize" }

[[fields]]
name = "HeaderSum"
kind = "u32"
format = "hex"
verify = { algo = "adler32", start = 0, len = 12 }   # bytes 0..12: the three fields above

[[fields]]
name = "Data"
kind = "bytes"
offset_from = "DataOffset"
len_from = "DataSize"
```

In this sample file the header checksum is correct, but the CRC-32C was left at 0:

```console
$ python3 -c "import struct,zlib; d=b'hello, nybble'; h=struct.pack('<III',16,len(d),0); open('verify-demo.bin','wb').write(h+struct.pack('<I',zlib.adler32(h))+d)"
$ nybble inspect verify-demo.bin --schema verify-demo.toml
File: verify-demo.bin (29 bytes)
Format: Verify Demo (custom)
Nodes: 5
- [0x0..0x4 (4 B)] DataOffset: 16
- [0x4..0x8 (4 B)] DataSize: 13
- [0x8..0xC (4 B)] DataCrc: 0x0 [MISMATCH expected 0x85814F94]
- [0xC..0x10 (4 B)] HeaderSum: 0x134001E [OK]
- [0x10..0x1D (13 B)] Data: 13 B
```

The integrity check lists only `DataCrc` for this file. `HeaderSum` covers it and is wrong once it is repaired, so the list then comes back with `HeaderSum`.

Because there is no arithmetic and no variable for the current position, a range must be fixed in the schema or come from offsets and lengths stored in the file. Checksums over "this record" at a position that is not stored anywhere, such as the CRC of each PNG chunk, cannot be described.

### Colors

`color` sets the highlight tag of a field in the hex view and the structure tree. The actual colors depend on the theme, and the built-in parsers use the same tags.

| `color` | Default for |
| :--- | :--- |
| `signature` | |
| `header` | `struct` |
| `metadata` | numbers, `cstring`, and `bytes`/`ascii`/`utf8` with `len` or `len_from` |
| `table` | `array`, and array items |
| `directory` | `switch` |
| `payload` | `bytes`/`ascii`/`utf8` with `len_to_eof` |
| `footer` | |

Bitfield nodes use the color of their field.

### Endianness

The top-level `endian` (default `"little"`) applies to every field. An `endian` on a field overrides it for that field. On a `struct`, `array` or `switch` it becomes the default for all fields inside, which can override it again. Byte order matters for integers, floats, bitfields, the expected value written by **Fix**, and values written with **Edit**; it does not affect strings or byte blocks.

## Validation and error messages

`nybble validate-schema`, every schema load, and the GUI's install and reload check:

- the TOML syntax, the type of every known key, and the allowed values of `kind`, `endian`, `color`, `format` and `verify.algo`;
- that `name`, `id`, and every field and bitfield name are not empty;
- the magic patterns and extensions;
- that fields are nested at most 8 levels deep;
- the lengths of the schema's `name` and `id`, magic `hex` texts, extensions, field and bitfield names, variable references, enum and case keys, and enum labels, and the number of extensions and of bitfields per field (see [Limits](#limits));
- that `bytes`, `ascii` and `utf8` have a length, arrays have a count and item fields, and switches have `switch_on`;
- that enum keys and case keys are integers;
- that bitfields are only used on unsigned integers and fit in them;
- that `verify` is only used on `u32` fields, does not combine `start` with `start_from` or `len` with `len_from`, and does not cover its own field where the range and the field's position are fixed;
- the file size (8 MiB) and that the file is UTF-8.

Errors start with `schema TOML parse error:` (followed by the line, the column, the offending text and the problem; of a line longer than 200 characters, only the 200 around the error are quoted), `invalid schema:`, or `schema I/O error:`. For example:

```toml
# broken.toml
name = "Broken"
id = "broken"

[[fields]]
name = "Entries"
kind = "array"
item_fields = [ { name = "Value", kind = "u24" } ]
```

```console
$ nybble validate-schema broken.toml
ERR broken.toml: schema TOML parse error: TOML parse error at line 8, column 42
      |
    8 | item_fields = [ { name = "Value", kind = "u24" } ]
      |                                          ^^^^^
    unknown variant `u24`, expected one of `u8`, `i8`, `u16`, `i16`, `u32`, `i32`, `u64`, `i64`, `f32`, `f64`, `bytes`, `ascii`, `utf8`, `cstring`, `struct`, `array`, `switch`
```

The command-line tools indent the continuation lines of a message that spans several lines, so that they cannot be mistaken for further results.

The problems after the TOML syntax and types are checked one at a time, so after fixing one, run the check again. Messages of the `invalid schema:` kind (`X` stands for a field name, `B` for a bitfield name and `K` for a key; a magic `hex` text `H`, an extension `E` and a value `N` that is too long are quoted up to their first 32 characters, followed by `...` when longer):

| Message | Fix |
| :--- | :--- |
| ``schema `name` must be non-empty`` / ``schema `id` must be non-empty`` | Give the schema a `name` and an `id`. |
| ``schema `name` 'N' is longer than 1024 bytes`` / ``schema `id` 'N' is longer than 256 bytes`` | Shorten the name or the id. |
| `invalid magic hex 'H': invalid hex pattern: unexpected character 'Z'` | Use only hex digits and the separators listed under [Magic rules](#magic-rules); there are no wildcards. |
| `invalid magic hex 'H': invalid hex pattern: odd number of hex nibbles` | Write every byte as two digits. |
| `invalid magic hex '': invalid hex pattern: pattern must contain at least one byte` | Give the pattern at least one byte. |
| `invalid magic hex 'H': invalid hex pattern: incomplete '0x' hex token` | Follow every `0x` with a digit. |
| `magic pattern exceeds 256 bytes` | Shorten the pattern, or split it into several `[[magics]]`. |
| ``magic `hex` 'N' is longer than 2048 bytes`` | Write the pattern with fewer spaces and separators, or split it into several `[[magics]]`. |
| `invalid schema extension 'E'` | Remove whitespace, control characters, `/` and `\` from the extension, and do not leave it empty. |
| `schema declares 33 extensions (at most 32)` | List at most 32 extensions. |
| `schema extension 'N' is longer than 255 bytes` | Shorten the extension. |
| ``field `name` must be non-empty`` | Name every field. |
| `field name 'N' is longer than 256 bytes` | Shorten the field name. |
| `` field 'X' `len_from` 'N' is longer than 256 bytes `` | Shorten the variable name. The same message exists for the other references (`offset_from`, `count_from`, `switch_on`, `verify.start_from`, `verify.len_from`), and with `bitfield name`, `enum key` or `case key` in place of `` `len_from` ``. |
| `field 'X' enum label 'N' is longer than 1024 bytes` | Shorten the label. |
| `field 'X' declares 65 bitfields (at most 64)` | Declare at most 64 bit ranges per field. |
| `field 'X' exceeds maximum schema nesting depth (8)` | Nest fewer structs, arrays and switches. |
| `` field 'X' (Ascii) requires `len`, `len_from`, or `len_to_eof = true` `` | Give `bytes`, `ascii` and `utf8` fields a length. The kind is shown as `Bytes`, `Ascii` or `Utf8`. |
| `` array field 'X' requires `count` or `count_from` `` | Add a count. |
| `` array field 'X' must declare non-empty `item_fields` `` | List the fields of one item. |
| `` switch field 'X' requires `switch_on` `` | Name the variable that selects the case. |
| `switch field 'X' has non-integer case key 'K'` | Use decimal or `0x` hex keys. |
| `field 'X' has non-integer enum key 'K'` | Use decimal or `0x` hex keys. |
| `` field 'X' cannot define `bits` (supported on u8, u16, u32, u64 only) `` | Use `bits` only on unsigned integers. |
| `` bitfield in 'X' must have a non-empty `name` `` | Name every bit range. |
| `bitfield 'B' in 'X' exceeds 16-bit bounds (offset=14, width=4)` | Keep `offset + width` within the field's size, and `width` at least 1. |
| `bitfield 'B' in 'X' has non-integer enum key 'K'` | Use decimal or `0x` hex keys. |
| `bitfield 'B' in 'X' enum key 'N' is longer than 256 bytes` / `bitfield 'B' in 'X' enum label 'N' is longer than 1024 bytes` | Shorten the key or the label. |
| `` field 'X' cannot define `verify` (supported on u32 checksum fields only) `` | Use `verify` on `u32` fields only. |
| `` field 'X' `verify` cannot specify both `start` and `start_from` `` | Keep one of the two. The same message exists for `len` and `len_from`. |
| `` field 'X' `verify.start_from` must be non-empty `` | Name the variable, or remove the key. The same message exists for `verify.len_from`. |
| `` field 'X' `verify` range 0..12 covers the checksum field itself (offset 8) `` | Make the range end before the field, or start after it. |
| `schema file exceeds the 8 MiB size limit` | Split the schema. |
| `schema files in one directory exceed the 16 MiB total size limit` | Keep the `.toml` files of one folder under 16 MiB in total (see [Limits](#limits)). |

Other messages come from the TOML parser, for example `` missing field `kind` ``, `` unknown variant `le`, expected `little` or `big` ``, ``invalid type: string "4", expected u64`` (a number written in quotes), or ``invalid value: integer `-1`, expected u64`` (offsets, lengths and counts cannot be negative). A file that is not UTF-8 gives `schema I/O error: stream did not contain valid UTF-8`.

Validation does not catch:

- misspelled or unknown keys, which are ignored;
- keys that do not apply to the field's kind, which are ignored;
- references to variables that do not exist or are only set later, which make the field skip at parse time;
- a `len_from` or `count_from` that names a float, string or bitfield, which never sets a variable;
- duplicate field names, two case or enum keys with the same value, or overlapping bitfields;
- two files with the same `id`, except when you validate a whole folder;
- a folder whose files are over the 16 MiB total of a folder load, because `validate-schema` checks each file on its own.

Always check a schema against real files with `nybble inspect`.

## Limits

Nybble opens untrusted files, so schemas run within fixed limits. Some limits are checked when a schema is loaded, and a schema that exceeds one is rejected; the others stop or mark the output, as described below.

| Limit | Value | When it is reached |
| :--- | :--- | :--- |
| Schema file size | 8 MiB | The schema is rejected. |
| Schema files in one folder | 16 MiB read in total, invalid files included | A file that would take the total past it is not read: `nybble inspect` and `nybble diff` with `--schema DIR` fail, and other folder loads skip the file (the GUI reports it as a load error). |
| Schema name and id | 1,024 bytes for `name` and 256 bytes for `id`, after trimming | The schema is rejected. |
| Field nesting | 8 levels (top-level fields are level 1) | The schema is rejected. |
| Magic pattern | 256 bytes per rule, written in at most 2,048 bytes of `hex` text | The schema is rejected. |
| Extensions | 32 per schema, each at most 255 bytes without its leading dots | The schema is rejected. |
| Names and references | 256 bytes for field and bitfield names, the variable names in `offset_from`, `len_from`, `count_from`, `switch_on`, `verify.start_from` and `verify.len_from`, and enum and case keys | The schema is rejected. |
| Enum labels | 1,024 bytes | The schema is rejected. |
| Bitfields | 64 per field | The schema is rejected. |
| Field reads | 4,096 per parse or array expansion, counting every field tried, including skipped ones | Later fields are not shown. |
| Bitfield nodes | 16,384 per parse or array expansion | Fields whose bitfields do not all fit are shown without them, marked `(bitfields not shown: budget)`. |
| Fields per level, items per expansion | 1,024 | Later fields or items are not shown. |
| Tree depth | 9 levels (top-level fields are level 1); every struct, switch, array and array item adds one | Deeper fields are not shown, even when the schema is valid. Arrays nested in arrays are the usual cause, because each array adds two levels: one for its items and one for their fields. |
| Array measuring | 16,384 field reads per parse or array expansion, shared by all arrays measured in it, and another 16,384 for arrays that put the cursor back (`restore_cursor` on the array, or on a struct or switch around it); an array inside the items of an array that is being measured uses that array's budget | The array is marked `(extent unknown: measure budget)`, see [Arrays](#arrays). |
| One checksum range | 16 MiB | The field shows `[UNVERIFIED]`. |
| All checksums | 64 MiB of checked data per parse or array expansion | A checksum whose range does not fit in what is left shows `[UNVERIFIED: budget]`. |
| Checksum loop search | 1,048,576 looks at checked checksum fields per parse or array expansion, to find [checksums that depend on each other](#checksums-verify) | Later checksums that need another look show `[UNVERIFIED: budget]`. |
| `cstring` | `max_len` up to 4,096 bytes | The string ends at `max_len`. |
| Text preview | `max_len` up to 1,024 bytes | The rest of the text is not shown. |
| `nybble inspect --depth` | at most 8; at most 8,192 nodes in total | Deeper arrays stay collapsed, and expanding stops at 8,192 nodes. |

`nybble inspect --depth` shares its checksum and measuring budgets across all of its expansions. The integrity check shares them between its parse and all the arrays it expands. It expands no more arrays after 4,096 nodes or 65,536 field reads in arrays, and reports itself as incomplete when a limit leaves out fields that can hold a `verify` checksum. Each expansion still gets its own field reads and bitfield nodes. In the GUI tree, every expansion starts with fresh budgets, so checksums that depend on each other are only found within one parse or expansion there.

## Testing a schema

### `validate-schema`

`nybble validate-schema PATH` (also `nybble --validate-schema PATH`) checks one file, or every `.toml` file in a folder, without opening any data:

- For a file, it prints `OK path: Name (id=…, N magic(s), M root field(s))`, or `ERR path: message` on standard error, and exits with status 1 on errors.
- For a folder, it prints an `OK` or `ERR` line per file (in file-name order) and `Validated N schema(s) successfully`, or ends with `K of N schema(s) failed validation` on standard error and status 1. It also reports two files with the same `id`, but it checks each file on its own, so it does not apply the 16 MiB total of a folder load (see [Limits](#limits)).
- A path that does not exist gives `schema path does not exist: PATH`, and a folder without `.toml` files gives `no .toml schemas found in DIR`, both on standard error with status 1.

```console
$ mkdir -p check
$ cp sprite-pack.toml save-slot.toml check/
$ cp sprite-pack.toml check/sprite-pack-copy.toml
$ nybble validate-schema check
OK check/save-slot.toml: Save Slot (id=save-slot, 0 magic(s), 2 root field(s))
OK check/sprite-pack-copy.toml: Sprite Pack (id=sprite-pack, 1 magic(s), 6 root field(s))
ERR check/sprite-pack.toml: duplicate schema id 'sprite-pack' (already declared in check/sprite-pack-copy.toml)
1 of 3 schema(s) failed validation
```

Validation does not read the data, so test the schema on sample files as well.

### `inspect`

`nybble inspect FILE` prints the file's structure:

- `--schema my.toml` applies one schema to the whole file, without detection. A schema that does not load is an error (`failed to load schema my.toml: …`).
- `--schema DIR` detects the format with the schemas in `DIR` and the built-in schemas and parsers, which tests your detection rules. Any invalid file in `DIR` is an error (`failed to load schema dir DIR: …`), and so are files of more than 16 MiB in all; `validate-schema DIR` tells you which file is invalid, but does not check the total.
- Without `--schema`, the schemas in your config directory are used. Invalid files there, and files past the 16 MiB total, are skipped, with a `warning: user schema not loaded: ...` line on standard error for each.
- `--depth N` expands arrays that are less than `N` levels deep in the tree (default 2, at most 8; 0 expands none). An array inside an array item is 2 levels deeper than its parent array, so `Rows` → `Item #0` → `Cells` needs `--depth 3` to show the cells.
- `--json` prints the tree as JSON. Its `schema` object names the schema that was used (`id`, and `source`: `--schema`, `user` or `built-in`), including one given with `--schema FILE`, and is `null` when none was.
- `--export c` or `--export rust` prints the schema as a packed C or Rust struct declaration, and `--export csv` prints the parsed tree as CSV.
- `-` reads the data from standard input, which has no file name: schemas that need an extension cannot match it.

The text output starts with `File:`, `Format:` and `Nodes:` lines. A schema shows as `Format: Name (custom)`, and when detection picked it (one of yours, a built-in schema, or one from `--schema DIR`), a `Schema: id (source)` line follows, with the source `user`, `built-in` or `--schema`. With `--schema FILE` there is no `Schema:` line, because you named the schema yourself. `Format: Raw (unknown)` means that nothing matched. `nybble diff A B --attribute-sections --schema PATH` uses schemas in the same way to name the sections that changed.

### Testing detection without your own schemas

Point `NYBBLE_CONFIG_DIR` at another directory to test with a clean configuration: an empty one to see what the built-in schemas and parsers do, or one with a `schemas/` folder holding only the schema you are working on (as in the [Quick start](#quick-start)). The variable is read by both the GUI and the command-line tools. The default config directories are listed under [Configuration & data](../README.md#configuration--data).

### In the GUI

The **Tools** menu (and the command palette) has these schema commands:

- **Manage User Schemas (Auto-Detect)...** opens the Schema Manager (also the **Schemas...** button of the Structure panel). It lists the schemas in your `schemas/` folder with their detection rules (for example `magic @0x0 (4B)`, `.sav, .sav0`, `manual only` or `override`) and any load errors, with **Apply** and **Remove** buttons, and has **Install .toml...**, **Import .ksy...**, **Reload**, **Open Folder** and **Copy Path** buttons.
- **Install Schema for Auto-Detect (.toml)...** validates a schema and copies it to the `schemas/` folder in a file named after its `id`: ASCII letters and digits are kept, a run of other characters between two of them becomes one `-` if it holds `_`, `.`, `-` or whitespace and is left out otherwise, and other characters at the start and end are left out (`sprite_pack` becomes `sprite-pack.toml`, and an `id` with no ASCII letter or digit gives `custom-schema.toml`). The file replaces one with that name, which may hold another schema whose `id` gives the same name. When a file that loads after it holds a schema with the same `id`, that schema stays in effect, and the status message names its file; this also applies to **Import Kaitai Schema** and **Create Starter Schema**.
- **Import Kaitai Schema (.ksy)...** converts a `.ksy` file and saves the result in the `schemas/` folder under a new name.
- **Create Starter Schema from Current File** writes a starter schema to the `schemas/` folder. It uses the selected bytes (1 to 16) or the first 4 bytes as the magic, the file's extension, and the current byte order, and sets `override_builtin` when a built-in parser recognizes the file. Because it has both a magic and an extension, it only matches files that have both; remove one of them if that is too narrow.
- **Load Custom Schema (.toml)...** applies a schema file to the current tab without installing it.
- **Reload User Schemas** (also the **Reload** button of the Structure panel) reads the `schemas/` folder, the `--schema` folder or file given on the command line, and the files loaded with **Load Custom Schema** again, then parses the open files again. A schema picked from the parser list is looked up again by its `id`, so a schema of yours with that `id` now takes its place, and a tab whose schema `id` is gone returns to detection. The status bar shows how many schemas were loaded and the first error.

Nybble does not watch schema files for changes: after editing one, click **Reload**. Schemas in the parser list of the Structure panel appear as `Schema: name`, and the built-in ones as `Built-in schema: name`.

### Adding a schema to Nybble

To contribute a schema to the [`schemas/`](../schemas) folder, follow [Contributing a Format Schema](../CONTRIBUTING.md#contributing-a-format-schema-toml-or-ksy).

## Importing Kaitai Struct (`.ksy`) files

`nybble import-ksy spec.ksy -o spec.toml` converts a [Kaitai Struct](https://kaitai.io/) specification into a schema; without `-o` it prints the schema. The conversion runs offline and does not execute anything from the `.ksy` file. Features without a declarative equivalent are left out or approximated, and each such change is printed as a `warning:` and kept as a `# NOTE:` comment at the top of the generated file. Always review the result.

The converted file also keeps where the spec came from: its title and id, `meta/license`, the `meta/xref` references and any copyright lines become comments at the top. A missing `meta/license`, or one other than CC0-1.0, MIT, MIT-0, Apache-2.0, BSD-2-Clause, BSD-3-Clause, 0BSD, ISC, Zlib or the Unlicense, gets a warning: check the spec's terms before you share the schema or contribute it to Nybble (see [CONTRIBUTING](../CONTRIBUTING.md)).

```yaml
# sprite_pack.ksy
meta:
  id: sprite_pack
  title: Sprite Pack
  file-extension: spk
  license: CC0-1.0
  endian: le
seq:
  - id: magic
    contents: "SPK!"
  - id: version
    type: u2
  - id: flags
    type: u1
  - id: sprite_count
    type: u1
  - id: sprites
    type: sprite
    repeat: expr
    repeat-expr: sprite_count
  - id: checksum
    type: u4
types:
  sprite:
    seq:
      - id: width
        type: u1
      - id: height
        type: u1
      - id: name
        type: str
        size: 6
        encoding: ASCII
```

```console
$ nybble import-ksy sprite_pack.ksy -o sprite_pack.toml
warning: omitted `extensions = ["spk"]` because `[[magics]]` enables extension-independent auto-detect
Converted 'Sprite Pack' (6 top-level fields) -> sprite_pack.toml
$ nybble validate-schema sprite_pack.toml
OK sprite_pack.toml: Sprite Pack (id=sprite_pack, 1 magic(s), 6 root field(s))
```

| Kaitai Struct | Nybble schema |
| :--- | :--- |
| `meta/id`, `meta/title` | `id` (lower case, other characters replaced by `_`) and `name` (made from the id when there is no title); an id over 256 bytes or a title over 1,024 bytes is shortened, with a warning |
| `meta/license`, `meta/xref`, copyright lines | `# License:`, `# Reference:` and copyright comments at the top; a warning when the license is missing or not in the list above |
| `meta/endian: le` or `be` | `endian`; when missing or computed, `"little"` with a note |
| `meta/file-extension` | `extensions`, left out when magic rules were generated, because both would then have to match; extensions over 255 bytes, and those past the 32nd, are dropped with a warning |
| `contents` | a `[[magics]]` rule when the field's offset is fixed, and an `ascii` or `bytes` field with `color = "signature"` |
| `u1` … `u8`, `s1` … `s8`, `f4`, `f8` (with `le`/`be`) | `u8` … `u64`, `i8` … `i64`, `f32`, `f64` (with `endian`) |
| `enum` | `enum_values`; labels over 1,024 bytes are shortened with a warning, and a field whose enum would take the schema past 65,536 enum entries in all is left without labels, also with a warning |
| `type: str` with `encoding` | `ascii` for ASCII encodings, otherwise `utf8` |
| `type: strz` | `cstring` |
| `size: 16`, `size: other_field` | `len`, `len_from` |
| `size-eos`, other `size` expressions | `len_to_eof` |
| `repeat: expr` with a number or a field name | `array` with `count` or `count_from` |
| other repetitions (`eos`, `until`, expressions) | `array` with `count = 1`, with a note |
| types from `types` | `struct`, up to 5 nested structs (fields at most 6 levels deep); deeper or recursive types become `bytes` |
| consecutive `bN` bit fields | one `u8`, `u16`, `u32` or `u64` with `bits` when they add up to 8, 16, 32 or 64 bits; otherwise `bytes` |
| `switch-on` types | a `bytes` placeholder |
| `instances`, `params` | left out |
| `process` | ignored: the bytes are shown as stored |
| `if` | ignored: the field is always read |

The generated schema is validated before it is written. Large or deeply nested `.ksy` files are refused rather than converted.
