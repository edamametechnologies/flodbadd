//! The engine a WiX Burn bundle copies out of its own image, derived from
//! that image alone.
//!
//! A Burn bundle starts by copying its engine into a clean room directory
//! and running it from there. The copy is the first part of the bundle's
//! file, without the containers attached after it. When the engine had been
//! signed on its own before the bundle was assembled, Burn also puts back
//! the values that signature covered: the PE checksum, the certificate table
//! entry, and zeros over the three fields of the `.wixburn` section that
//! kept them in the meantime. Length and values all come from the bundle's
//! headers (`SectionInitialize` and `CopyEngineWithSignatureFixup` in the
//! WiX Toolset's public source; the same layout in its version 3 and later
//! lines), so the copy a given image makes is known byte for byte, and a
//! file that is anything else is not that copy.
//!
//! The image is a file any program may have written: every offset is checked
//! against its length, every read has a fixed size, and nothing is allocated
//! from a value read in it. An image that is no bundle, or whose headers do
//! not hold together, has no engine copy.
//!
//! The names, magic numbers and offsets below are those of the two file
//! formats (PE and the Burn section), not a list of known programs.

use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;

/// `MZ`, and the offset of the PE header's own offset in the DOS header.
const DOS_MAGIC: [u8; 2] = *b"MZ";
const DOS_HEADER_LEN: usize = 64;
const DOS_PE_OFFSET_AT: usize = 0x3c;
/// The PE signature and the file header.
const PE_MAGIC: [u8; 4] = *b"PE\0\0";
const PE_FILE_HEADER_LEN: usize = 24;
const PE_SECTION_COUNT_AT: usize = 6;
const PE_OPTIONAL_HEADER_SIZE_AT: usize = 20;
/// The optional header: its two forms, the checksum, and the certificate
/// table's entry (the fifth data directory), which starts at another offset
/// in each form.
const OPTIONAL_MAGIC_PE32: u16 = 0x10b;
const OPTIONAL_MAGIC_PE32_PLUS: u16 = 0x20b;
const OPTIONAL_CHECKSUM_AT: usize = 64;
const OPTIONAL_CERTIFICATE_AT_PE32: usize = 96 + 4 * 8;
const OPTIONAL_CERTIFICATE_AT_PE32_PLUS: usize = 112 + 4 * 8;
/// As much of the optional header as holds the certificate entry in its
/// longer form.
const OPTIONAL_HEADER_READ_LEN: usize = OPTIONAL_CERTIFICATE_AT_PE32_PLUS + 8;
/// A section header, and the most sections an image is searched for (the
/// limit the PE format documents for the loader).
const SECTION_HEADER_LEN: usize = 40;
const SECTIONS_MAX: usize = 96;
const SECTION_RAW_SIZE_AT: usize = 16;
const SECTION_RAW_OFFSET_AT: usize = 20;
/// The Burn section and its header, up to the size of the first container.
const BURN_SECTION_NAME: [u8; 8] = *b".wixburn";
const BURN_MAGIC: u32 = 0x00f1_4300;
const BURN_VERSION: u32 = 2;
const BURN_HEADER_LEN: usize = 52;
const BURN_VERSION_AT: usize = 4;
const BURN_STUB_SIZE_AT: usize = 24;
const BURN_ORIGINAL_CHECKSUM_AT: usize = 28;
const BURN_ORIGINAL_SIGNATURE_OFFSET_AT: usize = 32;
const BURN_ORIGINAL_SIGNATURE_SIZE_AT: usize = 36;
const BURN_CONTAINER_COUNT_AT: usize = 44;
const BURN_FIRST_CONTAINER_SIZE_AT: usize = 48;

/// Some bytes of a file, and where they start in it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FilePart {
    at: u64,
    bytes: Vec<u8>,
}

impl FilePart {
    fn end(&self) -> u64 {
        self.at + self.bytes.len() as u64
    }

    /// What this part shares with a chunk of `len` bytes read at `start`: the
    /// range in the chunk, and the range in the part. `None`: nothing.
    fn shared_with(&self, start: u64, len: usize) -> Option<(Range<usize>, Range<usize>)> {
        let from = self.at.max(start);
        let to = self.end().min(start + len as u64);
        (from < to).then(|| {
            (
                (from - start) as usize..(to - start) as usize,
                (from - self.at) as usize..(to - self.at) as usize,
            )
        })
    }
}

/// The engine copy an image makes: how long it is, and which of the image's
/// bytes it holds other values for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EngineCopy {
    length: u64,
    /// What Burn writes over the copied bytes, in the order it writes it;
    /// empty for an engine that was never signed on its own.
    rewritten: Vec<FilePart>,
    /// The image's bytes this was derived from. All of them lie in the copy.
    derived_from: Vec<FilePart>,
}

impl EngineCopy {
    /// The engine copy of the bundle `image`, `image_len` bytes long.
    /// `Ok(None)`: the image is no Burn bundle, or its headers describe no
    /// copy within it. `Err`: the image could not be read.
    pub(crate) fn of_image(
        image: &mut (impl Read + Seek),
        image_len: u64,
    ) -> io::Result<Option<Self>> {
        let mut derived_from = Vec::new();
        let mut read = |at: u64, buffer: &mut [u8]| -> io::Result<bool> {
            if at
                .checked_add(buffer.len() as u64)
                .is_none_or(|end| end > image_len)
            {
                return Ok(false);
            }
            image.seek(SeekFrom::Start(at))?;
            image.read_exact(buffer)?;
            derived_from.push(FilePart {
                at,
                bytes: buffer.to_vec(),
            });
            Ok(true)
        };

        let mut dos = [0u8; DOS_HEADER_LEN];
        if !read(0, &mut dos)? || dos[..DOS_MAGIC.len()] != DOS_MAGIC {
            return Ok(None);
        }
        let pe_at = u64::from(u32_at(&dos, DOS_PE_OFFSET_AT));
        let mut file_header = [0u8; PE_FILE_HEADER_LEN];
        if !read(pe_at, &mut file_header)? || file_header[..PE_MAGIC.len()] != PE_MAGIC {
            return Ok(None);
        }
        let sections = usize::from(u16_at(&file_header, PE_SECTION_COUNT_AT));
        let optional_len = usize::from(u16_at(&file_header, PE_OPTIONAL_HEADER_SIZE_AT));
        let optional_at = pe_at + PE_FILE_HEADER_LEN as u64;
        let mut optional = [0u8; OPTIONAL_HEADER_READ_LEN];
        if !read(optional_at, &mut optional)? {
            return Ok(None);
        }
        let certificate = match u16_at(&optional, 0) {
            OPTIONAL_MAGIC_PE32 => OPTIONAL_CERTIFICATE_AT_PE32,
            OPTIONAL_MAGIC_PE32_PLUS => OPTIONAL_CERTIFICATE_AT_PE32_PLUS,
            _ => return Ok(None),
        };
        if optional_len < certificate + 8 || sections > SECTIONS_MAX {
            return Ok(None);
        }

        let mut burn_at = None;
        for index in 0..sections {
            let at = optional_at + optional_len as u64 + (index * SECTION_HEADER_LEN) as u64;
            let mut section = [0u8; SECTION_HEADER_LEN];
            if !read(at, &mut section)? {
                return Ok(None);
            }
            if section[..BURN_SECTION_NAME.len()] == BURN_SECTION_NAME {
                if (u32_at(&section, SECTION_RAW_SIZE_AT) as usize) < BURN_HEADER_LEN {
                    return Ok(None);
                }
                burn_at = Some(u64::from(u32_at(&section, SECTION_RAW_OFFSET_AT)));
                break;
            }
        }
        let Some(burn_at) = burn_at else {
            return Ok(None);
        };
        let mut burn = [0u8; BURN_HEADER_LEN];
        if !read(burn_at, &mut burn)?
            || u32_at(&burn, 0) != BURN_MAGIC
            || u32_at(&burn, BURN_VERSION_AT) != BURN_VERSION
        {
            return Ok(None);
        }

        let field = |at: usize| u64::from(u32_at(&burn, at));
        let original_signature = field(BURN_ORIGINAL_SIGNATURE_OFFSET_AT);
        let own_signature = u64::from(u32_at(&optional, certificate));
        let mut rewritten = Vec::new();
        let length = if original_signature != 0 {
            // The engine was signed before the bundle was assembled: it ends
            // with that signature, and Burn puts back what it covered.
            rewritten.push(FilePart {
                at: optional_at + OPTIONAL_CHECKSUM_AT as u64,
                bytes: burn[BURN_ORIGINAL_CHECKSUM_AT..BURN_ORIGINAL_SIGNATURE_OFFSET_AT].to_vec(),
            });
            rewritten.push(FilePart {
                at: optional_at + certificate as u64,
                bytes: burn[BURN_ORIGINAL_SIGNATURE_OFFSET_AT..BURN_ORIGINAL_SIGNATURE_SIZE_AT + 4]
                    .to_vec(),
            });
            rewritten.push(FilePart {
                at: burn_at + BURN_ORIGINAL_CHECKSUM_AT as u64,
                bytes: vec![0; BURN_ORIGINAL_SIGNATURE_SIZE_AT + 4 - BURN_ORIGINAL_CHECKSUM_AT],
            });
            original_signature + field(BURN_ORIGINAL_SIGNATURE_SIZE_AT)
        } else if own_signature != 0 {
            // Signed as a whole only: the engine ends with that signature.
            own_signature + u64::from(u32_at(&optional, certificate + 4))
        } else if field(BURN_CONTAINER_COUNT_AT) != 0 {
            // Never signed: the stub and the container Burn's interface is in.
            field(BURN_STUB_SIZE_AT) + field(BURN_FIRST_CONTAINER_SIZE_AT)
        } else {
            return Ok(None);
        };
        // An engine holds the headers it is known by, and lies in the image.
        if length > image_len || derived_from.iter().any(|part| part.end() > length) {
            return Ok(None);
        }
        Ok(Some(Self {
            length,
            rewritten,
            derived_from,
        }))
    }

    pub(crate) fn length(&self) -> u64 {
        self.length
    }

    /// Whether `chunk`, read at `start` in an image, holds the bytes this
    /// copy was derived from: `false` when it is another image's.
    pub(crate) fn is_derived_from(&self, start: u64, chunk: &[u8]) -> bool {
        self.derived_from
            .iter()
            .filter_map(|part| {
                part.shared_with(start, chunk.len())
                    .map(|(in_chunk, in_part)| (part, in_chunk, in_part))
            })
            .all(|(part, in_chunk, in_part)| chunk[in_chunk] == part.bytes[in_part])
    }

    /// Turns `chunk`, the image's bytes at `start`, into the copy's.
    pub(crate) fn rewrite(&self, start: u64, chunk: &mut [u8]) {
        for part in &self.rewritten {
            if let Some((in_chunk, in_part)) = part.shared_with(start, chunk.len()) {
                chunk[in_chunk].copy_from_slice(&part.bytes[in_part]);
            }
        }
    }
}

/// The little-endian values at `at` in `bytes`. Called with offsets the
/// constants above keep inside the fixed buffers; past the end, zero.
fn u32_at(bytes: &[u8], at: usize) -> u32 {
    bytes
        .get(at..at + 4)
        .and_then(|value| value.try_into().ok())
        .map(u32::from_le_bytes)
        .unwrap_or(0)
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    bytes
        .get(at..at + 2)
        .and_then(|value| value.try_into().ok())
        .map(u16::from_le_bytes)
        .unwrap_or(0)
}

/// Small bundles assembled the way the WiX Toolset does, for this module's
/// tests and the file monitor's.
#[cfg(test)]
pub(crate) mod test_bundles {
    use super::*;

    /// How the engine, and then the whole bundle, were signed.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Signed {
        /// The engine on its own, then the bundle.
        EngineThenBundle,
        /// The engine on its own only.
        EngineOnly,
        /// The bundle only.
        BundleOnly,
        Never,
    }

    #[derive(Debug, Clone)]
    pub(crate) struct Bundle {
        /// The bundle's file.
        pub image: Vec<u8>,
        /// The engine copy it makes of itself.
        pub engine: Vec<u8>,
        /// Where the headers put the fields, in both.
        pub optional_at: usize,
        pub certificate_at: usize,
        pub sections_at: usize,
        pub burn_at: usize,
    }

    impl Bundle {
        /// How many bytes of the engine copy differ from the image's.
        pub(crate) fn rewritten(&self) -> u64 {
            self.engine
                .iter()
                .zip(&self.image)
                .filter(|(copy, image)| copy != image)
                .count() as u64
        }
    }

    fn put_u16(bytes: &mut [u8], at: usize, value: u16) {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn noise(len: usize, seed: usize) -> impl Iterator<Item = u8> {
        (0..len).map(move |i| ((i + seed).wrapping_mul(31) ^ ((i + seed) >> 7)) as u8)
    }

    /// The Burn header crosses the 64 KiB the comparison reads at a time, in
    /// the middle of the fields Burn puts back.
    const BURN_AT: usize = 64 * 1024 - 30;
    const STUB_LEN: usize = 100_000;
    const INTERFACE_LEN: usize = 30_001;

    pub(crate) fn bundle(pe32_plus: bool, signed: Signed) -> Bundle {
        let pe_at = 0xf0;
        let optional_at = pe_at + PE_FILE_HEADER_LEN;
        let (magic, optional_len, certificate) = if pe32_plus {
            (
                OPTIONAL_MAGIC_PE32_PLUS,
                240,
                OPTIONAL_CERTIFICATE_AT_PE32_PLUS,
            )
        } else {
            (OPTIONAL_MAGIC_PE32, 224, OPTIONAL_CERTIFICATE_AT_PE32)
        };
        let certificate_at = optional_at + certificate;
        let sections_at = optional_at + optional_len;

        // The stub, the container of Burn's interface after it.
        let mut engine: Vec<u8> = noise(STUB_LEN, 5).collect();
        engine[..DOS_MAGIC.len()].copy_from_slice(&DOS_MAGIC);
        put_u32(&mut engine, DOS_PE_OFFSET_AT, pe_at as u32);
        engine[pe_at..pe_at + PE_MAGIC.len()].copy_from_slice(&PE_MAGIC);
        put_u16(&mut engine, pe_at + PE_SECTION_COUNT_AT, 3);
        put_u16(
            &mut engine,
            pe_at + PE_OPTIONAL_HEADER_SIZE_AT,
            optional_len as u16,
        );
        put_u16(&mut engine, optional_at, magic);
        put_u32(&mut engine, optional_at + OPTIONAL_CHECKSUM_AT, 0);
        engine[certificate_at..certificate_at + 8].fill(0);
        for (index, (name, raw_at)) in [
            (*b".text\0\0\0", 1024),
            (BURN_SECTION_NAME, BURN_AT),
            (*b".rsrc\0\0\0", BURN_AT + 512),
        ]
        .into_iter()
        .enumerate()
        {
            let at = sections_at + index * SECTION_HEADER_LEN;
            engine[at..at + 8].copy_from_slice(&name);
            put_u32(&mut engine, at + SECTION_RAW_SIZE_AT, 512);
            put_u32(&mut engine, at + SECTION_RAW_OFFSET_AT, raw_at as u32);
        }
        put_u32(&mut engine, BURN_AT, BURN_MAGIC);
        put_u32(&mut engine, BURN_AT + BURN_VERSION_AT, BURN_VERSION);
        put_u32(&mut engine, BURN_AT + BURN_STUB_SIZE_AT, STUB_LEN as u32);
        engine[BURN_AT + BURN_ORIGINAL_CHECKSUM_AT..BURN_AT + BURN_CONTAINER_COUNT_AT].fill(0);
        put_u32(&mut engine, BURN_AT + BURN_CONTAINER_COUNT_AT, 2);
        put_u32(
            &mut engine,
            BURN_AT + BURN_FIRST_CONTAINER_SIZE_AT,
            INTERFACE_LEN as u32,
        );
        engine.extend(noise(INTERFACE_LEN, 77));

        let sign = |file: &mut Vec<u8>, checksum: u32, size: u32, seed: usize| {
            let offset = file.len() as u32;
            put_u32(file, optional_at + OPTIONAL_CHECKSUM_AT, checksum);
            put_u32(file, certificate_at, offset);
            put_u32(file, certificate_at + 4, size);
            file.extend(noise(size as usize, seed));
        };
        let engine_signed = matches!(signed, Signed::EngineThenBundle | Signed::EngineOnly);
        if engine_signed {
            sign(&mut engine, 0x000e_06fb, 5_000, 311);
        }

        // Assembled: the fields the engine's signature covered move to the
        // Burn header, the payload container goes after the engine.
        let mut image = engine.clone();
        if engine_signed {
            let kept: Vec<u8> = image[certificate_at..certificate_at + 8].to_vec();
            put_u32(&mut image, BURN_AT + BURN_ORIGINAL_CHECKSUM_AT, 0x000e_06fb);
            image[BURN_AT + BURN_ORIGINAL_SIGNATURE_OFFSET_AT..BURN_AT + 40].copy_from_slice(&kept);
            put_u32(&mut image, optional_at + OPTIONAL_CHECKSUM_AT, 0);
            image[certificate_at..certificate_at + 8].fill(0);
        }
        image.extend(noise(200_000, 1_009));
        if matches!(signed, Signed::EngineThenBundle | Signed::BundleOnly) {
            sign(&mut image, 0x0194_f40f, 6_008, 509);
        }
        if signed == Signed::BundleOnly {
            // The engine ends with the only signature there is.
            engine = image.clone();
        }
        Bundle {
            image,
            engine,
            optional_at,
            certificate_at,
            sections_at,
            burn_at: BURN_AT,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_bundles::{bundle, put_u32, Signed};
    use super::*;
    use std::io::Cursor;

    fn engine_copy(image: &[u8]) -> Option<EngineCopy> {
        EngineCopy::of_image(&mut Cursor::new(image), image.len() as u64).expect("readable")
    }

    /// The copy `engine` describes of `image`, made `chunk` bytes at a time.
    fn made(engine: &EngineCopy, image: &[u8], chunk: usize) -> Vec<u8> {
        let mut copy = image[..engine.length() as usize].to_vec();
        for (index, part) in copy.chunks_mut(chunk).enumerate() {
            let start = (index * chunk) as u64;
            assert!(engine.is_derived_from(start, part));
            engine.rewrite(start, part);
        }
        copy
    }

    #[test]
    fn the_engine_copy_of_a_bundle_is_the_engine_it_was_assembled_from() {
        for pe32_plus in [false, true] {
            for signed in [
                Signed::EngineThenBundle,
                Signed::EngineOnly,
                Signed::BundleOnly,
                Signed::Never,
            ] {
                let bundle = bundle(pe32_plus, signed);
                let engine = engine_copy(&bundle.image).expect("a bundle");
                assert_eq!(engine.length(), bundle.engine.len() as u64, "{signed:?}");
                for chunk in [1_000, 64 * 1024, bundle.image.len()] {
                    assert!(
                        made(&engine, &bundle.image, chunk) == bundle.engine,
                        "{signed:?}, PE32+ {pe32_plus}, {chunk} bytes at a time"
                    );
                }
                // Nothing but the three places the signature covered changes.
                let expected = usize::from(signed != Signed::BundleOnly && signed != Signed::Never);
                assert_eq!(engine.rewritten.len(), 3 * expected);
                let bytes: usize = engine.rewritten.iter().map(|part| part.bytes.len()).sum();
                assert_eq!(bytes, 24 * expected);
            }
        }
    }

    #[test]
    fn another_image_is_not_the_one_a_copy_was_derived_from() {
        let bundle = bundle(false, Signed::EngineThenBundle);
        let engine = engine_copy(&bundle.image).expect("a bundle");
        assert!(engine.is_derived_from(0, &bundle.image));
        for at in [
            0,
            DOS_PE_OFFSET_AT,
            bundle.certificate_at,
            bundle.sections_at,
            bundle.burn_at,
            bundle.burn_at + BURN_ORIGINAL_SIGNATURE_SIZE_AT,
        ] {
            let mut other = bundle.image.clone();
            other[at] ^= 1;
            assert!(!engine.is_derived_from(0, &other), "byte {at}");
        }
        // Bytes no header was read from say nothing.
        let mut other = bundle.image.clone();
        other[bundle.burn_at + BURN_HEADER_LEN] ^= 1;
        assert!(engine.is_derived_from(0, &other));
    }

    /// Headers a program wrote to mislead, or a damaged file: no engine copy,
    /// and no panic.
    #[test]
    fn a_malformed_image_has_no_engine_copy() {
        let signed = bundle(false, Signed::EngineThenBundle);
        let never = bundle(false, Signed::Never);
        assert!(engine_copy(&signed.image).is_some() && engine_copy(&never.image).is_some());
        let section = signed.sections_at + SECTION_HEADER_LEN;
        let (pe, burn) = (0xf0, signed.burn_at);
        let u16_field = |at: usize, value: u16| (at, value.to_le_bytes().to_vec());
        let u32_field = |at: usize, value: u32| (at, value.to_le_bytes().to_vec());
        type Edit = (usize, Vec<u8>);
        let of_signed: Vec<(&str, Vec<Edit>)> = vec![
            ("no DOS magic", vec![(0, b"ZM".to_vec())]),
            (
                "PE header at the end of the address space",
                vec![u32_field(DOS_PE_OFFSET_AT, u32::MAX)],
            ),
            (
                "PE header cut by the end of the file",
                vec![u32_field(DOS_PE_OFFSET_AT, signed.image.len() as u32 - 10)],
            ),
            ("no PE magic", vec![(pe, b"NE\0\0".to_vec())]),
            (
                "another optional header",
                vec![u16_field(signed.optional_at, 0x107)],
            ),
            (
                "no optional header",
                vec![u16_field(pe + PE_OPTIONAL_HEADER_SIZE_AT, 0)],
            ),
            (
                "an optional header without the certificate entry",
                vec![u16_field(
                    pe + PE_OPTIONAL_HEADER_SIZE_AT,
                    (OPTIONAL_CERTIFICATE_AT_PE32 + 7) as u16,
                )],
            ),
            (
                "sections past the longest optional header",
                vec![u16_field(pe + PE_OPTIONAL_HEADER_SIZE_AT, u16::MAX)],
            ),
            ("no section", vec![u16_field(pe + PE_SECTION_COUNT_AT, 0)]),
            (
                "the Burn section past the count",
                vec![u16_field(pe + PE_SECTION_COUNT_AT, 1)],
            ),
            (
                "more sections than an image can have",
                vec![u16_field(pe + PE_SECTION_COUNT_AT, SECTIONS_MAX as u16 + 1)],
            ),
            (
                "as many sections as the field holds",
                vec![u16_field(pe + PE_SECTION_COUNT_AT, u16::MAX)],
            ),
            ("no Burn section", vec![(section, b".wixburm".to_vec())]),
            (
                "a Burn section too small for its header",
                vec![u32_field(
                    section + SECTION_RAW_SIZE_AT,
                    BURN_HEADER_LEN as u32 - 1,
                )],
            ),
            (
                "the Burn section at the end of the address space",
                vec![u32_field(section + SECTION_RAW_OFFSET_AT, u32::MAX)],
            ),
            (
                "the Burn section cut by the end of the file",
                vec![u32_field(
                    section + SECTION_RAW_OFFSET_AT,
                    signed.image.len() as u32 - BURN_HEADER_LEN as u32 + 1,
                )],
            ),
            ("no Burn magic", vec![u32_field(burn, BURN_MAGIC + 1)]),
            (
                "another Burn version",
                vec![u32_field(burn + BURN_VERSION_AT, 3)],
            ),
            (
                "an engine longer than the bundle",
                vec![u32_field(
                    burn + BURN_ORIGINAL_SIGNATURE_OFFSET_AT,
                    signed.image.len() as u32,
                )],
            ),
            (
                "an engine whose end does not fit 32 bits",
                vec![
                    u32_field(burn + BURN_ORIGINAL_SIGNATURE_OFFSET_AT, u32::MAX),
                    u32_field(burn + BURN_ORIGINAL_SIGNATURE_SIZE_AT, u32::MAX),
                ],
            ),
            (
                "an engine of 21 bytes",
                vec![
                    u32_field(burn + BURN_ORIGINAL_SIGNATURE_OFFSET_AT, 1),
                    u32_field(burn + BURN_ORIGINAL_SIGNATURE_SIZE_AT, 20),
                ],
            ),
            (
                "an engine that ends in its Burn header",
                vec![
                    u32_field(burn + BURN_ORIGINAL_SIGNATURE_OFFSET_AT, 1),
                    u32_field(
                        burn + BURN_ORIGINAL_SIGNATURE_SIZE_AT,
                        (burn + BURN_HEADER_LEN) as u32 - 2,
                    ),
                ],
            ),
        ];
        let of_never: Vec<(&str, Vec<Edit>)> = vec![
            (
                "no container",
                vec![u32_field(burn + BURN_CONTAINER_COUNT_AT, 0)],
            ),
            (
                "a stub and a container that do not fit 32 bits",
                vec![
                    u32_field(burn + BURN_STUB_SIZE_AT, u32::MAX),
                    u32_field(burn + BURN_FIRST_CONTAINER_SIZE_AT, u32::MAX),
                ],
            ),
            (
                "an empty engine",
                vec![
                    u32_field(burn + BURN_STUB_SIZE_AT, 0),
                    u32_field(burn + BURN_FIRST_CONTAINER_SIZE_AT, 0),
                ],
            ),
        ];
        for (image, cases) in [(&signed.image, of_signed), (&never.image, of_never)] {
            for (what, edits) in cases {
                let mut malformed = image.clone();
                for (at, bytes) in edits {
                    malformed[at..at + bytes.len()].copy_from_slice(&bytes);
                }
                assert_eq!(engine_copy(&malformed), None, "{what}");
            }
        }
        // An optional header that ends within its certificate entry, the
        // section table right after it; one byte more covers the entry.
        for (missing, is_bundle) in [(1, false), (0, true)] {
            let mut image = signed.image.clone();
            let optional_len = OPTIONAL_CERTIFICATE_AT_PE32 + 8 - missing;
            image[pe + PE_OPTIONAL_HEADER_SIZE_AT] = optional_len as u8;
            let table = signed.sections_at..signed.sections_at + 3 * SECTION_HEADER_LEN;
            image.copy_within(table, signed.optional_at + optional_len);
            assert_eq!(
                engine_copy(&image).is_some(),
                is_bundle,
                "{missing} missing"
            );
        }
        // The shortest engine that holds its headers is one.
        let mut shortest = signed.image.clone();
        put_u32(&mut shortest, burn + BURN_ORIGINAL_SIGNATURE_OFFSET_AT, 1);
        put_u32(
            &mut shortest,
            burn + BURN_ORIGINAL_SIGNATURE_SIZE_AT,
            (burn + BURN_HEADER_LEN) as u32 - 1,
        );
        assert_eq!(
            engine_copy(&shortest).map(|engine| engine.length()),
            Some((burn + BURN_HEADER_LEN) as u64)
        );
    }

    /// Cut anywhere, or with any one byte of its headers changed: an engine
    /// copy within the file or none, never a panic.
    #[test]
    fn a_damaged_image_is_read_without_a_panic() {
        for signed in [Signed::EngineThenBundle, Signed::Never] {
            let bundle = bundle(true, signed);
            let headers =
                (0..1_200).chain(bundle.burn_at - 8..bundle.burn_at + BURN_HEADER_LEN + 8);
            for at in headers {
                assert_eq!(engine_copy(&bundle.image[..at]), None, "cut at {at}");
                for value in [0x00, 0x01, 0x7f, 0x80, 0xff] {
                    let mut damaged = bundle.image.clone();
                    damaged[at] = value;
                    if let Some(engine) = engine_copy(&damaged) {
                        assert!(engine.length() <= damaged.len() as u64);
                        made(&engine, &damaged, 64 * 1024);
                    }
                }
            }
            // Cut within the engine: the headers are whole, the copy is not.
            let engine_len = bundle.engine.len();
            assert_eq!(engine_copy(&bundle.image[..engine_len - 1]), None);
            assert!(engine_copy(&bundle.image[..engine_len]).is_some());
        }
    }

    /// An image counting what is read of it, and failing past `fails_at`.
    struct Counted {
        image: Cursor<Vec<u8>>,
        read: usize,
        fails_at: usize,
    }

    impl Read for Counted {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.read >= self.fails_at {
                return Err(io::Error::other("the disk is gone"));
            }
            let n = self.image.read(buffer)?;
            self.read += n;
            Ok(n)
        }
    }

    impl Seek for Counted {
        fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
            self.image.seek(to)
        }
    }

    #[test]
    fn the_headers_alone_are_read_and_an_unreadable_image_is_an_error() {
        // The most sections an image can have, none of them Burn's.
        let mut image = bundle(false, Signed::Never).image;
        image[0xf0 + PE_SECTION_COUNT_AT..0xf0 + PE_SECTION_COUNT_AT + 2]
            .copy_from_slice(&(SECTIONS_MAX as u16).to_le_bytes());
        let sections_at = 0xf0 + PE_FILE_HEADER_LEN + 224;
        image[sections_at..sections_at + SECTIONS_MAX * SECTION_HEADER_LEN].fill(0);
        let len = image.len() as u64;
        let mut counted = Counted {
            image: Cursor::new(image),
            read: 0,
            fails_at: usize::MAX,
        };
        assert_eq!(
            EngineCopy::of_image(&mut counted, len).expect("readable"),
            None
        );
        assert_eq!(
            counted.read,
            DOS_HEADER_LEN
                + PE_FILE_HEADER_LEN
                + OPTIONAL_HEADER_READ_LEN
                + SECTIONS_MAX * SECTION_HEADER_LEN
        );

        let bundle = bundle(false, Signed::EngineThenBundle);
        for fails_at in [0, 1, DOS_HEADER_LEN, DOS_HEADER_LEN + PE_FILE_HEADER_LEN] {
            let mut failing = Counted {
                image: Cursor::new(bundle.image.clone()),
                read: 0,
                fails_at,
            };
            let read = EngineCopy::of_image(&mut failing, bundle.image.len() as u64);
            assert!(read.is_err(), "after {fails_at} bytes: {read:?}");
        }
        // Shorter than its reported length: an error, not a panic.
        let short = &bundle.image[..100];
        assert!(EngineCopy::of_image(&mut Cursor::new(short), 1 << 20).is_err());
    }
}
