//! The boot protocol version an init carries as an ELF note, so the host
//! can read it from the file without running it.

use crate::BOOT_PROTOCOL_VERSION;

/// The note's owner, NUL-terminated and padded to four bytes as ELF notes
/// are.
const OWNER: [u8; 12] = *b"arsonist\0\0\0\0";
const OWNER_LEN: u32 = 9;
/// The type of the note that names the boot protocol version.
pub const NT_BOOT_PROTOCOL: u32 = 1;
const PT_NOTE: u32 = 4;

/// An ELF note naming [`BOOT_PROTOCOL_VERSION`]. The init keeps one in an
/// allocated `.note` section, which linkers place in a `PT_NOTE` segment:
///
/// ```ignore
/// #[used]
/// #[unsafe(link_section = ".note.arsonist.boot")]
/// static BOOT_NOTE: BootNote = BootNote::CURRENT;
/// ```
// [spec:ars:req:runtime.boot.static-init+1]
#[repr(C, align(4))]
pub struct BootNote {
    namesz: u32,
    descsz: u32,
    kind: u32,
    owner: [u8; 12],
    version: u32,
}

impl BootNote {
    pub const CURRENT: BootNote = BootNote {
        namesz: OWNER_LEN,
        descsz: 4,
        kind: NT_BOOT_PROTOCOL,
        owner: OWNER,
        version: BOOT_PROTOCOL_VERSION,
    };

    /// The version as the file holds it. The read goes through memory, so
    /// the note is part of the program and no linker drops it.
    pub fn version(&'static self) -> u32 {
        std::hint::black_box(self).version
    }
}

/// The boot protocol version a 64-bit little-endian ELF file's
/// [`BootNote`] names, or None when it has none.
// [spec:ars:req:runtime.boot.static-init+1]
pub fn boot_protocol_of(elf: &[u8]) -> Option<u32> {
    if elf.get(..6)? != b"\x7fELF\x02\x01" {
        return None;
    }
    let phoff = usize::try_from(u64_at(elf, 0x20)?).ok()?;
    let phentsize = usize::from(u16_at(elf, 0x36)?);
    let phnum = usize::from(u16_at(elf, 0x38)?);
    (0..phnum).find_map(|i| {
        let header = phoff.checked_add(i.checked_mul(phentsize)?)?;
        if u32_at(elf, header)? != PT_NOTE {
            return None;
        }
        let offset = usize::try_from(u64_at(elf, header + 8)?).ok()?;
        let size = usize::try_from(u64_at(elf, header + 32)?).ok()?;
        let notes = elf.get(offset..offset.checked_add(size)?)?;
        find_note(notes, 4).or_else(|| find_note(notes, 8))
    })
}

/// Walk one `PT_NOTE` segment's notes, each padded to `align`. Segments
/// do not say which padding their notes use (`p_align` is the segment's),
/// so the caller tries four bytes, ours, then eight.
fn find_note(mut notes: &[u8], align: usize) -> Option<u32> {
    let pad = |n: usize| n.checked_add(align - 1).map(|n| n & !(align - 1));
    while notes.len() >= 12 {
        let namesz = usize::try_from(u32_at(notes, 0)?).ok()?;
        let descsz = usize::try_from(u32_at(notes, 4)?).ok()?;
        let desc = 12usize.checked_add(pad(namesz)?)?;
        let ours = namesz == OWNER_LEN as usize
            && notes.get(12..12 + namesz)? == &OWNER[..namesz]
            && u32_at(notes, 8)? == NT_BOOT_PROTOCOL
            && descsz == 4;
        if ours {
            return u32_at(notes, desc);
        }
        notes = notes.get(desc.checked_add(pad(descsz)?)?..)?;
    }
    None
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal ELF64 executable whose one program header is a `PT_NOTE`
    /// segment holding `notes`, each padded to `align`.
    fn elf_with_notes(notes: &[u8], align: u64) -> Vec<u8> {
        let mut elf = vec![0u8; 64 + 56];
        elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
        elf[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        elf[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        elf[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes());
        elf[64..68].copy_from_slice(&PT_NOTE.to_le_bytes());
        elf[72..80].copy_from_slice(&120u64.to_le_bytes());
        elf[96..104].copy_from_slice(&(notes.len() as u64).to_le_bytes());
        elf[112..120].copy_from_slice(&align.to_le_bytes());
        elf.extend_from_slice(notes);
        elf
    }

    fn note_bytes(note: &BootNote) -> Vec<u8> {
        let mut bytes = Vec::new();
        for word in [note.namesz, note.descsz, note.kind] {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        bytes.extend_from_slice(&note.owner);
        bytes.extend_from_slice(&note.version.to_le_bytes());
        bytes
    }

    fn gnu_property_note() -> Vec<u8> {
        let mut note = Vec::new();
        for word in [4u32, 16, 5] {
            note.extend_from_slice(&word.to_le_bytes());
        }
        note.extend_from_slice(b"GNU\0\0\0\0\0");
        note.extend_from_slice(&[0xaa; 16]);
        note
    }

    // [spec:ars:req:runtime.boot.static-init+1/test]
    #[test]
    fn the_current_note_names_this_version() {
        static NOTE: BootNote = BootNote::CURRENT;
        assert_eq!(size_of::<BootNote>(), 28);
        assert_eq!(NOTE.version(), BOOT_PROTOCOL_VERSION);
        let elf = elf_with_notes(&note_bytes(&NOTE), 4);
        assert_eq!(boot_protocol_of(&elf), Some(BOOT_PROTOCOL_VERSION));
    }

    // [spec:ars:req:runtime.boot.static-init+1/test]
    #[test]
    fn other_notes_are_skipped() {
        let other = BootNote {
            version: 7,
            ..BootNote::CURRENT
        };
        let mut notes = Vec::new();
        for word in [4u32, 20, 3] {
            notes.extend_from_slice(&word.to_le_bytes());
        }
        notes.extend_from_slice(b"GNU\0");
        notes.extend_from_slice(&[0xbb; 20]);
        notes.extend(note_bytes(&other));
        assert_eq!(boot_protocol_of(&elf_with_notes(&notes, 4)), Some(7));

        let mut wrong_type = note_bytes(&BootNote::CURRENT);
        wrong_type[8] = 2;
        assert_eq!(boot_protocol_of(&elf_with_notes(&wrong_type, 4)), None);
    }

    // [spec:ars:req:runtime.boot.static-init+1/test]
    #[test]
    fn files_without_the_note_name_no_version() {
        assert_eq!(
            boot_protocol_of(&elf_with_notes(&gnu_property_note(), 8)),
            None
        );
        assert_eq!(boot_protocol_of(&elf_with_notes(&[], 4)), None);
        assert_eq!(boot_protocol_of(b"#!/bin/sh\n"), None);
        let mut truncated = elf_with_notes(&note_bytes(&BootNote::CURRENT), 4);
        truncated.truncate(truncated.len() - 2);
        assert_eq!(boot_protocol_of(&truncated), None);
    }
}
