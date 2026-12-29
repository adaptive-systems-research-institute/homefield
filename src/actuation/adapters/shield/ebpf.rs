//! Pure-Rust ELF64, BTF, and CO-RE relocation engine for embedded eBPF shields.
//!
//! Keeps shield loading self-contained without C build dependencies. Supports
//! `lsm/<hook>` and `fmod_ret/<func>` programs with CO-RE field byte-offset
//! relocations against a target kernel BTF (`/sys/kernel/btf/vmlinux`).

use std::io;

pub const BPF_PROG_TYPE_TRACING: u32 = 26;
pub const BPF_PROG_TYPE_LSM: u32 = 29;
pub const BPF_MODIFY_RETURN: u32 = 26;
pub const BPF_LSM_MAC: u32 = 27;

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EM_BPF: u16 = 247;
const SHT_SYMTAB: u32 = 2;
const STT_FUNC: u8 = 2;

const BTF_MAGIC: u16 = 0xeb9f;
const BTF_KIND_INT: u32 = 1;
const BTF_KIND_PTR: u32 = 2;
const BTF_KIND_ARRAY: u32 = 3;
const BTF_KIND_STRUCT: u32 = 4;
const BTF_KIND_UNION: u32 = 5;
const BTF_KIND_ENUM: u32 = 6;
const BTF_KIND_FWD: u32 = 7;
const BTF_KIND_TYPEDEF: u32 = 8;
const BTF_KIND_VOLATILE: u32 = 9;
const BTF_KIND_CONST: u32 = 10;
const BTF_KIND_RESTRICT: u32 = 11;
const BTF_KIND_FUNC: u32 = 12;
const BTF_KIND_FUNC_PROTO: u32 = 13;
const BTF_KIND_VAR: u32 = 14;
const BTF_KIND_DATASEC: u32 = 15;
const BTF_KIND_FLOAT: u32 = 16;
const BTF_KIND_DECL_TAG: u32 = 17;
const BTF_KIND_TYPE_TAG: u32 = 18;
const BTF_KIND_ENUM64: u32 = 19;

const BPF_CORE_FIELD_BYTE_OFFSET: u32 = 0;

/// One parsed shield program from an ELF object, ready for CO-RE relocation.
#[derive(Clone, Debug)]
pub struct ShieldObject {
    pub section: String,
    pub prog_name: String,
    pub prog_type: u32,
    pub expected_attach_type: u32,
    pub attach_func: String,
    pub license: String,
    pub insns: Vec<[u8; 8]>,
    local_btf: Option<Btf>,
    core_relos: Vec<CoreRelo>,
}

/// Relocated eBPF program ready for `BPF_PROG_LOAD`.
#[derive(Clone, Debug)]
pub struct PreparedProgram {
    pub prog_name: String,
    pub prog_type: u32,
    pub expected_attach_type: u32,
    pub attach_btf_id: u32,
    pub license: String,
    pub insns: Vec<[u8; 8]>,
}

#[derive(Clone, Debug)]
struct CoreRelo {
    insn_off: u32,
    type_id: u32,
    access_str: String,
    kind: u32,
}

#[derive(Clone, Debug)]
pub struct Btf {
    /// 1-based index; index 0 is unused (`void`).
    types: Vec<BtfType>,
    strings: Vec<u8>,
}

#[derive(Clone, Debug)]
struct BtfType {
    name_off: u32,
    kind: u32,
    size_or_type: u32,
    members: Vec<BtfMember>,
}

#[derive(Clone, Debug)]
struct BtfMember {
    name_off: u32,
    type_id: u32,
    bit_offset: u32,
}

impl ShieldObject {
    /// Parse an ELF64 little-endian BPF object containing one `lsm/` or
    /// `fmod_ret/` shield program.
    pub fn parse(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < 64 || &bytes[0..4] != ELF_MAGIC {
            return Err(invalid("shield object is not an ELF file"));
        }
        if bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB {
            return Err(invalid("shield object must be 64-bit little-endian ELF"));
        }
        if read_u16(bytes, 18)? != EM_BPF {
            return Err(invalid("shield object is not a BPF ELF"));
        }
        let shoff = read_u64(bytes, 40)? as usize;
        let shentsize = read_u16(bytes, 58)? as usize;
        let shnum = read_u16(bytes, 60)? as usize;
        let shstrndx = read_u16(bytes, 62)? as usize;
        if shentsize < 64 || shstrndx >= shnum {
            return Err(invalid("shield ELF has invalid section headers"));
        }
        let shstr_hdr = section_header(bytes, shoff, shentsize, shstrndx)?;
        let shstrtab = slice(bytes, shstr_hdr.offset, shstr_hdr.size)?;

        let mut license = None;
        let mut btf_bytes = None;
        let mut btf_ext_bytes = None;
        let mut prog_sec: Option<(usize, String, &[u8])> = None;
        let mut symtab_hdr = None;
        let mut strtab_bytes = None;

        for idx in 0..shnum {
            let hdr = section_header(bytes, shoff, shentsize, idx)?;
            let name = c_str(shstrtab, hdr.name_off as usize)?;
            let data = if hdr.sh_type == 8 {
                &[][..]
            } else {
                slice(bytes, hdr.offset, hdr.size)?
            };
            if name == "license" {
                license = Some(c_str(data, 0)?.to_owned());
            } else if name == ".BTF" {
                btf_bytes = Some(data);
            } else if name == ".BTF.ext" {
                btf_ext_bytes = Some(data);
            } else if hdr.sh_type == SHT_SYMTAB {
                symtab_hdr = Some(hdr);
            } else if name == ".strtab" {
                strtab_bytes = Some(data);
            } else if name.starts_with("lsm/") || name.starts_with("fmod_ret/") {
                if prog_sec.is_some() {
                    return Err(invalid("shield object contains multiple BPF programs"));
                }
                prog_sec = Some((idx, name.to_owned(), data));
            }
        }

        let (sec_idx, section, prog_bytes) =
            prog_sec.ok_or_else(|| invalid("shield object has no lsm/ or fmod_ret/ section"))?;
        if prog_bytes.is_empty() || !prog_bytes.len().is_multiple_of(8) {
            return Err(invalid("shield program section has invalid size"));
        }
        let insns: Vec<[u8; 8]> = prog_bytes.as_chunks::<8>().0.to_vec();
        let license = license.ok_or_else(|| invalid("shield object has no license section"))?;

        let (prog_type, expected_attach_type, attach_func) =
            if let Some(hook) = section.strip_prefix("lsm/") {
                if hook.is_empty() {
                    return Err(invalid("empty lsm hook name"));
                }
                (BPF_PROG_TYPE_LSM, BPF_LSM_MAC, format!("bpf_lsm_{hook}"))
            } else if let Some(func) = section.strip_prefix("fmod_ret/") {
                if func.is_empty() {
                    return Err(invalid("empty fmod_ret target function name"));
                }
                (BPF_PROG_TYPE_TRACING, BPF_MODIFY_RETURN, func.to_owned())
            } else {
                return Err(invalid("unsupported BPF section"));
            };

        let prog_name = find_prog_symbol(bytes, symtab_hdr, strtab_bytes, sec_idx)
            .unwrap_or_else(|| attach_func.clone());

        let local_btf = btf_bytes.map(Btf::parse).transpose()?;
        let core_relos = match (btf_ext_bytes, &local_btf) {
            (Some(ext), Some(btf)) => parse_btf_ext_core_relos(ext, btf, &section)?,
            _ => Vec::new(),
        };

        Ok(Self {
            section,
            prog_name,
            prog_type,
            expected_attach_type,
            attach_func,
            license,
            insns,
            local_btf,
            core_relos,
        })
    }

    /// Resolve the attach target BTF ID and apply all CO-RE relocations
    /// against the target kernel's BTF.
    pub fn prepare(&self, target_btf: &Btf) -> io::Result<PreparedProgram> {
        let attach_btf_id = target_btf.find_func(&self.attach_func).ok_or_else(|| {
            invalid(format!(
                "kernel BTF does not expose hook {}",
                self.attach_func
            ))
        })?;
        let mut insns = self.insns.clone();
        if !self.core_relos.is_empty() {
            let local_btf = self
                .local_btf
                .as_ref()
                .ok_or_else(|| invalid("CO-RE relocations present without local .BTF"))?;
            for relo in &self.core_relos {
                apply_core_relo(relo, local_btf, target_btf, &mut insns)?;
            }
        }
        Ok(PreparedProgram {
            prog_name: self.prog_name.clone(),
            prog_type: self.prog_type,
            expected_attach_type: self.expected_attach_type,
            attach_btf_id,
            license: self.license.clone(),
            insns,
        })
    }
}

impl Btf {
    /// Parse a binary BTF blob (either `.BTF` from an ELF or `/sys/kernel/btf/vmlinux`).
    pub fn parse(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < 24 || read_u16(bytes, 0)? != BTF_MAGIC {
            return Err(invalid("invalid BTF header"));
        }
        let version = bytes[2];
        if version != 1 {
            return Err(invalid(format!("unsupported BTF version {version}")));
        }
        let hdr_len = read_u32(bytes, 4)? as usize;
        let type_off = read_u32(bytes, 8)? as usize;
        let type_len = read_u32(bytes, 12)? as usize;
        let str_off = read_u32(bytes, 16)? as usize;
        let str_len = read_u32(bytes, 20)? as usize;
        if hdr_len < 24 {
            return Err(invalid("truncated BTF header"));
        }
        let type_start = hdr_len
            .checked_add(type_off)
            .ok_or_else(|| invalid("BTF type offset overflow"))?;
        let str_start = hdr_len
            .checked_add(str_off)
            .ok_or_else(|| invalid("BTF string offset overflow"))?;
        let type_bytes = slice(bytes, type_start, type_len)?;
        let str_bytes = slice(bytes, str_start, str_len)?;

        // Type ID 0 is void.
        let mut types = vec![BtfType {
            name_off: 0,
            kind: 0,
            size_or_type: 0,
            members: Vec::new(),
        }];
        let mut pos = 0usize;
        while pos < type_bytes.len() {
            let name_off = read_u32(type_bytes, pos)?;
            let info = read_u32(type_bytes, pos + 4)?;
            let size_or_type = read_u32(type_bytes, pos + 8)?;
            pos += 12;
            let vlen = (info & 0xffff) as usize;
            let kind = (info >> 24) & 0x1f;
            let kflag = (info >> 31) != 0;

            let mut members = Vec::new();
            match kind {
                BTF_KIND_INT | BTF_KIND_VAR | BTF_KIND_DECL_TAG => pos += 4,
                BTF_KIND_ARRAY => pos += 12,
                BTF_KIND_STRUCT | BTF_KIND_UNION => {
                    members.reserve(vlen);
                    for _ in 0..vlen {
                        let m_name = read_u32(type_bytes, pos)?;
                        let m_type = read_u32(type_bytes, pos + 4)?;
                        let raw_off = read_u32(type_bytes, pos + 8)?;
                        let bit_offset = if kflag {
                            raw_off & 0x00ff_ffff
                        } else {
                            raw_off
                        };
                        members.push(BtfMember {
                            name_off: m_name,
                            type_id: m_type,
                            bit_offset,
                        });
                        pos += 12;
                    }
                }
                BTF_KIND_ENUM | BTF_KIND_FUNC_PROTO => pos += vlen * 8,
                BTF_KIND_DATASEC | BTF_KIND_ENUM64 => pos += vlen * 12,
                BTF_KIND_PTR | BTF_KIND_FWD | BTF_KIND_TYPEDEF | BTF_KIND_VOLATILE
                | BTF_KIND_CONST | BTF_KIND_RESTRICT | BTF_KIND_FUNC | BTF_KIND_FLOAT
                | BTF_KIND_TYPE_TAG => {}
                other => {
                    return Err(invalid(format!("unsupported BTF kind {other}")));
                }
            }
            if pos > type_bytes.len() {
                return Err(invalid("truncated BTF type record"));
            }
            types.push(BtfType {
                name_off,
                kind,
                size_or_type,
                members,
            });
        }
        Ok(Self {
            types,
            strings: str_bytes.to_vec(),
        })
    }

    fn string(&self, offset: u32) -> io::Result<&str> {
        c_str(&self.strings, offset as usize)
    }

    fn get(&self, id: u32) -> io::Result<&BtfType> {
        self.types
            .get(id as usize)
            .filter(|_| id != 0)
            .ok_or_else(|| invalid(format!("unknown BTF type id {id}")))
    }

    fn skip_mods_and_typedefs(&self, mut id: u32) -> io::Result<u32> {
        for _ in 0..32 {
            let ty = self.get(id)?;
            if matches!(
                ty.kind,
                BTF_KIND_TYPEDEF
                    | BTF_KIND_VOLATILE
                    | BTF_KIND_CONST
                    | BTF_KIND_RESTRICT
                    | BTF_KIND_TYPE_TAG
            ) {
                id = ty.size_or_type;
            } else {
                return Ok(id);
            }
        }
        Err(invalid("cyclic BTF typedef or modifier chain"))
    }

    /// Look up a `BTF_KIND_FUNC` type ID by exact function name.
    pub fn find_func(&self, name: &str) -> Option<u32> {
        self.types
            .iter()
            .enumerate()
            .skip(1)
            .find(|(_, ty)| ty.kind == BTF_KIND_FUNC && self.string(ty.name_off).ok() == Some(name))
            .map(|(id, _)| id as u32)
    }

    fn find_composite(&self, kind: u32, name: &str) -> Option<u32> {
        self.types
            .iter()
            .enumerate()
            .skip(1)
            .find(|(_, ty)| ty.kind == kind && self.string(ty.name_off).ok() == Some(name))
            .map(|(id, _)| id as u32)
    }

    /// Find `field_name` inside `composite_id`, descending into anonymous
    /// structs/unions, returning `(byte_offset, member_type_id)`.
    fn find_member(&self, composite_id: u32, field_name: &str) -> io::Result<Option<(u32, u32)>> {
        self.find_member_depth(composite_id, field_name, 0)
    }

    fn find_member_depth(
        &self,
        composite_id: u32,
        field_name: &str,
        depth: usize,
    ) -> io::Result<Option<(u32, u32)>> {
        if depth > 16 {
            return Err(invalid("BTF composite nesting too deep"));
        }
        let composite_id = self.skip_mods_and_typedefs(composite_id)?;
        let ty = self.get(composite_id)?;
        if !matches!(ty.kind, BTF_KIND_STRUCT | BTF_KIND_UNION) {
            return Ok(None);
        }
        for member in &ty.members {
            let name = self.string(member.name_off)?;
            if !member.bit_offset.is_multiple_of(8) {
                continue;
            }
            let byte_off = member.bit_offset / 8;
            if name == field_name {
                return Ok(Some((byte_off, member.type_id)));
            }
            if name.is_empty()
                && let Some((nested_off, nested_ty)) =
                    self.find_member_depth(member.type_id, field_name, depth + 1)?
            {
                return Ok(Some((byte_off + nested_off, nested_ty)));
            }
        }
        Ok(None)
    }
}

fn parse_btf_ext_core_relos(
    ext: &[u8],
    local_btf: &Btf,
    target_section: &str,
) -> io::Result<Vec<CoreRelo>> {
    if ext.len() < 24 || read_u16(ext, 0)? != BTF_MAGIC {
        return Err(invalid("invalid .BTF.ext header"));
    }
    let hdr_len = read_u32(ext, 4)? as usize;
    if hdr_len < 32 || ext.len() < hdr_len {
        return Ok(Vec::new());
    }
    let relo_off = read_u32(ext, 24)? as usize;
    let relo_len = read_u32(ext, 28)? as usize;
    if relo_len == 0 {
        return Ok(Vec::new());
    }
    let start = hdr_len
        .checked_add(relo_off)
        .ok_or_else(|| invalid(".BTF.ext core_relo offset overflow"))?;
    let body = slice(ext, start, relo_len)?;
    if body.len() < 4 {
        return Err(invalid("truncated .BTF.ext core_relo section"));
    }
    let rec_size = read_u32(body, 0)? as usize;
    if rec_size < 16 {
        return Err(invalid("invalid .BTF.ext core_relo record size"));
    }
    let mut pos = 4usize;
    let mut relos = Vec::new();
    while pos < body.len() {
        let sec_name_off = read_u32(body, pos)?;
        let num_info = read_u32(body, pos + 4)? as usize;
        pos += 8;
        let sec_name = local_btf.string(sec_name_off)?;
        for _ in 0..num_info {
            let rec = slice(body, pos, rec_size)?;
            pos += rec_size;
            if sec_name != target_section {
                continue;
            }
            let insn_off = read_u32(rec, 0)?;
            let type_id = read_u32(rec, 4)?;
            let access_str_off = read_u32(rec, 8)?;
            let kind = read_u32(rec, 12)?;
            let access_str = local_btf.string(access_str_off)?.to_owned();
            relos.push(CoreRelo {
                insn_off,
                type_id,
                access_str,
                kind,
            });
        }
    }
    Ok(relos)
}

fn apply_core_relo(
    relo: &CoreRelo,
    local_btf: &Btf,
    target_btf: &Btf,
    insns: &mut [[u8; 8]],
) -> io::Result<()> {
    if relo.kind != BPF_CORE_FIELD_BYTE_OFFSET {
        return Err(invalid(format!(
            "unsupported CO-RE relocation kind {}",
            relo.kind
        )));
    }
    if !relo.insn_off.is_multiple_of(8) {
        return Err(invalid("unaligned CO-RE instruction offset"));
    }
    let insn_idx = (relo.insn_off / 8) as usize;
    let insn = insns
        .get_mut(insn_idx)
        .ok_or_else(|| invalid("CO-RE instruction offset out of bounds"))?;

    let indices: Vec<usize> = relo
        .access_str
        .split(':')
        .map(|part| {
            part.parse::<usize>()
                .map_err(|_| invalid("invalid CO-RE access string"))
        })
        .collect::<io::Result<_>>()?;
    if indices.len() < 2 || indices[0] != 0 {
        return Err(invalid(format!(
            "unsupported CO-RE access path {}",
            relo.access_str
        )));
    }

    // Walk local BTF to collect the root composite name and field chain.
    let local_root_id = local_btf.skip_mods_and_typedefs(relo.type_id)?;
    let local_root = local_btf.get(local_root_id)?;
    if !matches!(local_root.kind, BTF_KIND_STRUCT | BTF_KIND_UNION) {
        return Err(invalid("CO-RE root type is not a struct or union"));
    }
    let root_kind = local_root.kind;
    let root_name = local_btf.string(local_root.name_off)?;
    let mut fields = Vec::new();
    let mut cur_id = local_root_id;
    for &member_idx in &indices[1..] {
        let cur = local_btf.get(local_btf.skip_mods_and_typedefs(cur_id)?)?;
        let member = cur
            .members
            .get(member_idx)
            .ok_or_else(|| invalid("CO-RE member index out of bounds"))?;
        let field_name = local_btf.string(member.name_off)?;
        if !field_name.is_empty() {
            fields.push(field_name);
        }
        cur_id = member.type_id;
    }
    if fields.is_empty() {
        return Err(invalid("CO-RE access path contains no named field"));
    }

    // Resolve the field chain in the target kernel BTF.
    let mut target_id = target_btf
        .find_composite(root_kind, root_name)
        .ok_or_else(|| invalid(format!("kernel BTF lacks type {root_name}")))?;
    let mut total_offset = 0u32;
    for field in fields {
        let (off, next_id) = target_btf
            .find_member(target_id, field)?
            .ok_or_else(|| invalid(format!("kernel BTF lacks field {root_name}::{field}")))?;
        total_offset = total_offset
            .checked_add(off)
            .ok_or_else(|| invalid("CO-RE offset overflow"))?;
        target_id = next_id;
    }

    // Patch the instruction offset or immediate depending on BPF class.
    let class = insn[0] & 0x07;
    match class {
        0x01..=0x03 => {
            // BPF_LDX / BPF_ST / BPF_STX: patch signed 16-bit `off` field.
            let off = i16::try_from(total_offset)
                .map_err(|_| invalid("CO-RE byte offset exceeds i16"))?;
            insn[2..4].copy_from_slice(&off.to_le_bytes());
        }
        0x04 | 0x07 => {
            // BPF_ALU / BPF_ALU64: patch signed 32-bit `imm` field.
            let imm = i32::try_from(total_offset)
                .map_err(|_| invalid("CO-RE byte offset exceeds i32"))?;
            insn[4..8].copy_from_slice(&imm.to_le_bytes());
        }
        other => {
            return Err(invalid(format!(
                "unsupported BPF instruction class {other:#x} for CO-RE relocation"
            )));
        }
    }
    Ok(())
}

struct SectionHeader {
    name_off: u32,
    sh_type: u32,
    offset: usize,
    size: usize,
}

fn section_header(
    bytes: &[u8],
    shoff: usize,
    shentsize: usize,
    idx: usize,
) -> io::Result<SectionHeader> {
    let base = shoff
        .checked_add(
            idx.checked_mul(shentsize)
                .ok_or_else(|| invalid("ELF section offset overflow"))?,
        )
        .ok_or_else(|| invalid("ELF section offset overflow"))?;
    let hdr = slice(bytes, base, 64)?;
    Ok(SectionHeader {
        name_off: read_u32(hdr, 0)?,
        sh_type: read_u32(hdr, 4)?,
        offset: read_u64(hdr, 24)? as usize,
        size: read_u64(hdr, 32)? as usize,
    })
}

fn find_prog_symbol(
    bytes: &[u8],
    symtab_hdr: Option<SectionHeader>,
    strtab: Option<&[u8]>,
    sec_idx: usize,
) -> Option<String> {
    let symtab_hdr = symtab_hdr?;
    let strtab = strtab?;
    let symtab = slice(bytes, symtab_hdr.offset, symtab_hdr.size).ok()?;
    for entry in symtab.as_chunks::<24>().0 {
        let st_name = read_u32(entry, 0).ok()? as usize;
        let st_info = entry[4];
        let st_shndx = read_u16(entry, 6).ok()? as usize;
        if st_shndx == sec_idx && (st_info & 0x0f) == STT_FUNC {
            let name = c_str(strtab, st_name).ok()?;
            if !name.is_empty() {
                return Some(name.to_owned());
            }
        }
    }
    None
}

fn slice(bytes: &[u8], offset: usize, len: usize) -> io::Result<&[u8]> {
    let end = offset
        .checked_add(len)
        .ok_or_else(|| invalid("slice length overflow"))?;
    bytes
        .get(offset..end)
        .ok_or_else(|| invalid("unexpected end of binary section"))
}

fn c_str(bytes: &[u8], offset: usize) -> io::Result<&str> {
    let tail = bytes
        .get(offset..)
        .ok_or_else(|| invalid("string offset out of bounds"))?;
    let nul = tail
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| invalid("unterminated string"))?;
    std::str::from_utf8(&tail[..nul]).map_err(|_| invalid("non-UTF-8 string in binary"))
}

fn read_u16(bytes: &[u8], offset: usize) -> io::Result<u16> {
    Ok(u16::from_le_bytes(
        slice(bytes, offset, 2)?.try_into().expect("2-byte slice"),
    ))
}

fn read_u32(bytes: &[u8], offset: usize) -> io::Result<u32> {
    Ok(u32::from_le_bytes(
        slice(bytes, offset, 4)?.try_into().expect("4-byte slice"),
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> io::Result<u64> {
    Ok(u64::from_le_bytes(
        slice(bytes, offset, 8)?.try_into().expect("8-byte slice"),
    ))
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actuation::adapters::shield::{Attachment, CATALOG};

    struct BtfBuilder {
        types: Vec<u8>,
        strings: Vec<u8>,
        next_id: u32,
    }

    impl BtfBuilder {
        fn new() -> Self {
            Self {
                types: Vec::new(),
                strings: vec![0],
                next_id: 1,
            }
        }

        fn add_str(&mut self, text: &str) -> u32 {
            if text.is_empty() {
                return 0;
            }
            let off = self.strings.len() as u32;
            self.strings.extend_from_slice(text.as_bytes());
            self.strings.push(0);
            off
        }

        fn push_hdr(&mut self, name: &str, kind: u32, vlen: u16, size_or_type: u32) -> u32 {
            let name_off = self.add_str(name);
            let info = (kind << 24) | u32::from(vlen);
            self.types.extend_from_slice(&name_off.to_le_bytes());
            self.types.extend_from_slice(&info.to_le_bytes());
            self.types.extend_from_slice(&size_or_type.to_le_bytes());
            let id = self.next_id;
            self.next_id += 1;
            id
        }

        fn add_int(&mut self, name: &str, size: u32) -> u32 {
            let id = self.push_hdr(name, BTF_KIND_INT, 0, size);
            self.types.extend_from_slice(&(size * 8).to_le_bytes());
            id
        }

        fn add_ptr(&mut self, target: u32) -> u32 {
            self.push_hdr("", BTF_KIND_PTR, 0, target)
        }

        fn add_struct(&mut self, name: &str, size: u32, members: &[(&str, u32, u32)]) -> u32 {
            let id = self.push_hdr(name, BTF_KIND_STRUCT, members.len() as u16, size);
            for &(m_name, m_type, byte_off) in members {
                let name_off = self.add_str(m_name);
                self.types.extend_from_slice(&name_off.to_le_bytes());
                self.types.extend_from_slice(&m_type.to_le_bytes());
                self.types.extend_from_slice(&(byte_off * 8).to_le_bytes());
            }
            id
        }

        fn add_union(&mut self, name: &str, size: u32, members: &[(&str, u32, u32)]) -> u32 {
            let id = self.push_hdr(name, BTF_KIND_UNION, members.len() as u16, size);
            for &(m_name, m_type, byte_off) in members {
                let name_off = self.add_str(m_name);
                self.types.extend_from_slice(&name_off.to_le_bytes());
                self.types.extend_from_slice(&m_type.to_le_bytes());
                self.types.extend_from_slice(&(byte_off * 8).to_le_bytes());
            }
            id
        }

        fn add_func(&mut self, name: &str) -> u32 {
            let proto = self.push_hdr("", BTF_KIND_FUNC_PROTO, 0, 0);
            self.push_hdr(name, BTF_KIND_FUNC, 0, proto)
        }

        fn build(self) -> Btf {
            let mut out = Vec::new();
            out.extend_from_slice(&BTF_MAGIC.to_le_bytes());
            out.push(1);
            out.push(0);
            out.extend_from_slice(&24u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(self.types.len() as u32).to_le_bytes());
            out.extend_from_slice(&(self.types.len() as u32).to_le_bytes());
            out.extend_from_slice(&(self.strings.len() as u32).to_le_bytes());
            out.extend_from_slice(&self.types);
            out.extend_from_slice(&self.strings);
            Btf::parse(&out).expect("synthetic BTF parses")
        }
    }

    fn synthetic_kernel_btf() -> Btf {
        let mut b = BtfBuilder::new();
        let u16_ty = b.add_int("unsigned short", 2);
        let u32_ty = b.add_int("unsigned int", 4);
        // Put skc_family inside an anonymous union at offset 16 inside sock_common,
        // sock_common at offset 8 inside sock, sk at offset 24 inside socket,
        // and msg_flags at offset 72 inside msghdr.
        let anon_union = b.add_union("", 4, &[("skc_family", u16_ty, 0)]);
        let sock_common = b.add_struct("sock_common", 32, &[("", anon_union, 16)]);
        let sock = b.add_struct("sock", 64, &[("__sk_common", sock_common, 8)]);
        let sock_ptr = b.add_ptr(sock);
        let _socket = b.add_struct("socket", 48, &[("sk", sock_ptr, 24)]);
        let _msghdr = b.add_struct("msghdr", 88, &[("msg_flags", u32_ty, 72)]);
        b.add_func("bpf_lsm_socket_create");
        b.add_func("security_socket_create");
        b.add_func("bpf_lsm_socket_sendmsg");
        b.add_func("security_socket_sendmsg");
        b.build()
    }

    #[test]
    fn parses_and_relocates_all_embedded_shields() {
        let kernel_btf = synthetic_kernel_btf();
        for entry in CATALOG {
            for attachment in [Attachment::Lsm, Attachment::FmodRet] {
                let object = ShieldObject::parse(entry.object(attachment)).unwrap();
                assert_eq!(object.license, "Dual BSD/GPL");
                let prepared = object.prepare(&kernel_btf).unwrap();
                assert!(prepared.attach_btf_id > 0);
                if entry.name == "copy-fail-splice" {
                    // Instruction 1 loads socket->sk (offset 24).
                    assert_eq!(
                        i16::from_le_bytes(prepared.insns[1][2..4].try_into().unwrap()),
                        24
                    );
                    // Instruction 3 loads sock->__sk_common.skc_family (8 + 16 = 24).
                    assert_eq!(
                        i16::from_le_bytes(prepared.insns[3][2..4].try_into().unwrap()),
                        24
                    );
                    // Instruction 6 loads msghdr->msg_flags (offset 72).
                    assert_eq!(
                        i16::from_le_bytes(prepared.insns[6][2..4].try_into().unwrap()),
                        72
                    );
                }
            }
        }
    }

    #[test]
    fn fails_when_kernel_btf_lacks_hook() {
        let empty = BtfBuilder::new().build();
        let object = ShieldObject::parse(CATALOG[0].object(Attachment::Lsm)).unwrap();
        let error = object.prepare(&empty).unwrap_err();
        assert!(error.to_string().contains("bpf_lsm_"), "{error}");
    }
}
