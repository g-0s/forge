use crate::crypto::{sha256_bytes, sign_bytes, verify_bytes};
use g_0s_abi::{
    ComponentEntry, ComponentRole, ImgHeader, ImgSignatureBlock, ABI_SCHEMA_HASH, ARCH_AARCH64,
    ARCH_X86_64, IMG_MAGIC,
};
use g_0s_oracles::{inspect_elf, Budgets};
use std::fs;
use std::path::{Path, PathBuf};

pub struct PackComponent {
    pub name: String,
    pub role: ComponentRole,
    pub path: PathBuf,
}

pub struct PackSummary {
    pub out_path: PathBuf,
    pub total_bytes: usize,
    pub component_count: usize,
    pub boot_id: u64,
    pub sha256: [u8; 32],
}

fn align_4k(n: usize) -> usize {
    (n + 4095) & !4095
}

fn as_bytes<T>(v: &T) -> &[u8] {
    // SAFETY: Packing POD `#[repr(C)]` ABI header structs into byte buffer.
    unsafe { std::slice::from_raw_parts((v as *const T) as *const u8, std::mem::size_of::<T>()) }
}

pub fn pack_image(
    arch_str: &str,
    components: &[PackComponent],
    budgets: &Budgets,
    out_path: &Path,
    boot_id: u64,
) -> Result<PackSummary, String> {
    let arch = match arch_str {
        "aarch64" => ARCH_AARCH64,
        "x86_64" => ARCH_X86_64,
        other => return Err(format!("unsupported pack arch: {other}")),
    };
    if components.is_empty() || components.len() > 32 {
        return Err("component count must be 1..=32".into());
    }

    let mut entries = Vec::with_capacity(components.len());
    let mut payloads = Vec::with_capacity(components.len());
    let mut cursor = 4096usize; // Page 0 holds ImgHeader + ImgSignatureBlock + ComponentEntry table

    for c in components {
        let (max_bytes, forbid_fmt) = match c.role {
            ComponentRole::Kernel => (budgets.kernel_elf_max, true),
            ComponentRole::Init => (budgets.init_elf_max, true),
            ComponentRole::Ui => (budgets.ui_elf_max, false),
            _ => (budgets.driver_elf_max, true),
        };
        let elf_rep = inspect_elf(&c.path, max_bytes, forbid_fmt)?;
        if elf_rep.meta.arch != arch {
            return Err(format!(
                "{}: arch mismatch (got {}, expected {})",
                c.name, elf_rep.meta.arch, arch
            ));
        }
        let raw = fs::read(&c.path).map_err(|e| format!("read {}: {e}", c.path.display()))?;
        let mut name_buf = [0u8; 32];
        let nb = c.name.as_bytes();
        let copy_len = nb.len().min(31);
        name_buf[..copy_len].copy_from_slice(&nb[..copy_len]);

        entries.push(ComponentEntry {
            name: name_buf,
            offset: cursor as u64,
            len: raw.len() as u64,
            abi_schema_hash: elf_rep.meta.abi_schema_hash,
            required_caps: elf_rep.meta.required_caps,
            max_ram_pages: elf_rep.meta.max_ram_pages,
            role: c.role as u32,
            flags: 0,
        });
        cursor = align_4k(cursor + raw.len());
        payloads.push(raw);
    }

    if cursor > budgets.total_v1_img_max {
        return Err(format!(
            "packed image {} bytes exceeds budget {} bytes",
            cursor, budgets.total_v1_img_max
        ));
    }

    let mut img = vec![0u8; cursor];
    for (entry, raw) in entries.iter().zip(payloads.iter()) {
        let off = entry.offset as usize;
        img[off..off + raw.len()].copy_from_slice(raw);
    }

    let sig_offset = 64u32;
    let entries_offset = (64 + std::mem::size_of::<ImgSignatureBlock>()) as u32;
    let entries_bytes_len = entries.len() * std::mem::size_of::<ComponentEntry>();
    if (entries_offset as usize) + entries_bytes_len > 4096 {
        return Err("component directory overflows 4 KiB header page".into());
    }

    let hdr = ImgHeader {
        magic: IMG_MAGIC,
        version: 1,
        arch,
        total_bytes: cursor as u64,
        component_count: entries.len() as u32,
        flags: 0,
        abi_schema_hash: ABI_SCHEMA_HASH,
        boot_id,
        entries_offset,
        sig_offset,
        _reserved: [0; 2],
    };
    img[0..64].copy_from_slice(as_bytes(&hdr));

    let payload_sha256 = sha256_bytes(&img[4096..cursor]);
    let mut signed_msg = [0u8; 96];
    signed_msg[0..64].copy_from_slice(&img[0..64]);
    signed_msg[64..96].copy_from_slice(&payload_sha256);
    let (ed25519_sig, ed25519_pubkey) = sign_bytes(&signed_msg);

    let sig_blk = ImgSignatureBlock {
        ed25519_sig,
        ed25519_pubkey,
        payload_sha256,
    };
    let s_off = sig_offset as usize;
    img[s_off..s_off + std::mem::size_of::<ImgSignatureBlock>()]
        .copy_from_slice(as_bytes(&sig_blk));

    let mut e_cur = entries_offset as usize;
    for entry in &entries {
        let eb = as_bytes(entry);
        img[e_cur..e_cur + eb.len()].copy_from_slice(eb);
        e_cur += eb.len();
    }

    verify_packed_image(&img)?;
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir: {e}"))?;
    }
    fs::write(out_path, &img).map_err(|e| format!("write {}: {e}", out_path.display()))?;

    Ok(PackSummary {
        out_path: out_path.to_path_buf(),
        total_bytes: img.len(),
        component_count: entries.len(),
        boot_id,
        sha256: payload_sha256,
    })
}

pub fn verify_packed_image(img: &[u8]) -> Result<ImgHeader, String> {
    if img.len() < 4096 {
        return Err("image shorter than 4 KiB".into());
    }
    // SAFETY: Buffer >= 4096 bytes; `ImgHeader` is 64-byte POD at offset 0.
    let hdr: ImgHeader = unsafe { std::ptr::read_unaligned(img.as_ptr() as *const ImgHeader) };
    if hdr.magic != IMG_MAGIC {
        return Err("invalid ImgHeader magic".into());
    }
    if hdr.abi_schema_hash != ABI_SCHEMA_HASH {
        return Err("ImgHeader ABI schema hash mismatch".into());
    }
    if (hdr.total_bytes as usize) != img.len() {
        return Err("ImgHeader total_bytes mismatch".into());
    }
    let s_off = hdr.sig_offset as usize;
    // SAFETY: `s_off` validated inside page 0.
    let sig_blk: ImgSignatureBlock =
        unsafe { std::ptr::read_unaligned(img.as_ptr().add(s_off) as *const ImgSignatureBlock) };
    let digest = sha256_bytes(&img[4096..]);
    if digest != sig_blk.payload_sha256 {
        return Err("payload SHA-256 mismatch".into());
    }
    let mut signed_msg = [0u8; 96];
    signed_msg[0..64].copy_from_slice(&img[0..64]);
    signed_msg[64..96].copy_from_slice(&sig_blk.payload_sha256);
    verify_bytes(&signed_msg, &sig_blk.ed25519_sig, &sig_blk.ed25519_pubkey)?;
    Ok(hdr)
}
