#![no_std]
#![no_main]
#![deny(clippy::all)]

use core::ffi::c_void;
use core::panic::PanicInfo;
use ed25519_dalek::{Signature, VerifyingKey};
use g_0s_abi::{
    BootInfo, ComponentEntry, FramebufferInfo, ImgHeader, ImgSignatureBlock, MemKind, MemRegion,
    PixelFormat, ABI_SCHEMA_HASH, BOOT_FLAG_AUTOTEST_EXIT, BOOT_FLAG_TRIAL_HIL,
    BOOT_FLAG_WATCHDOG_REQ, HW_TABLE_ACPI_RSDP, HW_TABLE_DTB, IMG_MAGIC,
};
use sha2::{Digest, Sha256};

type EfiStatus = usize;
type EfiHandle = *mut c_void;

const EFI_SUCCESS: EfiStatus = 0;
const EFI_FILE_MODE_READ: u64 = 1;
const ALLOCATE_ANY_PAGES: u32 = 0;
const ALLOCATE_ADDRESS: u32 = 2;
const EFI_LOADER_CODE: u32 = 1;
const EFI_LOADER_DATA: u32 = 2;
const EFI_CONVENTIONAL_MEMORY: u32 = 7;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct Guid {
    d1: u32,
    d2: u16,
    d3: u16,
    d4: [u8; 8],
}

const LOADED_IMAGE_GUID: Guid = Guid {
    d1: 0x5B1B31A1,
    d2: 0x9562,
    d3: 0x11D2,
    d4: [0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};
const SIMPLE_FS_GUID: Guid = Guid {
    d1: 0x0964E5B22,
    d2: 0x6459,
    d3: 0x11D2,
    d4: [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};
const GOP_GUID: Guid = Guid {
    d1: 0x9042A9DE,
    d2: 0x23DC,
    d3: 0x4A38,
    d4: [0x96, 0xFB, 0x7A, 0xDE, 0xD0, 0x80, 0x51, 0x6A],
};
const ACPI2_GUID: Guid = Guid {
    d1: 0x8868E871,
    d2: 0xE4F1,
    d3: 0x11D3,
    d4: [0xBC, 0x22, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81],
};
const DTB_GUID: Guid = Guid {
    d1: 0xB1B621D5,
    d2: 0xF19C,
    d3: 0x41A5,
    d4: [0x83, 0x0B, 0xD9, 0x15, 0x2C, 0x69, 0xAA, 0xE0],
};
#[cfg(feature = "qemu-nvram-fast-timeout")]
const GLOBAL_VAR_GUID: Guid = Guid {
    d1: 0x8BE4DF61,
    d2: 0x93CA,
    d3: 0x11D2,
    d4: [0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C],
};

#[repr(C)]
struct TableHeader {
    sig: u64,
    rev: u32,
    hdr_sz: u32,
    crc32: u32,
    res: u32,
}

#[repr(C)]
struct ConfigTable {
    vendor_guid: Guid,
    vendor_table: *const c_void,
}

#[repr(C)]
struct SimpleTextOut {
    _reset: *const c_void,
    output_string: extern "efiapi" fn(*mut SimpleTextOut, *const u16) -> EfiStatus,
}

#[repr(C)]
struct SystemTable {
    hdr: TableHeader,
    fw_vendor: *const u16,
    fw_rev: u32,
    con_in_handle: EfiHandle,
    con_in: *mut c_void,
    con_out_handle: EfiHandle,
    con_out: *mut SimpleTextOut,
    std_err_handle: EfiHandle,
    std_err: *mut SimpleTextOut,
    runtime_services: *mut c_void,
    boot_services: *mut BootServices,
    num_tables: usize,
    config_table: *const ConfigTable,
}

#[cfg(feature = "qemu-nvram-fast-timeout")]
#[repr(C)]
struct RuntimeServices {
    hdr: TableHeader,
    _skip: [usize; 8],
    set_variable:
        extern "efiapi" fn(*const u16, *const Guid, u32, usize, *const c_void) -> EfiStatus,
}

#[repr(C)]
struct BootServices {
    hdr: TableHeader,
    _tpl: [usize; 2],
    allocate_pages: extern "efiapi" fn(u32, u32, usize, *mut u64) -> EfiStatus,
    free_pages: extern "efiapi" fn(u64, usize) -> EfiStatus,
    get_memory_map:
        extern "efiapi" fn(*mut usize, *mut u8, *mut usize, *mut usize, *mut u32) -> EfiStatus,
    allocate_pool: extern "efiapi" fn(u32, usize, *mut *mut u8) -> EfiStatus,
    free_pool: extern "efiapi" fn(*mut u8) -> EfiStatus,
    _events: [usize; 6],
    _proto1: [usize; 3], // Install/Reinstall/UninstallProtocolInterface
    handle_protocol: extern "efiapi" fn(EfiHandle, *const Guid, *mut *mut c_void) -> EfiStatus,
    _proto2: [usize; 9], // Reserved..UnloadImage
    exit_boot_services: extern "efiapi" fn(EfiHandle, usize) -> EfiStatus,
    _misc: [usize; 10], // GetNextMonotonicCount..LocateHandleBuffer
    locate_protocol: extern "efiapi" fn(*const Guid, *mut c_void, *mut *mut c_void) -> EfiStatus,
}

#[repr(C)]
struct LoadedImageProtocol {
    rev: u32,
    parent: EfiHandle,
    st: *mut SystemTable,
    device_handle: EfiHandle,
    file_path: *const c_void,
    reserved: *const c_void,
    load_options_size: u32,
    load_options: *const c_void,
}

#[repr(C)]
struct SimpleFsProtocol {
    rev: u64,
    open_volume: extern "efiapi" fn(*mut SimpleFsProtocol, *mut *mut FileProtocol) -> EfiStatus,
}

#[repr(C)]
struct FileProtocol {
    rev: u64,
    open: extern "efiapi" fn(
        *mut FileProtocol,
        *mut *mut FileProtocol,
        *const u16,
        u64,
        u64,
    ) -> EfiStatus,
    close: extern "efiapi" fn(*mut FileProtocol) -> EfiStatus,
    _delete: usize,
    read: extern "efiapi" fn(*mut FileProtocol, *mut usize, *mut u8) -> EfiStatus,
}

#[repr(C)]
struct GopModeInfo {
    ver: u32,
    h_res: u32,
    v_res: u32,
    pixel_fmt: u32,
    _mask: [u32; 4],
    stride: u32,
}
#[repr(C)]
struct GopMode {
    max_mode: u32,
    mode: u32,
    info: *const GopModeInfo,
    info_sz: usize,
    fb_base: u64,
    fb_sz: usize,
}
#[repr(C)]
struct GopProtocol {
    _q: usize,
    _s: usize,
    _b: usize,
    mode: *const GopMode,
}

#[repr(C)]
struct EfiMemDesc {
    ty: u32,
    _pad: u32,
    phys: u64,
    virt: u64,
    pages: u64,
    attr: u64,
}

static mut STATIC_BOOT_INFO: core::mem::MaybeUninit<BootInfo> = core::mem::MaybeUninit::zeroed();
static mut STATIC_MEM_REGIONS: [MemRegion; 64] = [MemRegion {
    base: 0,
    len: 0,
    kind: 0,
    _pad: 0,
}; 64];
const MMAP_SCRATCH_LEN: usize = 32768;
static mut MMAP_SCRATCH: [u8; MMAP_SCRATCH_LEN] = [0u8; MMAP_SCRATCH_LEN];

fn log_ascii(st: *mut SystemTable, s: &[u8]) {
    let mut buf = [0u16; 64];
    let n = s.len().min(63);
    let mut i = 0;
    while i < n {
        buf[i] = s[i] as u16;
        i += 1;
    }
    // SAFETY: `st` and `con_out` are valid UEFI boot-services pointers prior to ExitBootServices.
    unsafe {
        let out = (*st).con_out;
        if !out.is_null() {
            let _ = ((*out).output_string)(out, buf.as_ptr());
        }
    }
}

fn ascii_lower(b: u8) -> u8 {
    if b.is_ascii_uppercase() {
        b + 32
    } else {
        b
    }
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let mut i = 0;
    while i + needle.len() <= haystack.len() {
        let mut j = 0;
        let mut matched = true;
        while j < needle.len() {
            if ascii_lower(haystack[i + j]) != needle[j] {
                matched = false;
                break;
            }
            j += 1;
        }
        if matched {
            return true;
        }
        i += 1;
    }
    false
}

fn contains_utf16le_ci(haystack: &[u8], needle: &[u8]) -> bool {
    let needed = needle.len() * 2;
    if needle.is_empty() || haystack.len() < needed {
        return false;
    }
    let mut i = 0;
    while i + needed <= haystack.len() {
        let mut j = 0;
        let mut matched = true;
        while j < needle.len() {
            let lo = haystack[i + j * 2];
            let hi = haystack[i + j * 2 + 1];
            if hi != 0 || ascii_lower(lo) != needle[j] {
                matched = false;
                break;
            }
            j += 1;
        }
        if matched {
            return true;
        }
        i += 2;
    }
    false
}

/// Checks UEFI `LoadedImageProtocol` load options (UTF-16LE or ASCII) for bare-metal trial markers.
fn load_options_has_trial_hil(opts: &[u8]) -> bool {
    const NEEDLES: [&[u8]; 4] = [b"trial-hil", b"trial_hil", b"trial.hil", b"g-0s.trial"];
    let mut k = 0;
    while k < NEEDLES.len() {
        if contains_ascii_ci(opts, NEEDLES[k]) || contains_utf16le_ci(opts, NEEDLES[k]) {
            return true;
        }
        k += 1;
    }
    false
}

fn encode_u16_path<const N: usize>(ascii: &[u8]) -> [u16; N] {
    let mut out = [0u16; N];
    let n = ascii.len().min(N.saturating_sub(1));
    let mut i = 0;
    while i < n {
        out[i] = ascii[i] as u16;
        i += 1;
    }
    out
}

fn r16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn r32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn r64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([
        b[o],
        b[o + 1],
        b[o + 2],
        b[o + 3],
        b[o + 4],
        b[o + 5],
        b[o + 6],
        b[o + 7],
    ])
}

/// Verifies `g-0s.img` header, SHA-256 payload digest, and Ed25519 signature.
fn verify_img(img: &[u8]) -> Option<(ImgHeader, ComponentEntry)> {
    if img.len() < 4096 {
        return None;
    }
    // SAFETY: Buffer length >= 4096 and header is at offset 0.
    let hdr = unsafe { core::ptr::read_unaligned(img.as_ptr() as *const ImgHeader) };
    if hdr.magic != IMG_MAGIC
        || hdr.abi_schema_hash != ABI_SCHEMA_HASH
        || hdr.component_count == 0
        || (hdr.total_bytes as usize) > img.len()
        || (hdr.sig_offset as usize) + core::mem::size_of::<ImgSignatureBlock>() > img.len()
    {
        return None;
    }
    // SAFETY: `sig_offset` bounds-checked above.
    let sig_blk = unsafe {
        core::ptr::read_unaligned(
            img.as_ptr().add(hdr.sig_offset as usize) as *const ImgSignatureBlock
        )
    };
    let digest = Sha256::digest(&img[4096..hdr.total_bytes as usize]);
    if digest.as_slice() != sig_blk.payload_sha256 {
        return None;
    }
    let mut signed_msg = [0u8; 96];
    signed_msg[0..64].copy_from_slice(&img[0..64]);
    signed_msg[64..96].copy_from_slice(&sig_blk.payload_sha256);
    let vk = VerifyingKey::from_bytes(&sig_blk.ed25519_pubkey).ok()?;
    let sig = Signature::from_bytes(&sig_blk.ed25519_sig);
    vk.verify_strict(&signed_msg, &sig).ok()?;

    let entry_off = hdr.entries_offset as usize;
    if entry_off + core::mem::size_of::<ComponentEntry>() > 4096 {
        return None;
    }
    // SAFETY: Entry 0 offset bounds-checked within page 0.
    let kernel_entry =
        unsafe { core::ptr::read_unaligned(img.as_ptr().add(entry_off) as *const ComponentEntry) };
    if kernel_entry.abi_schema_hash != ABI_SCHEMA_HASH {
        return None;
    }
    Some((hdr, kernel_entry))
}

/// Loads all `PT_LOAD` segments of the kernel ELF64 into physical memory and returns `e_entry`.
fn load_kernel_elf(bs: *mut BootServices, elf: &[u8]) -> Option<u64> {
    if elf.len() < 64 || &elf[0..4] != b"\x7FELF" || elf[4] != 2 {
        return None;
    }
    let entry = r64(elf, 24);
    let phoff = r64(elf, 32) as usize;
    let phentsize = r16(elf, 54) as usize;
    let phnum = r16(elf, 56) as usize;

    let mut i = 0;
    while i < phnum {
        let off = phoff + i * phentsize;
        if off + 56 > elf.len() {
            return None;
        }
        if r32(elf, off) == 1 {
            let p_offset = r64(elf, off + 8) as usize;
            let p_vaddr = r64(elf, off + 16);
            let p_paddr = r64(elf, off + 24);
            let p_filesz = r64(elf, off + 32) as usize;
            let p_memsz = r64(elf, off + 40) as usize;
            let dst = if p_paddr != 0 { p_paddr } else { p_vaddr };
            if p_offset + p_filesz > elf.len() || p_memsz < p_filesz {
                return None;
            }
            let mut page_addr = dst & !0xFFF;
            let end_addr = (dst + p_memsz as u64 + 0xFFF) & !0xFFF;
            let pages = ((end_addr - page_addr) / 4096) as usize;
            // SAFETY: Reserving physical pages for ELF PT_LOAD before ExitBootServices.
            unsafe {
                let _ = ((*bs).allocate_pages)(
                    ALLOCATE_ADDRESS,
                    EFI_LOADER_CODE,
                    pages,
                    &mut page_addr,
                );
                core::ptr::copy_nonoverlapping(
                    elf.as_ptr().add(p_offset),
                    dst as *mut u8,
                    p_filesz,
                );
                if p_memsz > p_filesz {
                    core::ptr::write_bytes((dst as *mut u8).add(p_filesz), 0, p_memsz - p_filesz);
                }
            }
        }
        i += 1;
    }
    Some(entry)
}

#[no_mangle]
extern "efiapi" fn efi_main(image_handle: EfiHandle, st: *mut SystemTable) -> EfiStatus {
    // SAFETY: Firmware invokes `efi_main` with valid `SystemTable` and `BootServices`.
    let bs = unsafe { (*st).boot_services };
    log_ascii(st, b"g-0s-uefi-stub: loading \\EFI\\G-0S\\G-0S.IMG\r\n");

    // Never mutate real firmware NVRAM by default; only allow disposable QEMU NVRAM priming
    // when explicitly compiled with `--features qemu-nvram-fast-timeout`.
    #[cfg(feature = "qemu-nvram-fast-timeout")]
    // SAFETY: Dev-only opt-in Timeout=0 write for disposable QEMU OVMF NVRAM images.
    unsafe {
        let rs = (*st).runtime_services as *mut RuntimeServices;
        if !rs.is_null() {
            let name: [u16; 8] = [
                b'T' as u16,
                b'i' as u16,
                b'm' as u16,
                b'e' as u16,
                b'o' as u16,
                b'u' as u16,
                b't' as u16,
                0,
            ];
            let zero: u16 = 0;
            let _ = ((*rs).set_variable)(
                name.as_ptr(),
                &GLOBAL_VAR_GUID,
                7,
                2,
                &zero as *const u16 as *const c_void,
            );
        }
    }

    let mut loaded_ptr: *mut c_void = core::ptr::null_mut();
    let mut fs_ptr: *mut c_void = core::ptr::null_mut();
    let mut root: *mut FileProtocol = core::ptr::null_mut();
    let mut file: *mut FileProtocol = core::ptr::null_mut();
    let path_u16: [u16; 24] = encode_u16_path(b"\\EFI\\G-0S\\G-0S.IMG");
    let trial_path_u16: [u16; 24] = encode_u16_path(b"\\EFI\\G-0S\\TRIAL.HIL");

    let max_img_pages = 768usize; // 3 MiB buffer (> 2.5 MiB max V1 img)
    let mut img_phys: u64 = 0;
    let mut img_len: usize = 0;
    let mut trial_hil = false;

    // SAFETY: Standard UEFI protocol calls prior to ExitBootServices.
    unsafe {
        if ((*bs).handle_protocol)(image_handle, &LOADED_IMAGE_GUID, &mut loaded_ptr) != EFI_SUCCESS
        {
            return 1;
        }
        let loaded = &*(loaded_ptr as *const LoadedImageProtocol);
        if loaded.load_options_size > 0 && !loaded.load_options.is_null() {
            let opt_len = (loaded.load_options_size as usize).min(4096);
            let opts = core::slice::from_raw_parts(loaded.load_options as *const u8, opt_len);
            if load_options_has_trial_hil(opts) {
                trial_hil = true;
            }
        }
        let dev = loaded.device_handle;
        if ((*bs).handle_protocol)(dev, &SIMPLE_FS_GUID, &mut fs_ptr) != EFI_SUCCESS {
            return 2;
        }
        let fs = fs_ptr as *mut SimpleFsProtocol;
        if ((*fs).open_volume)(fs, &mut root) != EFI_SUCCESS {
            return 3;
        }
        if ((*root).open)(root, &mut file, path_u16.as_ptr(), EFI_FILE_MODE_READ, 0) != EFI_SUCCESS
        {
            return 4;
        }
        if ((*bs).allocate_pages)(
            ALLOCATE_ANY_PAGES,
            EFI_LOADER_DATA,
            max_img_pages,
            &mut img_phys,
        ) != EFI_SUCCESS
        {
            return 5;
        }
        let cap = max_img_pages * 4096;
        while img_len < cap {
            let mut chunk = cap - img_len;
            if ((*file).read)(file, &mut chunk, (img_phys as *mut u8).add(img_len)) != EFI_SUCCESS {
                return 6;
            }
            if chunk == 0 {
                break;
            }
            img_len += chunk;
        }
        let _ = ((*file).close)(file);

        if !trial_hil {
            let mut trial_file: *mut FileProtocol = core::ptr::null_mut();
            if ((*root).open)(
                root,
                &mut trial_file,
                trial_path_u16.as_ptr(),
                EFI_FILE_MODE_READ,
                0,
            ) == EFI_SUCCESS
                && !trial_file.is_null()
            {
                trial_hil = true;
                let _ = ((*trial_file).close)(trial_file);
            }
        }
        let _ = ((*root).close)(root);
    }

    if trial_hil {
        log_ascii(st, b"g-0s-uefi-stub: bare-metal trial-hil mode active\r\n");
    }

    // SAFETY: `img_phys` holds `img_len` bytes read from ESP into allocated EfiLoaderData.
    let img_slice = unsafe { core::slice::from_raw_parts(img_phys as *const u8, img_len) };
    let Some((hdr, k_entry)) = verify_img(img_slice) else {
        log_ascii(st, b"g-0s-uefi-stub: verify_img FAILED\r\n");
        return 7;
    };
    let k_start = k_entry.offset as usize;
    let k_end = k_start + k_entry.len as usize;
    if k_end > img_slice.len() {
        return 8;
    }
    let Some(kernel_entry_addr) = load_kernel_elf(bs, &img_slice[k_start..k_end]) else {
        log_ascii(st, b"g-0s-uefi-stub: load_kernel_elf FAILED\r\n");
        return 9;
    };

    let mut fb = FramebufferInfo::default();
    let mut gop_ptr: *mut c_void = core::ptr::null_mut();
    // SAFETY: Optional GOP protocol lookup.
    unsafe {
        if ((*bs).locate_protocol)(&GOP_GUID, core::ptr::null_mut(), &mut gop_ptr) == EFI_SUCCESS
            && !gop_ptr.is_null()
        {
            let gop = gop_ptr as *const GopProtocol;
            if !(*gop).mode.is_null() && !(*(*gop).mode).info.is_null() {
                let m = &*(*gop).mode;
                let info = &*m.info;
                fb = FramebufferInfo {
                    phys_addr: m.fb_base,
                    width: info.h_res,
                    height: info.v_res,
                    stride: info.stride,
                    pixel_format: if info.pixel_fmt == 0 {
                        PixelFormat::Rgbx8 as u32
                    } else {
                        PixelFormat::Bgrx8 as u32
                    },
                    _pad: 0,
                };
            }
        }
    }

    let mut hw_kind = 0u32;
    let mut hw_phys = 0u64;
    // SAFETY: Scanning UEFI ConfigurationTable entries.
    unsafe {
        let n = (*st).num_tables.min(64);
        let mut i = 0;
        while i < n {
            let entry = &*(*st).config_table.add(i);
            if entry.vendor_guid == ACPI2_GUID {
                hw_kind = HW_TABLE_ACPI_RSDP;
                hw_phys = entry.vendor_table as u64;
                break;
            }
            if entry.vendor_guid == DTB_GUID && hw_kind == 0 {
                hw_kind = HW_TABLE_DTB;
                hw_phys = entry.vendor_table as u64;
            }
            i += 1;
        }
    }

    let mut crash_phys: u64 = 0;
    // SAFETY: Reserve 64 KiB warm-reset crash log buffer.
    unsafe {
        let _ = ((*bs).allocate_pages)(ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, 16, &mut crash_phys);
    }

    let mut region_count = 0u32;
    // SAFETY: Standard ExitBootServices retry loop with static scratch buffer.
    unsafe {
        let mut attempt = 0;
        while attempt < 4 {
            let mut map_size = MMAP_SCRATCH_LEN;
            let mut map_key = 0usize;
            let mut desc_size = 0usize;
            let mut desc_ver = 0u32;
            let st_mm = ((*bs).get_memory_map)(
                &mut map_size,
                core::ptr::addr_of_mut!(MMAP_SCRATCH) as *mut u8,
                &mut map_key,
                &mut desc_size,
                &mut desc_ver,
            );
            if st_mm == EFI_SUCCESS && desc_size >= core::mem::size_of::<EfiMemDesc>() {
                region_count = 0;
                let mut off = 0usize;
                while off + desc_size <= map_size && (region_count as usize) < 64 {
                    let d = core::ptr::read_unaligned(
                        (core::ptr::addr_of!(MMAP_SCRATCH) as *const u8).add(off)
                            as *const EfiMemDesc,
                    );
                    if d.ty == EFI_CONVENTIONAL_MEMORY && d.pages >= 64 {
                        (*core::ptr::addr_of_mut!(STATIC_MEM_REGIONS))[region_count as usize] =
                            MemRegion {
                                base: d.phys,
                                len: d.pages * 4096,
                                kind: MemKind::Usable as u32,
                                _pad: 0,
                            };
                        region_count += 1;
                    }
                    off += desc_size;
                }
                if ((*bs).exit_boot_services)(image_handle, map_key) == EFI_SUCCESS {
                    break;
                }
            }
            attempt += 1;
        }
    }

    #[cfg(target_arch = "aarch64")]
    let arch_id = g_0s_abi::ARCH_AARCH64;
    #[cfg(target_arch = "x86_64")]
    let arch_id = g_0s_abi::ARCH_X86_64;

    // SAFETY: Exclusive post-ExitBootServices ownership of `STATIC_BOOT_INFO` and kernel entry jump.
    unsafe {
        let bi = (*core::ptr::addr_of_mut!(STATIC_BOOT_INFO)).write(BootInfo::empty(arch_id));
        let mut boot_flags = BOOT_FLAG_AUTOTEST_EXIT | BOOT_FLAG_WATCHDOG_REQ;
        if trial_hil {
            boot_flags |= BOOT_FLAG_TRIAL_HIL;
        }
        bi.boot_flags = boot_flags;
        bi.watchdog_timeout_s = 15;
        bi.mem_map_ptr = core::ptr::addr_of!(STATIC_MEM_REGIONS) as u64;
        bi.mem_map_len = region_count;
        bi.hw_table_kind = hw_kind;
        bi.hw_table_phys = hw_phys;
        bi.framebuffer = fb;
        bi.init_bundle_phys = img_phys;
        bi.init_bundle_len = hdr.total_bytes;
        bi.crash_log_phys = crash_phys;
        bi.crash_log_len = if crash_phys != 0 { 65536 } else { 0 };
        bi.boot_id = hdr.boot_id;

        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("dsb ish", "ic iallu", "dsb ish", "isb", options(nostack));

        let entry_fn: extern "C" fn(*const BootInfo) -> ! =
            core::mem::transmute(kernel_entry_addr as usize);
        entry_fn(bi as *const BootInfo)
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
