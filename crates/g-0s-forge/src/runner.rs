use crate::pack::{pack_image, PackComponent};
use crate::registry::fetch_verified_component;
use g_0s_abi::ComponentRole;
use g_0s_oracles::Budgets;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn run_checked(cmd: &mut Command, label: &str) -> Result<(), String> {
    let status = cmd
        .status()
        .map_err(|e| format!("{label}: failed to spawn: {e}"))?;
    if !status.success() {
        return Err(format!("{label}: exited with {status}"));
    }
    Ok(())
}

/// Tier 0: Cross-compile all 3 arches, Clippy, NASA/LOC/unsafe audit, and ELF size/.g-0s.meta checks.
pub fn run_tier0(root: &Path) -> Result<(), String> {
    let t0 = Instant::now();
    // 1. Check abi across all 3 bare-metal arches
    for target in [
        "aarch64-unknown-none",
        "x86_64-unknown-none",
        "riscv64gc-unknown-none-elf",
    ] {
        run_checked(
            Command::new("cargo")
                .arg("check")
                .arg("--manifest-path")
                .arg(root.join("abi/Cargo.toml"))
                .args(["--target", target]),
            &format!("abi check {target}"),
        )?;
    }

    // 2. Clippy across abi, kernel, base, oracles, sim
    for manifest in [
        "abi/Cargo.toml",
        "kernel/Cargo.toml",
        "oracles/Cargo.toml",
        "sim/Cargo.toml",
    ] {
        run_checked(
            Command::new("cargo")
                .arg("clippy")
                .arg("--manifest-path")
                .arg(root.join(manifest))
                .args(["--", "-D", "warnings"]),
            &format!("clippy {manifest}"),
        )?;
    }
    run_checked(
        Command::new("cargo")
            .arg("clippy")
            .arg("--manifest-path")
            .arg(root.join("base/Cargo.toml"))
            .args(["--workspace", "--", "-D", "warnings"]),
        "clippy base workspace",
    )?;

    // 3. Build kernel ELFs across all 3 architectures
    for (target, ld) in [
        ("aarch64-unknown-none", "kernel/link-aarch64.ld"),
        ("x86_64-unknown-none", "kernel/link-x86_64.ld"),
        ("riscv64gc-unknown-none-elf", "kernel/link-riscv64.ld"),
    ] {
        let rustflags = format!(
            "-C link-arg=-T{} -C link-arg=-z -C link-arg=max-page-size=4096",
            root.join(ld).display()
        );
        run_checked(
            Command::new("cargo")
                .env("RUSTFLAGS", rustflags)
                .arg("build")
                .arg("--manifest-path")
                .arg(root.join("kernel/Cargo.toml"))
                .args(["--release", "--features", "bare-metal", "--target", target]),
            &format!("kernel build {target}"),
        )?;
    }

    // 4. Build all 9 base userspace ELFs for aarch64 and x86_64
    let user_ld = root.join("base/link-user.ld");
    let user_flags = format!(
        "-C link-arg=-T{} -C link-arg=-z -C link-arg=max-page-size=4096",
        user_ld.display()
    );
    for target in ["aarch64-unknown-none", "x86_64-unknown-none"] {
        run_checked(
            Command::new("cargo")
                .env("RUSTFLAGS", &user_flags)
                .arg("build")
                .arg("--manifest-path")
                .arg(root.join("base/Cargo.toml"))
                .args([
                    "--workspace",
                    "--release",
                    "--features",
                    "bare-metal",
                    "--target",
                    target,
                    "--bins",
                ]),
            &format!("base build {target}"),
        )?;
    }

    // 5. Build UEFI stub for both aarch64-unknown-uefi and x86_64-unknown-uefi
    for target in ["aarch64-unknown-uefi", "x86_64-unknown-uefi"] {
        run_checked(
            Command::new("cargo")
                .arg("build")
                .arg("--manifest-path")
                .arg(root.join("forge/Cargo.toml"))
                .args(["-p", "g-0s-uefi-stub", "--release", "--target", target]),
            &format!("uefi-stub build {target}"),
        )?;
    }

    // 6. Run locked g-0s-oracles workspace audit & ELF ceilings
    run_checked(
        Command::new("cargo")
            .arg("run")
            .arg("--manifest-path")
            .arg(root.join("oracles/Cargo.toml"))
            .args(["--", "audit"])
            .arg(root),
        "oracles audit",
    )?;

    let budgets = Budgets::load(&root.join("oracles/budgets.toml"))?;
    for arch in ["aarch64", "x86_64"] {
        let comps = workspace_components(root, arch);
        let out_img = root.join(format!("forge/target/g-0s-{arch}.img"));
        let sum = pack_image(arch, &comps, &budgets, &out_img, 0x2027_0001)?;
        let sha_hex = crate::crypto::to_hex(&sum.sha256);
        println!(
            "{{\"event\":\"pack\",\"arch\":\"{}\",\"bytes\":{},\"components\":{},\"boot_id\":\"0x{:016x}\",\"sha256\":\"{}\",\"out\":\"{}\"}}",
            arch,
            sum.total_bytes,
            sum.component_count,
            sum.boot_id,
            sha_hex,
            sum.out_path.display()
        );
    }

    println!(
        "{{\"event\":\"tier0\",\"status\":\"pass\",\"elapsed_ms\":{}}}",
        t0.elapsed().as_millis()
    );
    Ok(())
}

pub fn workspace_components(root: &Path, arch: &str) -> Vec<PackComponent> {
    let target = format!("{arch}-unknown-none");
    vec![
        PackComponent {
            name: "kernel".into(),
            role: ComponentRole::Kernel,
            path: root.join(format!("kernel/target/{target}/release/g-0s-kernel")),
        },
        PackComponent {
            name: "g-0s-init".into(),
            role: ComponentRole::Init,
            path: root.join(format!("base/target/{target}/release/g-0s-init")),
        },
        PackComponent {
            name: "drv-serial".into(),
            role: ComponentRole::Driver,
            path: root.join(format!("base/target/{target}/release/drv-serial")),
        },
        PackComponent {
            name: "drv-gop".into(),
            role: ComponentRole::Driver,
            path: root.join(format!("base/target/{target}/release/drv-gop")),
        },
        PackComponent {
            name: "drv-virtio-blk".into(),
            role: ComponentRole::Driver,
            path: root.join(format!("base/target/{target}/release/drv-virtio-blk")),
        },
        PackComponent {
            name: "drv-nvme".into(),
            role: ComponentRole::Driver,
            path: root.join(format!("base/target/{target}/release/drv-nvme")),
        },
        PackComponent {
            name: "drv-xhci".into(),
            role: ComponentRole::Driver,
            path: root.join(format!("base/target/{target}/release/drv-xhci")),
        },
        PackComponent {
            name: "svc-usb-core".into(),
            role: ComponentRole::Service,
            path: root.join(format!("base/target/{target}/release/svc-usb-core")),
        },
        PackComponent {
            name: "drv-hid".into(),
            role: ComponentRole::Driver,
            path: root.join(format!("base/target/{target}/release/drv-hid")),
        },
        PackComponent {
            name: "ui-sbm".into(),
            role: ComponentRole::Ui,
            path: root.join(format!("base/target/{target}/release/ui-sbm")),
        },
    ]
}

pub fn run_tier1(root: &Path, seeds: u64) -> Result<(), String> {
    run_checked(
        Command::new("cargo")
            .arg("run")
            .arg("--manifest-path")
            .arg(root.join("sim/Cargo.toml"))
            .args(["--release", "--", "tier1", "--seeds", &seeds.to_string()]),
        "tier1 dst",
    )
}

pub fn run_tier2(root: &Path) -> Result<(), String> {
    run_checked(
        Command::new("cargo")
            .arg("run")
            .arg("--manifest-path")
            .arg(root.join("sim/Cargo.toml"))
            .args(["--release", "--", "tier2"]),
        "tier2 harness",
    )
}

/// Tier 3a: Boot real signed `aarch64` `g-0s.img` via `g-0s-uefi-stub` on Apple M5 HVF QEMU (<5 s watchdog).
pub fn run_tier3a(root: &Path, custom_img: Option<&Path>) -> Result<(), String> {
    let t0 = Instant::now();
    let budgets = Budgets::load(&root.join("oracles/budgets.toml"))?;
    let efi_stub = root.join("forge/target/aarch64-unknown-uefi/release/g-0s-uefi-stub.efi");
    let img_path = custom_img
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("forge/target/g-0s-aarch64.img"));
    if !efi_stub.exists() || !img_path.exists() {
        return Err("missing aarch64 UEFI stub or g-0s-aarch64.img; run Tier 0 first".into());
    }

    let edk2 = Path::new("/opt/homebrew/share/qemu/edk2-aarch64-code.fd");
    if !edk2.exists() {
        return Err(format!(
            "EDK2 ARM64 firmware not found at {}",
            edk2.display()
        ));
    }

    // Prepare temporary FAT ESP directory
    let esp = std::env::temp_dir().join(format!("g-0s-esp-{}", std::process::id()));
    let _ = fs::remove_dir_all(&esp);
    fs::create_dir_all(esp.join("EFI/BOOT")).map_err(|e| format!("mkdir esp: {e}"))?;
    fs::create_dir_all(esp.join("EFI/G-0S")).map_err(|e| format!("mkdir g-0s: {e}"))?;
    fs::copy(&efi_stub, esp.join("EFI/BOOT/BOOTAA64.EFI")).map_err(|e| format!("copy efi: {e}"))?;
    fs::copy(&img_path, esp.join("EFI/G-0S/G-0S.IMG")).map_err(|e| format!("copy img: {e}"))?;

    let vars_src = Path::new("/opt/homebrew/share/qemu/edk2-arm-vars.fd");
    let vars_fast = root.join("forge/target/edk2-arm-vars-fast.fd");
    let mut priming_vars = false;
    if !vars_fast.exists() && vars_src.exists() {
        let _ = fs::copy(vars_src, &vars_fast);
        priming_vars = true;
    }

    // Create deterministic 1 MiB virtual NVMe disk image with magic 512-byte sector 0.
    let nvme_raw = std::env::temp_dir().join(format!("g-0s-nvme-{}.raw", std::process::id()));
    let mut disk = vec![0u8; 1024 * 1024];
    let magic = b"G-0S-NVME-SECTOR0-VERIFIED-2026";
    disk[..magic.len()].copy_from_slice(magic);
    for (i, b) in disk[magic.len()..512].iter_mut().enumerate() {
        *b = ((i.wrapping_mul(73).wrapping_add(0x5A)) & 0xFF) as u8;
    }
    let expected_nvme_crc32c = g_0s_abi::crc32c(&disk[..512]);
    let expected_nvme_hex = format!("0x{expected_nvme_crc32c:08x}");
    fs::write(&nvme_raw, &disk).map_err(|e| format!("write nvme raw: {e}"))?;

    let mut qcmd = Command::new("qemu-system-aarch64");
    qcmd.args([
        "-M",
        "virt",
        "-accel",
        "hvf",
        "-cpu",
        "host",
        "-m",
        "512M",
        "-nographic",
        "-no-reboot",
        "-nic",
        "none",
        "-device",
        "ramfb",
        "-drive",
        "if=pflash,format=raw,readonly=on,file=/opt/homebrew/share/qemu/edk2-aarch64-code.fd",
    ]);
    if vars_fast.exists() {
        let varg = if priming_vars {
            format!("if=pflash,format=raw,file={}", vars_fast.display())
        } else {
            format!("if=pflash,format=raw,file={},snapshot=on", vars_fast.display())
        };
        qcmd.args(["-drive", &varg]);
    }
    qcmd.args([
        "-drive",
        &format!("if=virtio,format=raw,file=fat:rw:{}", esp.display()),
        "-drive",
        &format!("if=none,id=nvme0,format=raw,file={}", nvme_raw.display()),
        "-device",
        "nvme,drive=nvme0,serial=G0SNVME01",
    ]);

    let mut child = qcmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn qemu-system-aarch64: {e}"))?;

    // Drain stdout in a background thread so QEMU never blocks on full pipe buffers
    // and non-UTF8 serial bytes never truncate output.
    let stdout_handle = child.stdout.take().map(|mut out| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = out.read_to_end(&mut buf);
            buf
        })
    });

    // Hard 5-second watchdog per Hard Rule 5 (7 s only on one-time NVRAM Timeout=0 priming).
    let timeout_secs = if priming_vars { 7 } else { 5 };
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let mut timed_out = false;
    loop {
        if let Some(_status) = child.try_wait().map_err(|e| format!("wait: {e}"))? {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            timed_out = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    let stdout_bytes = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stdout_str = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let _ = fs::remove_dir_all(&esp);
    let _ = fs::remove_file(&nvme_raw);

    let mut passed_summary = false;
    let mut boot_to_ui_us = u64::MAX;
    let mut oracles_passed = 0usize;
    let mut hw_el0_entries = 0u64;
    let mut hw_svc_traps = 0u64;
    let mut hw_ttbr0_switches = 0u64;
    let mut hw_data_aborts = 0u64;
    let mut nvme_crc1 = String::new();
    let mut nvme_crc2 = String::new();
    let mut nvme_serial = String::new();
    let mut ui_fb_crc = String::new();
    let drv_nvme_elf = root.join("base/target/aarch64-unknown-none/release/drv-nvme");

    for line in stdout_str.lines() {
        let l = line.trim();
        if l.starts_with('{') && l.ends_with('}') {
            println!("{l}");
            if l.contains("\"event\":\"oracle\"") && l.contains("\"status\":\"pass\"") {
                oracles_passed += 1;
            }
            if l.contains("\"event\":\"fault\"") {
                if let Some(pc) = extract_json_str(l, "pc") {
                    let sym = symbolicate_pc(&drv_nvme_elf, pc);
                    println!(
                        "{{\"event\":\"symbolicate\",\"pc\":\"{pc}\",\"resolved\":\"{}\"}}",
                        sym.replace('"', "'")
                    );
                }
            }
            if l.contains("\"event\":\"summary\"") {
                if l.contains("\"status\":\"pass\"") {
                    passed_summary = true;
                }
                if let Some(us) = extract_json_u64(l, "boot_to_ui_us") {
                    boot_to_ui_us = us;
                }
                hw_el0_entries = extract_json_u64(l, "hw_el0_entries").unwrap_or(0);
                hw_svc_traps = extract_json_u64(l, "hw_svc_traps").unwrap_or(0);
                hw_ttbr0_switches = extract_json_u64(l, "hw_ttbr0_or_cr3_switches").unwrap_or(0);
                hw_data_aborts = extract_json_u64(l, "hw_data_aborts_caught").unwrap_or(0);
                nvme_crc1 = extract_json_str(l, "nvme_sector0_crc32c").unwrap_or("").to_string();
                nvme_crc2 = extract_json_str(l, "nvme_respawn_crc32c").unwrap_or("").to_string();
                nvme_serial = extract_json_str(l, "nvme_serial").unwrap_or("").to_string();
                ui_fb_crc = extract_json_str(l, "ui_fb_crc32c").unwrap_or("").to_string();
            }
        }
    }

    if timed_out {
        return Err(format!(
            "Tier 3a QEMU exceeded 5 s hard watchdog timeout; tail={}",
            stdout_str.chars().rev().take(400).collect::<String>().chars().rev().collect::<String>()
        ));
    }
    if !passed_summary || oracles_passed < 6 {
        return Err(format!(
            "Tier 3a failed: summary_pass={passed_summary}, oracles_passed={oracles_passed}, hw=({hw_el0_entries},{hw_svc_traps},{hw_ttbr0_switches},{hw_data_aborts}), nvme=({nvme_serial},{nvme_crc1},{nvme_crc2},exp={expected_nvme_hex}), ui={ui_fb_crc}, raw_tail={}",
            stdout_str.chars().rev().take(320).collect::<String>().chars().rev().collect::<String>()
        ));
    }
    if hw_el0_entries < 4 || hw_svc_traps < 100 || hw_ttbr0_switches < 20 || hw_data_aborts < 1 {
        return Err(format!(
            "Tier 3a hardware counter check failed: el0={hw_el0_entries}, svc={hw_svc_traps}, ttbr0={hw_ttbr0_switches}, aborts={hw_data_aborts}"
        ));
    }
    if nvme_serial != "G0SNVME01" || nvme_crc1 != expected_nvme_hex || nvme_crc2 != expected_nvme_hex {
        return Err(format!(
            "Tier 3a real NVMe verification failed: serial={nvme_serial:?}, crc1={nvme_crc1}, crc2={nvme_crc2}, expected={expected_nvme_hex}"
        ));
    }
    if ui_fb_crc.is_empty() || ui_fb_crc == "0x00000000" {
        return Err(format!("Tier 3a sbm-gfx framebuffer CRC32C invalid: {ui_fb_crc}"));
    }
    if boot_to_ui_us > budgets.aarch64_hvf_boot_to_ui_us_max {
        return Err(format!(
            "Tier 3a boot_to_ui_us {boot_to_ui_us} exceeded ceiling {}",
            budgets.aarch64_hvf_boot_to_ui_us_max
        ));
    }

    println!(
        "{{\"event\":\"tier3a_hvf\",\"status\":\"pass\",\"wall_ms\":{},\"boot_to_ui_us\":{},\"oracles_passed\":{},\"hw_el0_entries\":{},\"hw_svc_traps\":{},\"hw_ttbr0_or_cr3_switches\":{},\"hw_data_aborts_caught\":{},\"nvme_serial\":\"{}\",\"nvme_crc32c\":\"{}\",\"ui_fb_crc32c\":\"{}\"}}",
        t0.elapsed().as_millis(),
        boot_to_ui_us,
        oracles_passed,
        hw_el0_entries,
        hw_svc_traps,
        hw_ttbr0_switches,
        hw_data_aborts,
        nvme_serial,
        nvme_crc1,
        ui_fb_crc
    );
    Ok(())
}

/// Tier 3b: Non-interactive check of LAN x86 KVM node (`~/.config/g-0s/hil.toml`).
pub fn run_tier3b(root: &Path, remote_override: Option<&str>) -> Result<(), String> {
    let home = std::env::var("HOME").unwrap_or_default();
    let cfg_path = PathBuf::from(&home).join(".config/g-0s/hil.toml");
    let host = if let Some(r) = remote_override {
        Some(r.to_string())
    } else if cfg_path.exists() {
        fs::read_to_string(&cfg_path).ok().and_then(|s| {
            s.lines().find(|l| l.trim().starts_with("host")).map(|l| {
                l.split('=')
                    .nth(1)
                    .unwrap_or("")
                    .trim()
                    .trim_matches('"')
                    .to_string()
            })
        })
    } else {
        None
    };

    let Some(host) = host.filter(|h| !h.is_empty()) else {
        println!("{{\"event\":\"tier3b_kvm\",\"status\":\"skipped\",\"reason\":\"~/.config/g-0s/hil.toml not configured\"}}");
        return Ok(());
    };

    // Probe non-interactively with BatchMode=yes and 3s connect timeout.
    let probe = Command::new("ssh")
        .args([
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=3",
            &host,
            "true",
        ])
        .status();
    match probe {
        Ok(st) if st.success() => {}
        _ => {
            println!("{{\"event\":\"tier3b_kvm\",\"status\":\"skipped\",\"host\":\"{host}\",\"reason\":\"ssh unreachable non-interactively\"}}");
            return Ok(());
        }
    }

    let img = root.join("forge/target/g-0s-x86_64.img");
    let efi = root.join("forge/target/x86_64-unknown-uefi/release/g-0s-uefi-stub.efi");
    run_checked(
        Command::new("scp")
            .args(["-o", "BatchMode=yes"])
            .arg(&img)
            .arg(&efi)
            .arg(format!("{host}:/tmp/")),
        "scp x86_64 artifacts",
    )?;
    let remote_cmd = "mkdir -p /tmp/g-0s-esp/EFI/BOOT /tmp/g-0s-esp/EFI/G-0S && cp /tmp/g-0s-uefi-stub.efi /tmp/g-0s-esp/EFI/BOOT/BOOTX64.EFI && cp /tmp/g-0s-x86_64.img /tmp/g-0s-esp/EFI/G-0S/G-0S.IMG && timeout 5 qemu-system-x86_64 -enable-kvm -m 256M -nographic -no-reboot -bios /usr/share/edk2/x64/OVMF.fd -drive format=raw,file=fat:rw:/tmp/g-0s-esp";
    run_checked(
        Command::new("ssh").args(["-o", "BatchMode=yes", &host, remote_cmd]),
        "remote x86_64 KVM boot",
    )?;
    println!("{{\"event\":\"tier3b_kvm\",\"status\":\"pass\",\"host\":\"{host}\"}}");
    Ok(())
}

/// 0SFS Single-Repo Dev Loop: parses a profile TOML, builds ONLY local `{ path = "." }` override,
/// fetches & cryptographically verifies cached prebuilt binaries for all other components, packs, and boots T3a!
pub fn run_profile_dev_loop(root: &Path, profile_path: &Path) -> Result<(), String> {
    let t0 = Instant::now();
    let raw = fs::read_to_string(profile_path)
        .map_err(|e| format!("read profile {}: {e}", profile_path.display()))?;

    let mut arch = "aarch64".to_string();
    let mut registry = "http://127.0.0.1:8787/pkg".to_string();
    let mut pubkey = crate::crypto::dev_pubkey_hex();
    let mut components = Vec::new();
    let cache_dir = std::env::temp_dir().join("g-0s-forge-cache");
    let mut in_components = false;

    for line in raw.lines() {
        let l = line.split('#').next().unwrap_or("").trim();
        if l.is_empty() {
            continue;
        }
        if l == "[system]" {
            in_components = false;
            continue;
        }
        if l == "[components]" {
            in_components = true;
            continue;
        }
        let Some((k, v)) = l.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if !in_components {
            let unq = val.trim_matches('"');
            match key {
                "arch" => arch = unq.to_string(),
                "registry" => registry = unq.to_string(),
                "signing_pubkey" => pubkey = unq.to_string(),
                _ => {}
            }
        } else {
            let role = match key {
                "kernel" => ComponentRole::Kernel,
                "g-0s-init" | "init" => ComponentRole::Init,
                "svc-usb-core" => ComponentRole::Service,
                "ui-sbm" => ComponentRole::Ui,
                _ => ComponentRole::Driver,
            };
            let canonical = if key == "init" { "g-0s-init" } else { key };
            if val.contains("path") {
                let rel = extract_toml_field(val, "path").unwrap_or(".");
                let crate_dir = profile_path.parent().unwrap_or(Path::new(".")).join(rel);
                let target = format!("{arch}-unknown-none");
                let user_ld = root.join("base/link-user.ld");
                let rustflags = format!(
                    "-C link-arg=-T{} -C link-arg=-z -C link-arg=max-page-size=4096",
                    user_ld.display()
                );
                run_checked(
                    Command::new("cargo")
                        .env("RUSTFLAGS", rustflags)
                        .arg("build")
                        .arg("--manifest-path")
                        .arg(crate_dir.join("Cargo.toml"))
                        .args([
                            "--release",
                            "--features",
                            "bare-metal",
                            "--target",
                            &target,
                            "--bin",
                            canonical,
                        ]),
                    &format!("local override build {canonical}"),
                )?;
                let elf_path = crate_dir.join(format!("target/{target}/release/{canonical}"));
                components.push(PackComponent {
                    name: canonical.into(),
                    role,
                    path: elf_path,
                });
            } else {
                let ver = extract_toml_field(val, "version").unwrap_or("0.1.0");
                let sha = extract_toml_field(val, "sha256");
                let fetched = fetch_verified_component(
                    &registry, &arch, canonical, ver, sha, &pubkey, &cache_dir,
                )?;
                components.push(PackComponent {
                    name: canonical.into(),
                    role,
                    path: fetched,
                });
            }
        }
    }

    let budgets = Budgets::load(&root.join("oracles/budgets.toml"))?;
    let out_img = cache_dir.join(format!("g-0s-dev-{arch}.img"));
    let sum = pack_image(&arch, &components, &budgets, &out_img, 0x2027_CAFE)?;
    println!(
        "{{\"event\":\"forge_run_pack\",\"status\":\"pass\",\"bytes\":{},\"components\":{},\"assemble_ms\":{}}}",
        sum.total_bytes, sum.component_count, t0.elapsed().as_millis()
    );
    if arch == "aarch64" {
        run_tier3a(root, Some(&out_img))?;
    }
    println!(
        "{{\"event\":\"forge_run\",\"status\":\"pass\",\"total_ms\":{}}}",
        t0.elapsed().as_millis()
    );
    Ok(())
}

pub fn symbolicate_pc(elf_path: &Path, pc_hex: &str) -> String {
    for tool in ["llvm-addr2line", "addr2line"] {
        if let Ok(out) = Command::new(tool)
            .args(["-f", "-e"])
            .arg(elf_path)
            .arg(pc_hex)
            .output()
        {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout)
                    .trim()
                    .replace('\n', " @ ");
                if !s.is_empty() && !s.contains("??") {
                    return s;
                }
            }
        }
    }
    format!(
        "{}!{}",
        elf_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("elf"),
        pc_hex
    )
}

fn extract_toml_field<'a>(inline: &'a str, field: &str) -> Option<&'a str> {
    let idx = inline.find(field)?;
    let rest = &inline[idx + field.len()..];
    let q1 = rest.find('"')? + 1;
    let q2 = rest[q1..].find('"')?;
    Some(&rest[q1..q1 + q2])
}

fn extract_json_str<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{key}\":\"");
    let start = line.find(&pat)? + pat.len();
    let end = line[start..].find('"')?;
    Some(&line[start..start + end])
}

fn extract_json_u64(line: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\":");
    let start = line.find(&pat)? + pat.len();
    let digits: String = line[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}
