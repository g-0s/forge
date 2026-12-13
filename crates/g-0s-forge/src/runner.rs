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

fn run_capture(cmd: &mut Command, label: &str) -> Result<(bool, String, String), String> {
    let out = cmd
        .output()
        .map_err(|e| format!("{label}: failed to spawn: {e}"))?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

/// Writes the deterministic 1 MiB virtual NVMe disk image with magic sector 0
/// (`G-0S-NVME-SECTOR0-VERIFIED-2026`) and returns its expected lowercase hex CRC32C.
fn write_nvme_magic_disk(path: &Path) -> Result<String, String> {
    let mut disk = vec![0u8; 1024 * 1024];
    let magic = b"G-0S-NVME-SECTOR0-VERIFIED-2026";
    disk[..magic.len()].copy_from_slice(magic);
    for (i, b) in disk[magic.len()..512].iter_mut().enumerate() {
        *b = ((i.wrapping_mul(73).wrapping_add(0x5A)) & 0xFF) as u8;
    }
    let expected_nvme_crc32c = g_0s_abi::crc32c(&disk[..512]);
    let expected_nvme_hex = format!("0x{expected_nvme_crc32c:08x}");
    fs::write(path, &disk).map_err(|e| format!("write nvme raw: {e}"))?;
    Ok(expected_nvme_hex)
}

#[derive(Debug, Default)]
struct Tier3Telemetry {
    passed_summary: bool,
    boot_to_ui_us: u64,
    oracles_passed: usize,
    hw_el0_entries: u64,
    hw_svc_traps: u64,
    hw_ttbr0_or_cr3_switches: u64,
    hw_data_aborts_caught: u64,
    hw_v2_syscalls: Option<u64>,
    v2_syscalls_verified: Option<bool>,
    hw_restricted_exits: Option<u64>,
    linux_el0_guest_verified: Option<bool>,
    iommu_hw: String,
    nvme_crc1: String,
    nvme_crc2: String,
    nvme_serial: String,
    ui_fb_crc: String,
}

fn parse_tier3_jsonl(stdout_str: &str, drv_nvme_elf: &Path) -> Tier3Telemetry {
    let mut t = Tier3Telemetry {
        boot_to_ui_us: u64::MAX,
        ..Default::default()
    };

    for line in stdout_str.lines() {
        let l = line.trim();
        if l.starts_with('{') && l.ends_with('}') {
            println!("{l}");
            if l.contains("\"event\":\"oracle\"") && l.contains("\"status\":\"pass\"") {
                t.oracles_passed += 1;
            }
            if l.contains("\"event\":\"fault\"") {
                if let Some(pc) = extract_json_str(l, "pc") {
                    let sym = symbolicate_pc(drv_nvme_elf, pc);
                    println!(
                        "{{\"event\":\"symbolicate\",\"pc\":\"{pc}\",\"resolved\":\"{}\"}}",
                        sym.replace('"', "'")
                    );
                }
            }
            if l.contains("\"event\":\"summary\"") {
                if l.contains("\"status\":\"pass\"") {
                    t.passed_summary = true;
                }
                if let Some(us) = extract_json_u64(l, "boot_to_ui_us") {
                    t.boot_to_ui_us = us;
                }
                t.hw_el0_entries = extract_json_u64(l, "hw_el0_entries").unwrap_or(0);
                t.hw_svc_traps = extract_json_u64(l, "hw_svc_traps").unwrap_or(0);
                t.hw_ttbr0_or_cr3_switches =
                    extract_json_u64(l, "hw_ttbr0_or_cr3_switches").unwrap_or(0);
                t.hw_data_aborts_caught = extract_json_u64(l, "hw_data_aborts_caught").unwrap_or(0);
                t.hw_v2_syscalls = extract_json_u64(l, "hw_v2_syscalls");
                t.v2_syscalls_verified = extract_json_bool(l, "v2_syscalls_verified");
                t.hw_restricted_exits = extract_json_u64(l, "hw_restricted_exits");
                t.linux_el0_guest_verified = extract_json_bool(l, "linux_el0_guest_verified");
                t.iommu_hw = extract_json_str(l, "iommu_hw")
                    .unwrap_or("none")
                    .to_string();
                t.nvme_crc1 = extract_json_str(l, "nvme_sector0_crc32c")
                    .unwrap_or("")
                    .to_string();
                t.nvme_crc2 = extract_json_str(l, "nvme_respawn_crc32c")
                    .unwrap_or("")
                    .to_string();
                t.nvme_serial = extract_json_str(l, "nvme_serial").unwrap_or("").to_string();
                t.ui_fb_crc = extract_json_str(l, "ui_fb_crc32c")
                    .unwrap_or("")
                    .to_string();
            }
        }
    }

    t
}

fn is_nonzero_hex(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) else {
        return false;
    };
    !hex.is_empty() && u64::from_str_radix(hex, 16).ok().is_some_and(|v| v != 0)
}

fn tail_chars(s: &str, max_chars: usize) -> String {
    s.chars()
        .rev()
        .take(max_chars)
        .collect::<String>()
        .chars()
        .rev()
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn verify_tier3_telemetry(
    label: &str,
    t: &Tier3Telemetry,
    expected_nvme_hex: &str,
    min_data_aborts: u64,
    require_exact_six_oracles: bool,
    max_boot_to_ui_us: u64,
    raw_stdout: &str,
    raw_stderr: &str,
) -> Result<(), String> {
    let oracles_ok = if require_exact_six_oracles {
        t.oracles_passed == 6
    } else {
        t.oracles_passed >= 6
    };
    if !t.passed_summary || !oracles_ok {
        let stderr_note = if raw_stderr.trim().is_empty() {
            String::new()
        } else {
            format!(", stderr_tail={}", tail_chars(raw_stderr.trim(), 200))
        };
        return Err(format!(
            "{label} failed: summary_pass={}, oracles_passed={}, hw=({},{},{},{}), nvme=({},{},{},exp={expected_nvme_hex}), ui={}, raw_tail={}{stderr_note}",
            t.passed_summary,
            t.oracles_passed,
            t.hw_el0_entries,
            t.hw_svc_traps,
            t.hw_ttbr0_or_cr3_switches,
            t.hw_data_aborts_caught,
            t.nvme_serial,
            t.nvme_crc1,
            t.nvme_crc2,
            t.ui_fb_crc,
            tail_chars(raw_stdout, 320),
        ));
    }
    if t.hw_el0_entries < 4
        || t.hw_svc_traps < 100
        || t.hw_ttbr0_or_cr3_switches < 20
        || t.hw_data_aborts_caught < min_data_aborts
    {
        return Err(format!(
            "{label} hardware counter check failed: el0={}, svc={}, ttbr0_or_cr3={}, aborts={} (min {min_data_aborts})",
            t.hw_el0_entries,
            t.hw_svc_traps,
            t.hw_ttbr0_or_cr3_switches,
            t.hw_data_aborts_caught,
        ));
    }
    if t.nvme_serial != "G0SNVME01"
        || t.nvme_crc1 != expected_nvme_hex
        || t.nvme_crc2 != expected_nvme_hex
    {
        return Err(format!(
            "{label} real NVMe verification failed: serial={:?}, crc1={}, crc2={}, expected={expected_nvme_hex}",
            t.nvme_serial, t.nvme_crc1, t.nvme_crc2,
        ));
    }
    if !is_nonzero_hex(&t.ui_fb_crc) {
        return Err(format!(
            "{label} sbm-gfx framebuffer CRC32C invalid: {}",
            t.ui_fb_crc
        ));
    }
    if t.boot_to_ui_us > max_boot_to_ui_us {
        return Err(format!(
            "{label} boot_to_ui_us {} exceeded ceiling {max_boot_to_ui_us}",
            t.boot_to_ui_us
        ));
    }
    let v2_count = t.hw_v2_syscalls.unwrap_or(0);
    let v2_ok = t.v2_syscalls_verified.unwrap_or(false);
    if v2_count < 12 || !v2_ok {
        return Err(format!(
            "{label} V2 syscall verification failed: hw_v2_syscalls={:?} (min 12), v2_syscalls_verified={:?}",
            t.hw_v2_syscalls, t.v2_syscalls_verified
        ));
    }
    let restricted_exits = t.hw_restricted_exits.unwrap_or(0);
    let linux_guest_ok = t.linux_el0_guest_verified.unwrap_or(false);
    if restricted_exits < 4 || !linux_guest_ok {
        return Err(format!(
            "{label} restricted EL0 Linux guest verification failed: hw_restricted_exits={:?} (min 4), linux_el0_guest_verified={:?}",
            t.hw_restricted_exits, t.linux_el0_guest_verified
        ));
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
        let target = format!("{arch}-unknown-none");
        for name in g_0s_oracles::ZERO_UNSAFE_POLICY_CRATES {
            let elf = root.join(format!("base/target/{target}/release/{name}"));
            let max_bytes = budgets
                .v2_elf_max(name)
                .ok_or_else(|| format!("missing V2 ELF budget for {name}"))?;
            let rep = g_0s_oracles::inspect_elf(&elf, max_bytes, true)?;
            println!(
                "{{\"event\":\"v2_elf\",\"arch\":\"{arch}\",\"name\":\"{name}\",\"bytes\":{},\"max_bytes\":{},\"abi_hash\":\"{:#x}\"}}",
                rep.size_bytes, max_bytes, rep.meta.abi_schema_hash
            );
        }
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tier1V2Telemetry {
    pub sim_tests_passed: bool,
    pub base_tests_passed: bool,
    pub oracles_tests_passed: bool,
    pub oracles_audit_passed: bool,
    pub kernel_tests_passed: bool,
    pub elapsed_ms: u128,
}

impl Tier1V2Telemetry {
    pub fn passed(&self) -> bool {
        self.sim_tests_passed
            && self.base_tests_passed
            && self.oracles_tests_passed
            && self.oracles_audit_passed
            && self.kernel_tests_passed
    }

    pub fn to_jsonl(self) -> String {
        let status = if self.passed() { "pass" } else { "fail" };
        format!(
            "{{\"event\":\"tier1_v2\",\"status\":\"{}\",\"sim_tests_passed\":{},\"base_tests_passed\":{},\"oracles_tests_passed\":{},\"oracles_audit_passed\":{},\"kernel_tests_passed\":{},\"elapsed_ms\":{}}}",
            status,
            self.sim_tests_passed,
            self.base_tests_passed,
            self.oracles_tests_passed,
            self.oracles_audit_passed,
            self.kernel_tests_passed,
            self.elapsed_ms
        )
    }
}

fn count_cargo_test_results(stdout: &str) -> (usize, usize) {
    let mut passed = 0usize;
    let mut failed = 0usize;
    for line in stdout.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("test result:") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            for w in tokens.windows(2) {
                if w[1].starts_with("passed") {
                    if let Ok(n) = w[0].parse::<usize>() {
                        passed += n;
                    }
                } else if w[1].starts_with("failed") {
                    if let Ok(n) = w[0].parse::<usize>() {
                        failed += n;
                    }
                }
            }
        }
    }
    (passed, failed)
}

fn verify_tier1_dst_jsonl(stdout: &str, min_seeds: u64) -> bool {
    stdout.lines().any(|line| {
        let l = line.trim();
        l.starts_with('{')
            && l.ends_with('}')
            && l.contains("\"event\":\"tier1_dst\"")
            && l.contains("\"status\":\"pass\"")
            && extract_json_u64(l, "seeds").unwrap_or(0) >= min_seeds
    })
}

pub fn run_tier1(root: &Path, seeds: u64) -> Result<(), String> {
    run_checked(
        Command::new("cargo")
            .arg("run")
            .arg("--manifest-path")
            .arg(root.join("sim/Cargo.toml"))
            .args(["--release", "--", "tier1", "--seeds", &seeds.to_string()]),
        "tier1 dst",
    )?;
    run_tier1_v2_inner(root, false).map(|_| ())
}

fn run_cargo_test_checked(
    manifest: &Path,
    extra_args: &[&str],
    label: &str,
    errors: &mut Vec<String>,
) -> Result<bool, String> {
    let mut cmd = Command::new("cargo");
    cmd.arg("test").arg("--manifest-path").arg(manifest);
    cmd.args(extra_args);
    let (cmd_ok, out, err) = run_capture(&mut cmd, label)?;
    let (passed, failed) = count_cargo_test_results(&out);
    let ok = cmd_ok && passed > 0 && failed == 0;
    if !ok {
        let diag = if err.trim().is_empty() {
            out.trim()
        } else {
            err.trim()
        };
        errors.push(format!(
            "{label} failed (ok={cmd_ok}, passed={passed}, failed={failed}): {}",
            tail_chars(diag, 240).replace('\r', "").replace('\n', " ")
        ));
    }
    Ok(ok)
}

/// Tier 1-v2: Executes V2 `sim` unit + 10k-seed V1+V2 DST, `base` workspace tests across all V1/V2
/// crates, `oracles` unit + static zero-`unsafe` policy audit across `base`, and `kernel` unit tests.
pub fn run_tier1_v2(root: &Path) -> Result<(), String> {
    run_tier1_v2_inner(root, true).map(|_| ())
}

fn run_tier1_v2_inner(root: &Path, include_10k_dst: bool) -> Result<Tier1V2Telemetry, String> {
    let t0 = Instant::now();
    let mut errors = Vec::new();

    // (a) sim cargo test --release + 10,000-seed V1+V2 DST
    let sim_manifest = root.join("sim/Cargo.toml");
    let mut sim_ok = run_cargo_test_checked(
        &sim_manifest,
        &["--release"],
        "sim v2 cargo test --release",
        &mut errors,
    )?;
    if sim_ok && include_10k_dst {
        let (dst_cmd_ok, dst_out, dst_err) = run_capture(
            Command::new("cargo")
                .arg("run")
                .arg("--release")
                .arg("--manifest-path")
                .arg(&sim_manifest)
                .args(["--", "tier1", "--seeds", "10000"]),
            "sim v2 10000-seed dst",
        )?;
        for line in dst_out.lines() {
            let l = line.trim();
            if l.starts_with('{') && l.ends_with('}') {
                println!("{l}");
            }
        }
        sim_ok = dst_cmd_ok && verify_tier1_dst_jsonl(&dst_out, 10_000);
        if !sim_ok {
            let diag = if dst_err.trim().is_empty() {
                dst_out.trim()
            } else {
                dst_err.trim()
            };
            errors.push(format!(
                "sim 10000-seed DST failed (ok={dst_cmd_ok}): {}",
                tail_chars(diag, 240).replace('\r', "").replace('\n', " ")
            ));
        }
    }

    // (b) base cargo test --workspace (all V1 + V2 crates)
    let base_ok = run_cargo_test_checked(
        &root.join("base/Cargo.toml"),
        &["--workspace"],
        "base cargo test --workspace",
        &mut errors,
    )?;

    // (c) oracles cargo test + static zero-unsafe policy lint across base + full workspace audit
    let oracles_tests_ok = run_cargo_test_checked(
        &root.join("oracles/Cargo.toml"),
        &[],
        "oracles cargo test",
        &mut errors,
    )?;
    let mut oracles_audit_ok = true;
    for crate_name in g_0s_oracles::ZERO_UNSAFE_POLICY_CRATES {
        let crate_dir = root.join("base/crates").join(crate_name);
        if let Err(violations) = g_0s_oracles::check_zero_unsafe_crate(crate_name, &crate_dir) {
            oracles_audit_ok = false;
            errors.push(format!(
                "zero-unsafe lint {crate_name}: {}",
                violations.join("; ")
            ));
        }
    }
    match Budgets::load(&root.join("oracles/budgets.toml")) {
        Ok(budgets) => {
            let report = g_0s_oracles::audit_workspace(root, &budgets);
            if !report.violations.is_empty() {
                oracles_audit_ok = false;
                errors.push(format!(
                    "oracles workspace audit: {}",
                    report.violations.join("; ")
                ));
            }
        }
        Err(e) => {
            oracles_audit_ok = false;
            errors.push(format!("load budgets.toml: {e}"));
        }
    }

    // (d) kernel cargo test
    let kernel_ok = run_cargo_test_checked(
        &root.join("kernel/Cargo.toml"),
        &[],
        "kernel cargo test",
        &mut errors,
    )?;

    let telemetry = Tier1V2Telemetry {
        sim_tests_passed: sim_ok,
        base_tests_passed: base_ok,
        oracles_tests_passed: oracles_tests_ok,
        oracles_audit_passed: oracles_audit_ok,
        kernel_tests_passed: kernel_ok,
        elapsed_ms: t0.elapsed().as_millis(),
    };
    println!("{}", telemetry.to_jsonl());

    if !telemetry.passed() {
        return Err(format!("Tier 1-v2 verification failed: {}", errors.join("; ")));
    }
    Ok(telemetry)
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
    let expected_nvme_hex = write_nvme_magic_disk(&nvme_raw)?;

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
            format!(
                "if=pflash,format=raw,file={},snapshot=on",
                vars_fast.display()
            )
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

    let drv_nvme_elf = root.join("base/target/aarch64-unknown-none/release/drv-nvme");
    let t = parse_tier3_jsonl(&stdout_str, &drv_nvme_elf);

    if timed_out {
        return Err(format!(
            "Tier 3a QEMU exceeded 5 s hard watchdog timeout; tail={}",
            tail_chars(&stdout_str, 400)
        ));
    }
    verify_tier3_telemetry(
        "Tier 3a",
        &t,
        &expected_nvme_hex,
        1,
        false,
        budgets.aarch64_hvf_boot_to_ui_us_max,
        &stdout_str,
        "",
    )?;

    println!(
        "{{\"event\":\"tier3a_hvf\",\"status\":\"pass\",\"wall_ms\":{},\"boot_to_ui_us\":{},\"oracles_passed\":{},\"hw_el0_entries\":{},\"hw_svc_traps\":{},\"hw_ttbr0_or_cr3_switches\":{},\"hw_data_aborts_caught\":{},\"hw_v2_syscalls\":{},\"v2_syscalls_verified\":{},\"hw_restricted_exits\":{},\"linux_el0_guest_verified\":{},\"iommu_hw\":\"{}\",\"nvme_serial\":\"{}\",\"nvme_crc32c\":\"{}\",\"ui_fb_crc32c\":\"{}\"}}",
        t0.elapsed().as_millis(),
        t.boot_to_ui_us,
        t.oracles_passed,
        t.hw_el0_entries,
        t.hw_svc_traps,
        t.hw_ttbr0_or_cr3_switches,
        t.hw_data_aborts_caught,
        t.hw_v2_syscalls.unwrap_or(0),
        t.v2_syscalls_verified.unwrap_or(false),
        t.hw_restricted_exits.unwrap_or(0),
        t.linux_el0_guest_verified.unwrap_or(false),
        t.iommu_hw,
        t.nvme_serial,
        t.nvme_crc1,
        t.ui_fb_crc
    );
    Ok(())
}

/// Tier 3b: Non-interactive LAN x86_64 KVM verification (`~/.config/g-0s/hil.toml`) at full Tier 3a parity.
pub fn run_tier3b(root: &Path, remote_override: Option<&str>) -> Result<(), String> {
    let t0 = Instant::now();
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

    let budgets = Budgets::load(&root.join("oracles/budgets.toml"))?;
    let img = root.join("forge/target/g-0s-x86_64.img");
    let efi = root.join("forge/target/x86_64-unknown-uefi/release/g-0s-uefi-stub.efi");
    if !efi.exists() || !img.exists() {
        return Err("missing x86_64 UEFI stub or g-0s-x86_64.img; run Tier 0 first".into());
    }

    let pid = std::process::id();
    let nvme_name = format!("g-0s-nvme-x86-{pid}.raw");
    let nvme_raw = std::env::temp_dir().join(&nvme_name);
    let expected_nvme_hex = write_nvme_magic_disk(&nvme_raw)?;

    let scp_res = run_checked(
        Command::new("scp")
            .args(["-o", "BatchMode=yes"])
            .arg(&img)
            .arg(&efi)
            .arg(&nvme_raw)
            .arg(format!("{host}:/tmp/")),
        "scp x86_64 artifacts and NVMe image",
    );
    let _ = fs::remove_file(&nvme_raw);
    scp_res?;

    let remote_cmd = format!(
        "set -e; \
         ESP=/tmp/g-0s-esp-{pid}; \
         NVME=/tmp/{nvme_name}; \
         rm -rf \"$ESP\"; \
         mkdir -p \"$ESP/EFI/BOOT\" \"$ESP/EFI/G-0S\"; \
         cp /tmp/g-0s-uefi-stub.efi \"$ESP/EFI/BOOT/BOOTX64.EFI\"; \
         cp /tmp/g-0s-x86_64.img \"$ESP/EFI/G-0S/G-0S.IMG\"; \
         OVMF=\"\"; \
         for p in /usr/share/edk2/x64/OVMF.fd /usr/share/edk2/x64/OVMF.4m.fd /usr/share/ovmf/OVMF.fd /usr/share/OVMF/OVMF_CODE.fd /usr/share/edk2/ovmf/OVMF_CODE.fd; do \
           if [ -f \"$p\" ]; then OVMF=\"$p\"; break; fi; \
         done; \
         if [ -z \"$OVMF\" ]; then echo \"OVMF firmware not found\" >&2; rm -rf \"$ESP\" \"$NVME\"; exit 2; fi; \
         set +e; \
         timeout 15 qemu-system-x86_64 \
           -machine q35 \
           -enable-kvm \
           -cpu host \
           -m 512M \
           -nographic \
           -no-reboot \
           -nic none \
           -device ramfb \
           -device isa-debug-exit,iobase=0x501,iosize=4 \
           -bios \"$OVMF\" \
           -drive format=raw,file=fat:rw:\"$ESP\" \
           -drive if=none,id=nvme0,format=raw,file=\"$NVME\" \
           -device nvme,drive=nvme0,serial=G0SNVME01; \
         RC=$?; \
         rm -rf \"$ESP\" \"$NVME\"; \
         exit $RC"
    );

    let mut child = Command::new("ssh")
        .args(["-o", "BatchMode=yes", &host, &remote_cmd])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn ssh remote x86_64 KVM boot: {e}"))?;

    let stdout_handle = child.stdout.take().map(|mut out| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = out.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_handle = child.stderr.take().map(|mut err| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err.read_to_end(&mut buf);
            buf
        })
    });

    let deadline = Instant::now() + Duration::from_secs(20);
    let mut timed_out = false;
    let mut exit_code: Option<i32> = None;
    loop {
        if let Some(status) = child.try_wait().map_err(|e| format!("wait ssh: {e}"))? {
            exit_code = status.code();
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
    if exit_code == Some(124) {
        timed_out = true;
    }

    let stdout_bytes = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stdout_str = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr_str = String::from_utf8_lossy(&stderr_bytes).into_owned();

    let drv_nvme_elf = root.join("base/target/x86_64-unknown-none/release/drv-nvme");
    let t = parse_tier3_jsonl(&stdout_str, &drv_nvme_elf);

    if timed_out {
        return Err(format!(
            "Tier 3b KVM on {host} exceeded watchdog timeout; tail={}",
            tail_chars(&stdout_str, 400)
        ));
    }
    verify_tier3_telemetry(
        "Tier 3b",
        &t,
        &expected_nvme_hex,
        2,
        true,
        budgets.x86_kvm_boot_to_ui_us_max,
        &stdout_str,
        &stderr_str,
    )?;

    println!(
        "{{\"event\":\"tier3b_kvm\",\"status\":\"pass\",\"host\":\"{}\",\"wall_ms\":{},\"boot_to_ui_us\":{},\"oracles_passed\":{},\"hw_el0_entries\":{},\"hw_svc_traps\":{},\"hw_ttbr0_or_cr3_switches\":{},\"hw_data_aborts_caught\":{},\"hw_v2_syscalls\":{},\"v2_syscalls_verified\":{},\"hw_restricted_exits\":{},\"linux_el0_guest_verified\":{},\"iommu_hw\":\"{}\",\"nvme_serial\":\"{}\",\"nvme_crc32c\":\"{}\",\"ui_fb_crc32c\":\"{}\"}}",
        host,
        t0.elapsed().as_millis(),
        t.boot_to_ui_us,
        t.oracles_passed,
        t.hw_el0_entries,
        t.hw_svc_traps,
        t.hw_ttbr0_or_cr3_switches,
        t.hw_data_aborts_caught,
        t.hw_v2_syscalls.unwrap_or(0),
        t.v2_syscalls_verified.unwrap_or(false),
        t.hw_restricted_exits.unwrap_or(0),
        t.linux_el0_guest_verified.unwrap_or(false),
        t.iommu_hw,
        t.nvme_serial,
        t.nvme_crc1,
        t.ui_fb_crc
    );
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

fn extract_json_bool(line: &str, key: &str) -> Option<bool> {
    let pat = format!("\"{key}\":");
    let start = line.find(&pat)? + pat.len();
    let rest = line[start..].trim_start();
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_passing_jsonl(crc: &str, aborts: u64, ui_crc: &str) -> String {
        format!(
            concat!(
                "{{\"event\":\"oracle\",\"name\":\"oracle_kernel_read_trap\",\"status\":\"pass\",\"timer_ticks\":1,\"ns\":10}}\n",
                "{{\"event\":\"oracle\",\"name\":\"oracle_wx_enforcement\",\"status\":\"pass\",\"timer_ticks\":1,\"ns\":10}}\n",
                "{{\"event\":\"oracle\",\"name\":\"oracle_forged_cap\",\"status\":\"pass\",\"timer_ticks\":1,\"ns\":10}}\n",
                "{{\"event\":\"oracle\",\"name\":\"oracle_ipc_dos_immunity\",\"status\":\"pass\",\"timer_ticks\":1,\"ns\":10}}\n",
                "{{\"event\":\"oracle\",\"name\":\"oracle_driver_crash_recovery\",\"status\":\"pass\",\"timer_ticks\":1,\"ns\":10}}\n",
                "{{\"event\":\"oracle\",\"name\":\"oracle_ota_trial_rollback\",\"status\":\"pass\",\"timer_ticks\":1,\"ns\":10}}\n",
                "{{\"event\":\"summary\",\"status\":\"pass\",\"boot_to_ui_us\":12000,\"hw_el0_entries\":8,\"hw_svc_traps\":250,\"hw_ttbr0_or_cr3_switches\":40,\"hw_data_aborts_caught\":{aborts},\"nvme_serial\":\"G0SNVME01\",\"nvme_sector0_crc32c\":\"{crc}\",\"nvme_respawn_crc32c\":\"{crc}\",\"ui_fb_crc32c\":\"{ui_crc}\",\"hw_v2_syscalls\":15,\"v2_syscalls_verified\":true,\"hw_restricted_exits\":4,\"linux_el0_guest_verified\":true,\"iommu_hw\":\"none\"}}\n"
            ),
            aborts = aborts,
            crc = crc,
            ui_crc = ui_crc,
        )
    }

    #[test]
    fn nvme_disk_is_deterministic_1mib_with_magic_sector() {
        let p = std::env::temp_dir().join(format!("g-0s-nvme-test-{}.raw", std::process::id()));
        let crc = write_nvme_magic_disk(&p).expect("write magic disk");
        let bytes = fs::read(&p).expect("read magic disk");
        let _ = fs::remove_file(&p);
        assert_eq!(bytes.len(), 1024 * 1024);
        assert!(bytes.starts_with(b"G-0S-NVME-SECTOR0-VERIFIED-2026"));
        assert!(is_nonzero_hex(&crc));
    }

    #[test]
    fn tier3b_verification_enforces_all_parity_checks() {
        let crc = "0xdeadbeef";
        let raw = sample_passing_jsonl(crc, 2, "0x12345678");
        let t = parse_tier3_jsonl(&raw, Path::new("/nonexistent/drv-nvme"));
        assert!(verify_tier3_telemetry("Tier 3b", &t, crc, 2, true, 50_000, &raw, "").is_ok());

        // Fewer than 2 data aborts must fail Tier 3b
        let raw_one_abort = sample_passing_jsonl(crc, 1, "0x12345678");
        let t1 = parse_tier3_jsonl(&raw_one_abort, Path::new("/nonexistent/drv-nvme"));
        assert!(
            verify_tier3_telemetry("Tier 3b", &t1, crc, 2, true, 50_000, &raw_one_abort, "")
                .is_err()
        );

        // Zero UI framebuffer CRC (both "0x0" and "0x00000000") must fail
        for bad_ui in ["0x0", "0x00000000", ""] {
            let raw_bad_ui = sample_passing_jsonl(crc, 2, bad_ui);
            let tu = parse_tier3_jsonl(&raw_bad_ui, Path::new("/nonexistent/drv-nvme"));
            assert!(
                verify_tier3_telemetry("Tier 3b", &tu, crc, 2, true, 50_000, &raw_bad_ui, "")
                    .is_err()
            );
        }

        // Mismatched NVMe CRC must fail
        assert!(
            verify_tier3_telemetry("Tier 3b", &t, "0x11111111", 2, true, 50_000, &raw, "").is_err()
        );

        // V2 syscall & restricted EL0 Linux guest telemetry assertions
        assert_eq!(t.hw_v2_syscalls, Some(15));
        assert_eq!(t.v2_syscalls_verified, Some(true));
        assert_eq!(t.hw_restricted_exits, Some(4));
        assert_eq!(t.linux_el0_guest_verified, Some(true));
        assert_eq!(t.iommu_hw, "none");

        for (bad_from, bad_to) in [
            ("\"hw_v2_syscalls\":15", "\"hw_v2_syscalls\":11"),
            ("\"v2_syscalls_verified\":true", "\"v2_syscalls_verified\":false"),
            ("\"hw_restricted_exits\":4", "\"hw_restricted_exits\":3"),
            ("\"linux_el0_guest_verified\":true", "\"linux_el0_guest_verified\":false"),
        ] {
            let bad_raw = raw.replace(bad_from, bad_to);
            let tb = parse_tier3_jsonl(&bad_raw, Path::new("/nonexistent/drv-nvme"));
            assert!(
                verify_tier3_telemetry("Tier 3a", &tb, crc, 1, false, 50_000, &bad_raw, "").is_err(),
                "expected failure when replacing {bad_from} -> {bad_to}"
            );
        }
    }

    #[test]
    fn tier1_v2_telemetry_serializes_expected_jsonl() {
        let ok = Tier1V2Telemetry {
            sim_tests_passed: true,
            base_tests_passed: true,
            oracles_tests_passed: true,
            oracles_audit_passed: true,
            kernel_tests_passed: true,
            elapsed_ms: 42,
        };
        assert!(ok.passed());
        assert_eq!(
            ok.to_jsonl(),
            "{\"event\":\"tier1_v2\",\"status\":\"pass\",\"sim_tests_passed\":true,\"base_tests_passed\":true,\"oracles_tests_passed\":true,\"oracles_audit_passed\":true,\"kernel_tests_passed\":true,\"elapsed_ms\":42}"
        );

        let sim_fail = Tier1V2Telemetry {
            sim_tests_passed: false,
            base_tests_passed: true,
            oracles_tests_passed: true,
            oracles_audit_passed: true,
            kernel_tests_passed: true,
            elapsed_ms: 17,
        };
        assert!(!sim_fail.passed());
        assert_eq!(
            sim_fail.to_jsonl(),
            "{\"event\":\"tier1_v2\",\"status\":\"fail\",\"sim_tests_passed\":false,\"base_tests_passed\":true,\"oracles_tests_passed\":true,\"oracles_audit_passed\":true,\"kernel_tests_passed\":true,\"elapsed_ms\":17}"
        );
    }

    #[test]
    fn tier1_v2_parsers_verify_cargo_test_and_dst_jsonl() {
        let sample_ok = concat!(
            "running 3 tests\n",
            "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n",
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
        );
        assert_eq!(count_cargo_test_results(sample_ok), (3, 0));

        let sample_fail = "test result: FAILED. 7 passed; 1 failed; 0 ignored\n";
        assert_eq!(count_cargo_test_results(sample_fail), (7, 1));

        let dst_ok = "{\"event\":\"tier1_dst\",\"status\":\"pass\",\"seeds\":10000,\"elapsed_ms\":43}\n";
        assert!(verify_tier1_dst_jsonl(dst_ok, 10_000));
        assert!(!verify_tier1_dst_jsonl(dst_ok, 20_000));

        let dst_fail = "{\"event\":\"tier1_dst\",\"status\":\"fail\",\"seeds\":10000,\"elapsed_ms\":43}\n";
        assert!(!verify_tier1_dst_jsonl(dst_fail, 10_000));
    }
}
