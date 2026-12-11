#![deny(clippy::all)]

mod crypto;
mod pack;
mod registry;
mod runner;

use std::env;
use std::path::PathBuf;
use std::process;

fn workspace_root() -> PathBuf {
    if let Ok(v) = env::var("G_0S_ROOT") {
        return PathBuf::from(v);
    }
    PathBuf::from("/Users/felg/gh/g-0s")
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: g-0s-forge <test --tier <0|1|2|3a|3b|4> | publish --root <dir> | serve --root <dir> [--port 8787] | run --profile <toml> | pubkey | symbolicate --elf <p> --pc <hex> | hil-probe>");
        process::exit(2);
    }

    let root = workspace_root();
    let res = match args[1].as_str() {
        "pubkey" => {
            println!("ed25519:{}", crypto::dev_pubkey_hex());
            Ok(())
        }
        "test" => {
            let tier = flag_val(&args, "--tier").unwrap_or("0");
            let remote = flag_val(&args, "--remote");
            match tier {
                "0" => runner::run_tier0(&root),
                "1" => runner::run_tier1(&root, 10_000),
                "2" => runner::run_tier2(&root),
                "3a" => runner::run_tier3a(&root, None),
                "3b" => runner::run_tier3b(&root, remote),
                "4" => {
                    println!("{{\"event\":\"tier4_hil\",\"status\":\"staged\",\"note\":\"Run ~/gh/g-0s/docs/run-bare-metal-test.sh manually when ready for physical x86_64 reboot\"}}");
                    Ok(())
                }
                other => Err(format!("unknown tier: {other}")),
            }
        }
        "publish" => {
            let reg_root = PathBuf::from(
                flag_val(&args, "--root").unwrap_or("/Users/felg/gh/g-0s/g-0s.github.io"),
            );
            let version = flag_val(&args, "--version").unwrap_or("0.1.0");
            registry::publish_registry(&root, &reg_root, version).map(|n| {
                println!(
                    "{{\"event\":\"publish\",\"status\":\"pass\",\"components\":{},\"root\":\"{}\"}}",
                    n,
                    reg_root.display()
                );
            })
        }
        "serve" => {
            let reg_root = PathBuf::from(
                flag_val(&args, "--root").unwrap_or("/Users/felg/gh/g-0s/g-0s.github.io"),
            );
            let port: u16 = flag_val(&args, "--port")
                .and_then(|s| s.parse().ok())
                .unwrap_or(8787);
            registry::serve_directory(&reg_root, port)
        }
        "run" => {
            let prof =
                PathBuf::from(flag_val(&args, "--profile").unwrap_or("profiles/sbm-recovery.toml"));
            runner::run_profile_dev_loop(&root, &prof)
        }
        "symbolicate" => {
            let elf = PathBuf::from(flag_val(&args, "--elf").unwrap_or(""));
            let pc = flag_val(&args, "--pc").unwrap_or("0x0");
            let sym = runner::symbolicate_pc(&elf, pc);
            println!("{{\"event\":\"symbolicate\",\"pc\":\"{pc}\",\"resolved\":\"{sym}\"}}");
            Ok(())
        }
        "hil-probe" => {
            let remote = flag_val(&args, "--remote");
            runner::run_tier3b(&root, remote)
        }
        other => Err(format!("unknown subcommand: {other}")),
    };

    if let Err(e) = res {
        println!(
            "{{\"event\":\"forge_error\",\"status\":\"fail\",\"error\":\"{}\"}}",
            e.replace('"', "'")
        );
        process::exit(1);
    }
}

fn flag_val<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    let idx = args.iter().position(|a| a == name)?;
    args.get(idx + 1).map(String::as_str)
}
