#![deny(clippy::all)]

mod crypto;
mod pack;
mod registry;
mod runner;

use std::env;
use std::path::PathBuf;
use std::process;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TestTier {
    Tier0,
    Tier1,
    Tier1V2,
    Tier2,
    Tier3a,
    Tier3b,
    Tier4,
}

fn parse_test_tier(tier: &str) -> Result<TestTier, String> {
    match tier {
        "0" => Ok(TestTier::Tier0),
        "1" => Ok(TestTier::Tier1),
        "1-v2" => Ok(TestTier::Tier1V2),
        "2" => Ok(TestTier::Tier2),
        "3a" => Ok(TestTier::Tier3a),
        "3b" => Ok(TestTier::Tier3b),
        "4" => Ok(TestTier::Tier4),
        other => Err(format!("unknown tier: {other}")),
    }
}

fn parse_test_cli(args: &[String]) -> Result<(TestTier, Option<&str>), String> {
    let tier_str = flag_val(args, "--tier").unwrap_or("0");
    let tier = parse_test_tier(tier_str)?;
    let remote = flag_val(args, "--remote");
    Ok((tier, remote))
}

fn workspace_root() -> PathBuf {
    if let Ok(v) = env::var("G_0S_ROOT") {
        return PathBuf::from(v);
    }
    PathBuf::from("/Users/felg/gh/g-0s")
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: g-0s-forge <test --tier <0|1|1-v2|2|3a|3b|4> | publish --root <dir> | serve --root <dir> [--port 8787] | run --profile <toml> | pubkey | symbolicate --elf <p> --pc <hex> | hil-probe>");
        process::exit(2);
    }

    let root = workspace_root();
    let res = match args[1].as_str() {
        "pubkey" => {
            println!("ed25519:{}", crypto::dev_pubkey_hex());
            Ok(())
        }
        "test" => parse_test_cli(&args).and_then(|(tier, remote)| match tier {
            TestTier::Tier0 => runner::run_tier0(&root),
            TestTier::Tier1 => runner::run_tier1(&root, 10_000),
            TestTier::Tier1V2 => runner::run_tier1_v2(&root),
            TestTier::Tier2 => runner::run_tier2(&root),
            TestTier::Tier3a => runner::run_tier3a(&root, None),
            TestTier::Tier3b => runner::run_tier3b(&root, remote),
            TestTier::Tier4 => {
                println!("{{\"event\":\"tier4_hil\",\"status\":\"staged\",\"note\":\"Run ~/gh/g-0s/docs/run-bare-metal-test.sh manually when ready for physical x86_64 reboot\"}}");
                Ok(())
            }
        }),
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
            e.replace('"', "'").replace('\r', "").replace('\n', " ")
        );
        process::exit(1);
    }
}

fn flag_val<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    let idx = args.iter().position(|a| a == name)?;
    args.get(idx + 1).map(String::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn cli_parses_tier_1_v2_and_existing_tiers() {
        assert_eq!(
            parse_test_cli(&s(&["g-0s-forge", "test", "--tier", "1-v2"])),
            Ok((TestTier::Tier1V2, None))
        );
        assert_eq!(
            parse_test_cli(&s(&["g-0s-forge", "test", "--tier", "1"])),
            Ok((TestTier::Tier1, None))
        );
        assert_eq!(
            parse_test_cli(&s(&["g-0s-forge", "test"])),
            Ok((TestTier::Tier0, None))
        );
        assert_eq!(
            parse_test_cli(&s(&[
                "g-0s-forge",
                "test",
                "--tier",
                "3b",
                "--remote",
                "hil@x86"
            ])),
            Ok((TestTier::Tier3b, Some("hil@x86")))
        );
        assert!(parse_test_cli(&s(&["g-0s-forge", "test", "--tier", "99"])).is_err());
    }
}
