//! `denali check` as a process: exit codes and JSON on stdout.

use std::process::Command;

fn run(args: &[&str], config: &str) -> (i32, String) {
    let dir = std::env::temp_dir().join(format!(
        "denali-check-cli-{}-{}",
        std::process::id(),
        args.join("_").replace('-', "")
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("denali.toml");
    let config = config.replace("AUDIT", &dir.join("audit.jsonl").display().to_string());
    std::fs::write(&path, config).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_denali"))
        .arg("check")
        .arg("-c")
        .arg(&path)
        .args(args)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

const CLEAN: &str = "[server]\nlisten = \"0.0.0.0:29811\"\nupstream = \"http://127.0.0.1:29812\"\n[admin]\nlisten = \"127.0.0.1:29813\"\n[audit]\npath = \"AUDIT\"\n";

#[test]
fn exit_codes() {
    let (code, out) = run(&[], CLEAN);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("summary: "), "{out}");
    assert!(out.contains("0 warnings, 0 errors"), "{out}");

    let warn = format!("{CLEAN}[waf]\nmode = \"monitor\"\n");
    assert_eq!(run(&[], &warn).0, 0);
    let (code, out) = run(&["--strict"], &warn);
    assert_eq!(code, 1, "{out}");

    let broken = CLEAN.replace("http://127.0.0.1:29812", "ftp://nope");
    assert_eq!(run(&[], &broken).0, 2);
    assert_eq!(run(&["--strict"], &broken).0, 2);
}

#[test]
fn json_output() {
    let (code, out) = run(
        &["--json"],
        &format!("{CLEAN}[waf]\nmode = \"monitor\"\nblok_threshold = 3\n"),
    );
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&out).expect("stdout is JSON");
    assert_eq!(v["command"], "check");
    assert_eq!(v["summary"]["warn"], 2);
    let f = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["code"] == "unknown-key")
        .unwrap();
    assert_eq!(f["section"], "waf");
    assert!(
        f["message"]
            .as_str()
            .unwrap()
            .contains("did you mean `block_threshold`")
    );
}
