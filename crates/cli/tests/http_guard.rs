use std::fs;
use std::process::Command;

#[test]
fn demo_http_blocks_idor_extra_field_and_quota_overrun() {
    let bin = env!("CARGO_BIN_EXE_leak-fence");
    let out_file =
        std::env::temp_dir().join(format!("leak-fence-demo-http-{}.json", std::process::id()));
    let _ = fs::remove_file(&out_file);

    let output = Command::new(bin)
        .args(["demo-http", "--evidence-out", out_file.to_str().unwrap()])
        .output()
        .expect("run leak-fence demo-http");
    assert!(
        output.status.success(),
        "demo-http failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let raw = fs::read_to_string(&out_file).expect("evidence file written");
    let v: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");
    assert_eq!(v["all_passed"], true);
    assert!(v["before_leaked_bytes"].as_u64().unwrap() > 0);
    assert_eq!(v["after_leaked_bytes"], 0);
    assert_eq!(v["statuses"]["/allowed"], 200);
    assert_eq!(v["statuses"]["/idor"], 403);
    assert_eq!(v["statuses"]["/extra"], 403);
    assert_eq!(v["statuses"]["/scrape"], 429);
    let _ = fs::remove_file(&out_file);
}
