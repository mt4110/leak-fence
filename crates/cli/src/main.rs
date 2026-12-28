//! Policy, offline response, and local loopback HTTP guard checks using the
//! same validation code as the Worker.
mod http_guard;
use leak_fence_core::{
    Context, MAX_BODY_BYTES, MAX_RECORDS, Policy, inspect, valid_id, validate_policies,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read, Write};
use std::process::ExitCode;

const MAX_POLICIES_BYTES: usize = 131_072;
const MAX_CONTEXT_BYTES: usize = 1_700_000;

enum ReadFailure {
    Io,
    Limit,
}

fn bounded_file(path: &str, limit: usize) -> Result<Vec<u8>, ReadFailure> {
    if !std::fs::metadata(path)
        .map_err(|_| ReadFailure::Io)?
        .is_file()
    {
        return Err(ReadFailure::Io);
    }
    let file = File::open(path).map_err(|_| ReadFailure::Io)?;
    // Only regular files are supported; do not trust metadata length.
    if !file.metadata().map_err(|_| ReadFailure::Io)?.is_file() {
        return Err(ReadFailure::Io);
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ReadFailure::Io)?;
    if bytes.len() > limit {
        return Err(ReadFailure::Limit);
    }
    Ok(bytes)
}

fn policies_from(path: &str) -> Result<Vec<Policy>, &'static str> {
    let bytes = bounded_file(path, MAX_POLICIES_BYTES).map_err(|_| "policy_file")?;
    serde_json::from_slice(&bytes).map_err(|_| "policy_json")
}

fn policies(path: &str) -> Result<Vec<Policy>, &'static str> {
    let policies = policies_from(path)?;
    validate_policies(&policies).map_err(|_| "configuration")?;
    Ok(policies)
}

fn explain_policies(policies: &[Policy]) -> Option<(Option<usize>, &'static str)> {
    if policies.is_empty() {
        return Some((None, "empty_policies"));
    }
    if policies.len() > 128 {
        return Some((None, "too_many_policies"));
    }
    let mut ids = BTreeSet::new();
    let mut groups = BTreeMap::new();
    for (idx, p) in policies.iter().enumerate() {
        if !valid_id(&p.id) {
            return Some((Some(idx), "invalid_contract_id"));
        }
        if !valid_id(&p.budget_group) {
            return Some((Some(idx), "invalid_budget_group"));
        }
        if !valid_id(&p.permission) {
            return Some((Some(idx), "invalid_permission"));
        }
        if !valid_id(&p.tenant_field) {
            return Some((Some(idx), "invalid_tenant_field"));
        }
        if !valid_id(&p.id_field) {
            return Some((Some(idx), "invalid_id_field"));
        }
        if p.tenant_field == p.id_field {
            return Some((Some(idx), "duplicate_tenant_and_id_field"));
        }
        if p.fields.len() > 128 {
            return Some((Some(idx), "too_many_fields"));
        }
        if !p.fields.iter().all(|s| valid_id(s)) {
            return Some((Some(idx), "invalid_field_name"));
        }
        if !p.fields.contains(&p.tenant_field) {
            return Some((Some(idx), "tenant_field_not_in_fields"));
        }
        if !p.fields.contains(&p.id_field) {
            return Some((Some(idx), "id_field_not_in_fields"));
        }
        if !(1..=MAX_RECORDS).contains(&p.max_records) {
            return Some((Some(idx), "invalid_max_records"));
        }
        if !(1..=MAX_BODY_BYTES).contains(&p.max_bytes) {
            return Some((Some(idx), "invalid_max_bytes"));
        }
        if !(1..=1_000_000_000).contains(&p.daily_records) {
            return Some((Some(idx), "invalid_daily_records"));
        }
        if !(1..=1_000_000_000_000).contains(&p.daily_bytes) {
            return Some((Some(idx), "invalid_daily_bytes"));
        }
        if !ids.insert(&p.id) {
            return Some((Some(idx), "duplicate_contract_id"));
        }
        let limits = (p.daily_records, p.daily_bytes);
        if groups
            .insert(&p.budget_group, limits)
            .is_some_and(|old| old != limits)
        {
            return Some((Some(idx), "budget_group_limit_mismatch"));
        }
    }
    None
}

fn init_policy(args: &[&str]) -> ExitCode {
    let mut sample_path: Option<&str> = None;
    let mut contract = "sample.resource";
    let mut permission = "resource:read";
    let mut tenant_field: Option<&str> = None;
    let mut id_field: Option<&str> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--contract" => {
                let Some(v) = args.get(i + 1) else {
                    return failure("usage");
                };
                contract = v;
                i += 2;
            }
            "--permission" => {
                let Some(v) = args.get(i + 1) else {
                    return failure("usage");
                };
                permission = v;
                i += 2;
            }
            "--tenant-field" => {
                let Some(v) = args.get(i + 1) else {
                    return failure("usage");
                };
                tenant_field = Some(v);
                i += 2;
            }
            "--id-field" => {
                let Some(v) = args.get(i + 1) else {
                    return failure("usage");
                };
                id_field = Some(v);
                i += 2;
            }
            arg if arg.starts_with('-') => return failure("usage"),
            arg => {
                if sample_path.is_some() {
                    return failure("usage");
                }
                sample_path = Some(arg);
                i += 1;
            }
        }
    }

    let Some(sample_path) = sample_path else {
        return failure("usage");
    };
    if !valid_id(contract) || !valid_id(permission) {
        return failure("configuration");
    }
    let bytes = match bounded_file(sample_path, MAX_BODY_BYTES) {
        Ok(b) => b,
        Err(ReadFailure::Limit) => return failure("byte_limit"),
        Err(ReadFailure::Io) => return failure("sample_file"),
    };
    let value: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(_) => return failure("sample_json"),
    };
    let records: Vec<&serde_json::Map<String, serde_json::Value>> = match &value {
        serde_json::Value::Object(map) => vec![map],
        serde_json::Value::Array(items) => {
            if items.is_empty() || items.len() > MAX_RECORDS {
                return failure("sample_records");
            }
            let mut list = Vec::with_capacity(items.len());
            for item in items {
                let Some(map) = item.as_object() else {
                    return failure("sample_json");
                };
                list.push(map);
            }
            list
        }
        _ => return failure("sample_json"),
    };

    let mut fields = BTreeSet::new();
    for map in &records {
        for (k, v) in *map {
            if v.is_array() || v.is_object() {
                return failure("nested_value_not_supported");
            }
            if !valid_id(k) {
                return failure("invalid_field_name");
            }
            fields.insert(k.clone());
            if fields.len() > 128 {
                return failure("too_many_fields");
            }
        }
    }

    let resolved_tenant = match tenant_field {
        Some(tf) => {
            if !valid_id(tf) || !fields.contains(tf) {
                return failure("tenant_field_not_in_sample");
            }
            tf.to_string()
        }
        None => {
            if fields.contains("tenant_id") {
                "tenant_id".to_string()
            } else if fields.contains("tenant") {
                "tenant".to_string()
            } else {
                return failure("missing_tenant_field");
            }
        }
    };
    let resolved_id = match id_field {
        Some(idf) => {
            if !valid_id(idf) || !fields.contains(idf) {
                return failure("id_field_not_in_sample");
            }
            idf.to_string()
        }
        None => {
            if fields.contains("id") {
                "id".to_string()
            } else {
                return failure("missing_id_field");
            }
        }
    };
    if resolved_tenant == resolved_id {
        return failure("duplicate_tenant_and_id_field");
    }

    let budget_group = if contract.len() + "-read".len() <= 128 {
        format!("{contract}-read")
    } else {
        contract.to_string()
    };
    let max_records = records.len().clamp(10, MAX_RECORDS);
    let max_bytes = (bytes.len().saturating_mul(2)).clamp(4096, MAX_BODY_BYTES);
    let daily_records = (max_records as u64).saturating_mul(10);
    let daily_bytes = (max_bytes as u64).saturating_mul(10);

    let draft = serde_json::json!([{
        "id": contract,
        "budget_group": budget_group,
        "permission": permission,
        "fields": fields.into_iter().collect::<Vec<_>>(),
        "tenant_field": resolved_tenant,
        "id_field": resolved_id,
        "max_records": max_records,
        "max_bytes": max_bytes,
        "daily_records": daily_records,
        "daily_bytes": daily_bytes,
    }]);

    let Ok(parsed) = serde_json::from_value::<Vec<Policy>>(draft.clone()) else {
        return failure("configuration");
    };
    if validate_policies(&parsed).is_err() {
        return failure("configuration");
    }
    let Ok(pretty) = serde_json::to_string_pretty(&draft) else {
        return failure("configuration");
    };
    let mut stdout = io::stdout().lock();
    if writeln!(stdout, "{pretty}").is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn output(value: serde_json::Value, code: u8) -> ExitCode {
    // Serialize only fixed reason codes and counts, never parser errors or input.
    let mut stdout = io::stdout().lock();
    if writeln!(stdout, "{value}").is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::from(code)
}

fn failure(reason: &str) -> ExitCode {
    output(serde_json::json!({"error": reason}), 1)
}

fn denied(reason: &str) -> ExitCode {
    output(
        serde_json::json!({
            "content_check": "denied", "budget_check": "not_performed", "error": reason
        }),
        2,
    )
}

fn demo() -> ExitCode {
    let policies: Vec<Policy> = match serde_json::from_slice::<Vec<Policy>>(include_bytes!(
        "../../../examples/contracts.json"
    )) {
        Ok(policies) if validate_policies(&policies).is_ok() => policies,
        _ => return failure("demo_configuration"),
    };
    let context: Context =
        match serde_json::from_slice(include_bytes!("../../../examples/inspection/context.json")) {
            Ok(context) => context,
            Err(_) => return failure("demo_configuration"),
        };
    let checks: [(&str, &[u8], &str); 3] = [
        (
            "allowed",
            include_bytes!("../../../examples/inspection/allowed.json"),
            "passed",
        ),
        (
            "foreign_tenant",
            include_bytes!("../../../examples/inspection/foreign-tenant.json"),
            "tenant_mismatch",
        ),
        (
            "extra_field",
            include_bytes!("../../../examples/inspection/extra-field.json"),
            "unapproved_field",
        ),
    ];
    let mut results = Vec::new();
    for (scenario, body, expected) in checks {
        let actual = match inspect(body, &policies[0], &context) {
            Ok(_) => "passed",
            Err(reason) => reason.code(),
        };
        if actual != expected {
            return failure("demo_failed");
        }
        results.push(serde_json::json!({"scenario": scenario, "result": actual}));
    }
    output(
        serde_json::json!({
            "demo": "passed", "checks": results, "budget_check": "not_performed", "network": "not_used"
        }),
        0,
    )
}

fn bounded_file_str(path: &str, limit: usize) -> Result<Vec<u8>, &'static str> {
    bounded_file(path, limit).map_err(|err| match err {
        ReadFailure::Io => "file_read",
        ReadFailure::Limit => "byte_limit",
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["--version" | "-V"] => {
            let text = format!("leak-fence {}\n", env!("CARGO_PKG_VERSION"));
            if io::stdout().write_all(text.as_bytes()).is_err() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        [] | ["help" | "--help" | "-h"] => {
            let text = "LeakFence: policy, response, and local HTTP guard checks / ローカル設定・応答・HTTPゲート検査\n\
                leak-fence check <policies.json> [--explain]\n\
                leak-fence init <sample.json> [--contract <id>] [--permission <perm>] [--tenant-field <key>] [--id-field <key>]\n\
                leak-fence inspect <policies.json> <contract> <context.json> <response.json>\n\
                leak-fence http-guard --listen 127.0.0.1:0 --upstream <host:port> --policies <policies.json> --contract <id> --context <context.json> [--max-requests N] [--ready-file FILE] [--evidence-out FILE]\n\
                leak-fence demo\n\
                leak-fence demo-http [--evidence-out FILE]\n\
                inspect does NOT enforce or reserve daily quotas; http-guard and demo-http enforce content + in-process daily quotas on loopback.\n\
                Exit: 0 passed, 2 content denied, 1 configuration/file/usage failure.\n";
            if io::stdout().write_all(text.as_bytes()).is_err() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        ["demo"] => demo(),
        ["demo-http", rest @ ..] => http_guard::run_demo_http(rest),
        ["http-guard", rest @ ..] => http_guard::run_http_guard(rest, policies, bounded_file_str),
        ["check", path] => match policies(path) {
            Ok(policies) => output(
                serde_json::json!({"configuration": "valid", "contracts": policies.len()}),
                0,
            ),
            Err(reason) => failure(reason),
        },
        ["check", path, "--explain"] => match policies_from(path) {
            Ok(policies) => match validate_policies(&policies) {
                Ok(()) => output(
                    serde_json::json!({"configuration": "valid", "contracts": policies.len()}),
                    0,
                ),
                Err(_) => match explain_policies(&policies) {
                    Some((index, reason)) => output(
                        serde_json::json!({"error": "configuration", "index": index, "reason": reason}),
                        1,
                    ),
                    None => failure("configuration"),
                },
            },
            Err(reason) => failure(reason),
        },
        ["init", rest @ ..] => init_policy(rest),
        ["inspect", path, contract, context_path, body_path] => {
            let policies = match policies(path) {
                Ok(policies) => policies,
                Err(reason) => return failure(reason),
            };
            let Some(policy) = policies.iter().find(|p| p.id == *contract) else {
                return denied("unconfigured_contract");
            };
            let context = match bounded_file(context_path, MAX_CONTEXT_BYTES) {
                Ok(bytes) => match serde_json::from_slice::<Context>(&bytes) {
                    Ok(context) => context,
                    Err(_) => return failure("context_json"),
                },
                Err(_) => return failure("context_file"),
            };
            let body = match bounded_file(body_path, MAX_BODY_BYTES) {
                Ok(body) => body,
                Err(ReadFailure::Limit) => return denied("byte_limit"),
                Err(ReadFailure::Io) => return failure("response_file"),
            };
            match inspect(&body, policy, &context) {
                Ok(cost) => output(
                    serde_json::json!({
                        "content_check": "passed", "budget_check": "not_performed", "cost": cost
                    }),
                    0,
                ),
                Err(reason) => denied(reason.code()),
            }
        }
        _ => failure("usage"),
    }
}
