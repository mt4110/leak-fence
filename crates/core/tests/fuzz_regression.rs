use leak_fence_core::{
    CHARGE_SQL, CREATE_BUDGET_SQL, Context, Cost, Denied, MAX_BODY_BYTES, MAX_RECORDS, Policy,
    charge_daily_budget, check_authority_boundary, check_authority_boundary_bytes,
    check_body_size_cap, inspect, merge_content_length, merge_content_length_bytes,
    parse_chunk_size_hex, parse_chunk_size_hex_bytes, parse_content_length,
    parse_content_length_bytes, valid_id, valid_id_bytes, validate_http_framing,
};

const FUZZ_SEED: u64 = 0x5EED_F022_1919_0002;
const DEFAULT_ITERS: usize = 2_500;
const MAX_ITERS: usize = 100_000;

struct XorShift64Star {
    state: u64,
}

impl XorShift64Star {
    fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 1 } else { seed },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn mutate_bytes(&mut self, base: &[u8], max_len: usize) -> Vec<u8> {
        let mut buf = base.to_vec();
        let ops = 1 + self.next_usize(4);
        for _ in 0..ops {
            match self.next_usize(6) {
                0 if !buf.is_empty() => {
                    let idx = self.next_usize(buf.len());
                    buf[idx] ^= 1u8 << self.next_usize(8);
                }
                1 if buf.len() < max_len => {
                    let idx = self.next_usize(buf.len() + 1);
                    let interesting = [
                        0x00, b'\r', b'\n', b'\t', b' ', b';', b',', b'+', b'-', b'"', b'\\', b'{',
                        b'}', b'[', b']', 0x7f, 0xc2, 0x80, 0x9f, 0xff,
                    ];
                    let b = if self.next_bool() {
                        interesting[self.next_usize(interesting.len())]
                    } else {
                        self.next_u64() as u8
                    };
                    buf.insert(idx, b);
                }
                2 if !buf.is_empty() => {
                    let idx = self.next_usize(buf.len());
                    buf.remove(idx);
                }
                3 if buf.len() < max_len => {
                    let repeat_len = 1 + self.next_usize(32);
                    let b = self.next_u64() as u8;
                    for _ in 0..repeat_len {
                        if buf.len() >= max_len {
                            break;
                        }
                        buf.push(b);
                    }
                }
                4 if buf.len() > 2 => {
                    let start = self.next_usize(buf.len());
                    let end = start + self.next_usize(buf.len() - start);
                    buf.drain(start..end);
                }
                _ => {
                    let len = self.next_usize(max_len.min(256) + 1);
                    buf.clear();
                    for _ in 0..len {
                        buf.push(self.next_u64() as u8);
                    }
                }
            }
        }
        buf
    }
}

fn fuzz_iters() -> usize {
    std::env::var("VEIL_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .map(|n| n.clamp(1, MAX_ITERS))
        .unwrap_or(DEFAULT_ITERS)
}

fn baseline_policy() -> Policy {
    serde_json::from_str(
        r#"{
            "id": "customers",
            "budget_group": "customers",
            "permission": "read",
            "fields": ["id", "tenant_id", "name"],
            "tenant_field": "tenant_id",
            "id_field": "id",
            "max_records": 4,
            "max_bytes": 512,
            "daily_records": 100,
            "daily_bytes": 10000
        }"#,
    )
    .expect("valid baseline policy")
}

fn baseline_context() -> Context {
    serde_json::from_str(
        r#"{
            "principal": "alice",
            "tenant": "acme",
            "permission": "read",
            "record_ids": ["1", "2", "3"]
        }"#,
    )
    .expect("valid baseline context")
}

#[test]
fn curated_http_smuggling_and_parser_attacks_fail_closed() {
    // Content-Length smuggling & malformed numeric values
    let bad_cl: &[&[u8]] = &[
        b"",
        b"   ",
        b"\t\t",
        b"+10",
        b"-1",
        b"0x10",
        b"10, 10",
        b"10 20",
        b"10\r\n",
        b"10\n",
        b"10\0",
        b"10;ext=1",
        b"18446744073709551616",
        b"999999999999999999999999999999999999",
        b"\xff\xfe",
        b"1\xc2\x80",
    ];
    for raw in bad_cl {
        assert!(
            parse_content_length_bytes(raw).is_err(),
            "expected invalid Content-Length to fail closed: {raw:?}"
        );
        if let Ok(s) = std::str::from_utf8(raw) {
            assert!(parse_content_length(s).is_err());
        }
    }

    // Duplicate Content-Length (CL-CL smuggling) must always fail closed
    assert_eq!(
        merge_content_length(Some(10), "10"),
        Err("duplicate_content_length")
    );
    assert_eq!(
        merge_content_length(Some(0), "10"),
        Err("duplicate_content_length")
    );
    assert_eq!(
        merge_content_length_bytes(Some(1), b"1"),
        Err("duplicate_content_length")
    );
    assert_eq!(merge_content_length(None, " 42\t"), Ok(42));

    // CL-TE conflicting framing and byte-limit enforcement
    assert_eq!(
        validate_http_framing(Some(0), true, MAX_BODY_BYTES),
        Err("conflicting_framing")
    );
    assert_eq!(
        validate_http_framing(Some(128), true, MAX_BODY_BYTES),
        Err("conflicting_framing")
    );
    assert_eq!(
        validate_http_framing(Some(MAX_BODY_BYTES + 1), false, MAX_BODY_BYTES),
        Err("byte_limit")
    );
    assert_eq!(validate_http_framing(None, true, MAX_BODY_BYTES), Ok(None));

    // Chunk-size hex smuggling, overflow, and byte cap
    let bad_chunks: &[&[u8]] = &[
        b"",
        b"   ",
        b";chunk-ext=1",
        b"+a",
        b"-a",
        b"0x10",
        b"10\r\n",
        b"10\0",
        b"1g",
        b"fffffffffffffffff",
        b"10000000000000000",
        b"\xff",
    ];
    for raw in bad_chunks {
        assert!(
            parse_chunk_size_hex_bytes(raw, MAX_BODY_BYTES).is_err(),
            "expected invalid chunk size to fail closed: {raw:?}"
        );
        if let Ok(s) = std::str::from_utf8(raw) {
            assert!(parse_chunk_size_hex(s, MAX_BODY_BYTES).is_err());
        }
    }
    assert_eq!(parse_chunk_size_hex("100", 16), Err("byte_limit"));
    assert_eq!(parse_chunk_size_hex("1a;ext=val", 64), Ok(26));
}

#[test]
fn curated_identifier_authority_cap_and_inspect_attacks_fail_closed() {
    let long_id = "a".repeat(129);
    let bad_ids: &[&[u8]] = &[
        b"",
        long_id.as_bytes(),
        b"alice\0bob",
        b"alice\r\nbob",
        b"alice\nbob",
        b"alice\tbob",
        b"alice\x7fbob",
        b"alice\xc2\x80bob",
        b"alice\xc2\x85bob",
        b"alice\xc2\x9fbob",
    ];
    for raw in bad_ids {
        assert!(
            !valid_id_bytes(raw),
            "expected invalid identifier to fail closed: {raw:?}"
        );
        if let Ok(s) = std::str::from_utf8(raw) {
            assert!(!valid_id(s));
        }
    }

    assert_eq!(
        check_authority_boundary("", "acme", "read", "read", 1),
        Err(Denied::Unauthorized)
    );
    assert_eq!(
        check_authority_boundary("alice", "acme\r\n", "read", "read", 1),
        Err(Denied::Unauthorized)
    );
    assert_eq!(
        check_authority_boundary("alice", "acme", "write", "read", 1),
        Err(Denied::Unauthorized)
    );
    assert_eq!(
        check_authority_boundary("alice", "acme", "read", "read", MAX_RECORDS + 1),
        Err(Denied::Unauthorized)
    );

    assert_eq!(check_body_size_cap(0, 0), Err(Denied::ByteLimit));
    assert_eq!(
        check_body_size_cap(1, MAX_BODY_BYTES + 1),
        Err(Denied::ByteLimit)
    );
    assert_eq!(check_body_size_cap(101, 100), Err(Denied::ByteLimit));

    // Daily budget overflow protection
    assert!(
        charge_daily_budget(
            u64::MAX,
            0,
            Cost {
                records: 1,
                bytes: 0
            },
            u64::MAX,
            u64::MAX,
        )
        .is_err()
    );
    assert!(
        charge_daily_budget(
            0,
            u64::MAX,
            Cost {
                records: 0,
                bytes: 1
            },
            u64::MAX,
            u64::MAX,
        )
        .is_err()
    );

    // Crafted inspect payloads
    let policy = baseline_policy();
    let ctx = baseline_context();
    let bad_bodies: &[&[u8]] = &[
        b"",
        b"\0",
        b"\xff\xfe\xfd",
        br#"{"id":"1","\u0069d":"2","tenant_id":"acme"}"#,
        br#"{"id":"1","tenant_id":"other","name":"ok"}"#,
        br#"{"id":"999","tenant_id":"acme","name":"ok"}"#,
        br#"{"id":"1","tenant_id":"acme","extra":"leak"}"#,
        br#"{"id":"1","tenant_id":"acme","name":["nested"]}"#,
        br#"{"id":"1","tenant_id":"acme","name":{"nested":true}}"#,
        br#"{"id":"1","tenant_id":"acme"}{"id":"2","tenant_id":"acme"}"#,
    ];
    for body in bad_bodies {
        assert!(
            inspect(body, &policy, &ctx).is_err(),
            "expected crafted payload to fail closed: {body:?}"
        );
    }

    assert!(!CHARGE_SQL.is_empty());
    assert!(!CREATE_BUDGET_SQL.is_empty());
}

#[test]
fn deterministic_fuzz_regression_zero_panics() {
    let iters = fuzz_iters();
    let mut rng = XorShift64Star::new(FUZZ_SEED);
    let policy = baseline_policy();
    let ctx = baseline_context();

    let cl_seeds: &[&[u8]] = &[
        b"0",
        b" 12345\t",
        b"+123",
        b"-1",
        b"18446744073709551615",
        b"18446744073709551616",
        b"12\r\n34",
        b"12, 34",
        b"12\0",
        b"deadbeef",
    ];
    let chunk_seeds: &[&[u8]] = &[
        b"0",
        b"1a;ext=1",
        b" \tDEADbeef\t ;foo=bar",
        b"ffffffffffffffff",
        b"10000000000000000",
        b";only-ext",
        b"0x10",
        b"-1",
        b"a\r\nb",
        b"a\0b",
    ];
    let id_seeds: &[&[u8]] = &[
        b"alice",
        b"tenant-01",
        b"",
        b"alice\0",
        b"alice\r\n",
        b"alice\xc2\x80",
        b"alice\xc2\x9f",
        b"alice\x7f",
    ];
    let json_seeds: &[&[u8]] = &[
        br#"{"id":"1","tenant_id":"acme","name":"ok"}"#,
        br#"[{"id":"1","tenant_id":"acme"},{"id":"2","tenant_id":"acme"}]"#,
        br#"{"id":"1","\u0069d":"2","tenant_id":"acme"}"#,
        br#"{"id":"1","tenant_id":"acme","name":{"a":[1,2,3]}}"#,
        b"[]",
        b"{}",
        b"null",
        b"\xff\x00\xfe",
    ];

    for _ in 0..iters {
        // 1. Content-Length and merge_content_length
        let cl_base = cl_seeds[rng.next_usize(cl_seeds.len())];
        let cl_mut = rng.mutate_bytes(cl_base, 64);
        let cl_res = parse_content_length_bytes(&cl_mut);
        if let Ok(s) = std::str::from_utf8(&cl_mut) {
            assert_eq!(parse_content_length(s), cl_res);
        }
        let existing = if rng.next_bool() {
            Some(rng.next_usize(MAX_BODY_BYTES.saturating_mul(2)))
        } else {
            None
        };
        let merged = merge_content_length_bytes(existing, &cl_mut);
        if existing.is_some() {
            assert!(merged.is_err());
        }
        if let Ok(s) = std::str::from_utf8(&cl_mut) {
            assert_eq!(merge_content_length(existing, s), merged);
        }

        // 2. Chunk size hex
        let chunk_base = chunk_seeds[rng.next_usize(chunk_seeds.len())];
        let chunk_mut = rng.mutate_bytes(chunk_base, 64);
        let max_body = rng.next_usize(MAX_BODY_BYTES + 1024);
        let chunk_res = parse_chunk_size_hex_bytes(&chunk_mut, max_body);
        if let Ok(len) = chunk_res {
            assert!(len <= max_body);
        }
        if let Ok(s) = std::str::from_utf8(&chunk_mut) {
            assert_eq!(parse_chunk_size_hex(s, max_body), chunk_res);
        }

        // 3. HTTP framing
        let is_chunked = rng.next_bool();
        let framing_cl = if rng.next_bool() {
            Some(rng.next_usize(MAX_BODY_BYTES + 4096))
        } else {
            None
        };
        let framing_res = validate_http_framing(framing_cl, is_chunked, max_body);
        if is_chunked && framing_cl.is_some() {
            assert_eq!(framing_res, Err("conflicting_framing"));
        }
        if let Ok(Some(len)) = framing_res {
            assert!(len <= max_body);
        }

        // 4. Identifiers & authority boundary
        let p_seed = id_seeds[rng.next_usize(id_seeds.len())];
        let p_mut = rng.mutate_bytes(p_seed, 160);
        let t_seed = id_seeds[rng.next_usize(id_seeds.len())];
        let t_mut = rng.mutate_bytes(t_seed, 160);
        let perm_mut = rng.mutate_bytes(b"read", 32);
        let rec_count = rng.next_usize(MAX_RECORDS + 32);
        let p_ok = valid_id_bytes(&p_mut);
        if p_mut.is_empty() || p_mut.len() > 128 {
            assert!(!p_ok);
        }
        if let Ok(s) = std::str::from_utf8(&p_mut) {
            assert_eq!(valid_id(s), p_ok);
        }
        let auth_res =
            check_authority_boundary_bytes(&p_mut, &t_mut, &perm_mut, b"read", rec_count);
        if !p_ok || !valid_id_bytes(&t_mut) || perm_mut != b"read" || rec_count > MAX_RECORDS {
            assert_eq!(auth_res, Err(Denied::Unauthorized));
        }

        // 5. Body size cap
        let body_len = rng.next_usize(MAX_BODY_BYTES + 4096);
        let max_bytes = rng.next_usize(MAX_BODY_BYTES + 4096);
        let cap_res = check_body_size_cap(body_len, max_bytes);
        if max_bytes == 0 || max_bytes > MAX_BODY_BYTES || body_len > max_bytes {
            assert_eq!(cap_res, Err(Denied::ByteLimit));
        } else {
            assert_eq!(cap_res, Ok(()));
        }

        // 6. Budget accounting
        let used_r = rng.next_u64();
        let used_b = rng.next_u64();
        let cost = Cost {
            records: rng.next_u64() % 1024,
            bytes: rng.next_u64() % 65_536,
        };
        let lim_r = rng.next_u64();
        let lim_b = rng.next_u64();
        if let Ok((nr, nb)) = charge_daily_budget(used_r, used_b, cost, lim_r, lim_b) {
            assert!(nr <= lim_r);
            assert!(nb <= lim_b);
            assert!(nr >= used_r);
            assert!(nb >= used_b);
        }

        // 7. Full inspect() pipeline on mutated JSON / raw bytes
        let body_base = json_seeds[rng.next_usize(json_seeds.len())];
        let body_mut = rng.mutate_bytes(body_base, 640);
        let inspect_res = inspect(&body_mut, &policy, &ctx);
        if let Ok(c) = inspect_res {
            assert!(c.records <= policy.max_records as u64);
            assert_eq!(c.bytes, body_mut.len() as u64);
            assert!(body_mut.len() <= policy.max_bytes);
        }
    }
}
