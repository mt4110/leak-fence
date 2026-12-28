//! Production-direct Kani formal verification harnesses for `leak-fence-core`.

use super::{
    Cost, Denied, MAX_BODY_BYTES, MAX_RECORDS, charge_daily_budget, check_authority_boundary_bytes,
    check_body_size_cap, merge_content_length_bytes, parse_chunk_size_hex_bytes,
    parse_content_length_bytes, valid_id_bytes, validate_http_framing,
};

#[kani::proof]
#[kani::unwind(35)]
fn kani_content_length_strict_parsing_and_smuggling_rejection() {
    let raw: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 8);
    let mut i = 0;
    while i < len {
        kani::assume(raw[i].is_ascii());
        i += 1;
    }
    let slice = &raw[..len];

    let parsed = parse_content_length_bytes(slice);
    if len == 0 {
        assert!(parsed.is_err());
    }
    if let Ok(v) = parsed {
        // Any accepted value must have come exclusively from ASCII digits (with optional OWS).
        let mut saw_digit = false;
        let mut j = 0;
        while j < len {
            let b = raw[j];
            assert!(b.is_ascii_digit() || b == b' ' || b == b'\t');
            if b.is_ascii_digit() {
                saw_digit = true;
            }
            j += 1;
        }
        assert!(saw_digit);
        // Duplicate Content-Length header must always be rejected (CL-CL smuggling).
        assert!(merge_content_length_bytes(Some(v), slice).is_err());
        assert!(matches!(merge_content_length_bytes(None, slice), Ok(x) if x == v));
    }

    // CL-TE smuggling and body-limit framing checks.
    let cl: Option<usize> = kani::any();
    let is_chunked: bool = kani::any();
    let max_body: usize = kani::any();
    let framing = validate_http_framing(cl, is_chunked, max_body);
    if is_chunked && cl.is_some() {
        assert!(framing.is_err());
    } else if let Some(n) = cl {
        if n > max_body {
            assert!(framing.is_err());
        } else {
            assert!(matches!(framing, Ok(Some(x)) if x == n));
        }
    } else {
        assert!(matches!(framing, Ok(None)));
    }

    // Overflowing Content-Length (> usize::MAX) must be rejected.
    assert!(parse_content_length_bytes(b"999999999999999999999999999999").is_err());
}

#[kani::proof]
#[kani::unwind(24)]
fn kani_chunk_size_hex_bounds_and_overflow_rejection() {
    let raw: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 8);
    let mut i = 0;
    while i < len {
        kani::assume(raw[i].is_ascii());
        i += 1;
    }
    let max_body: usize = kani::any();
    let slice = &raw[..len];

    let res = parse_chunk_size_hex_bytes(slice, max_body);
    if len == 0 {
        assert!(res.is_err());
    }
    if let Ok(chunk_len) = res {
        assert!(chunk_len <= max_body);
        // Every byte before any `;` extension must be hex digit or OWS.
        let mut saw_hex = false;
        let mut j = 0;
        while j < len && raw[j] != b';' {
            let b = raw[j];
            let is_hex = b.is_ascii_hexdigit();
            assert!(is_hex || b == b' ' || b == b'\t');
            if is_hex {
                saw_hex = true;
            }
            j += 1;
        }
        assert!(saw_hex);
    }

    // Overflowing hex chunk size (> usize::MAX) must always fail closed.
    assert!(parse_chunk_size_hex_bytes(b"fffffffffffffffff", MAX_BODY_BYTES).is_err());
}

#[kani::proof]
fn kani_daily_budget_accounting_no_wrap_or_overrun() {
    let used_records: u64 = kani::any();
    let used_bytes: u64 = kani::any();
    let cost_records: u64 = kani::any();
    let cost_bytes: u64 = kani::any();
    let daily_records: u64 = kani::any();
    let daily_bytes: u64 = kani::any();

    let cost = Cost {
        records: cost_records,
        bytes: cost_bytes,
    };
    let res = charge_daily_budget(used_records, used_bytes, cost, daily_records, daily_bytes);

    let expected_rec = used_records.checked_add(cost_records);
    let expected_bytes = used_bytes.checked_add(cost_bytes);

    match (expected_rec, expected_bytes) {
        (Some(nr), Some(nb)) if nr <= daily_records && nb <= daily_bytes => {
            assert!(matches!(res, Ok((r, b)) if r == nr && b == nb));
            assert!(nr >= used_records);
            assert!(nb >= used_bytes);
        }
        _ => {
            assert!(res.is_err());
        }
    }
}

#[kani::proof]
#[kani::unwind(132)]
fn kani_valid_id_rejects_control_empty_and_oversized() {
    let raw: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 8);
    let mut has_control = false;
    let mut i = 0;
    while i < len {
        kani::assume(raw[i].is_ascii());
        if raw[i] < 0x20 || raw[i] == 0x7f {
            has_control = true;
        }
        i += 1;
    }
    let ok = valid_id_bytes(&raw[..len]);

    if len == 0 || has_control {
        assert!(!ok);
    } else {
        assert!(ok);
    }

    // Explicit boundary check at the 128-byte cap (including CRLF rejection).
    let max_ok = [b'a'; 128];
    let too_long = [b'a'; 129];
    assert!(valid_id_bytes(&max_ok));
    assert!(!valid_id_bytes(&too_long));
    assert!(!valid_id_bytes(b"acme\r\nX-Injected: 1"));
}

#[kani::proof]
#[kani::unwind(10)]
fn kani_authority_boundary_fail_closed() {
    let p_buf: [u8; 4] = kani::any();
    let p_len: usize = kani::any();
    kani::assume(p_len <= 4);
    let mut i = 0;
    while i < p_len {
        kani::assume(p_buf[i].is_ascii());
        i += 1;
    }
    let principal = &p_buf[..p_len];

    let t_buf: [u8; 4] = kani::any();
    let t_len: usize = kani::any();
    kani::assume(t_len <= 4);
    let mut j = 0;
    while j < t_len {
        kani::assume(t_buf[j].is_ascii());
        j += 1;
    }
    let tenant = &t_buf[..t_len];

    let perm_matches: bool = kani::any();
    let ctx_perm: &[u8] = if perm_matches { b"read" } else { b"write" };
    let record_count: usize = kani::any();

    let res = check_authority_boundary_bytes(principal, tenant, ctx_perm, b"read", record_count);
    let should_allow = valid_id_bytes(principal)
        && valid_id_bytes(tenant)
        && perm_matches
        && record_count <= MAX_RECORDS;

    if should_allow {
        assert!(matches!(res, Ok(())));
    } else {
        assert!(matches!(res, Err(Denied::Unauthorized)));
    }
}

#[kani::proof]
fn kani_body_size_cap_fail_closed() {
    let body_len: usize = kani::any();
    let max_bytes: usize = kani::any();

    let res = check_body_size_cap(body_len, max_bytes);
    if max_bytes == 0 || max_bytes > MAX_BODY_BYTES || body_len > max_bytes {
        assert!(matches!(res, Err(Denied::ByteLimit)));
    } else {
        assert!(matches!(res, Ok(())));
    }
}
