//! Production-direct Kani formal verification harnesses for `leak-fence-core`.

use super::{
    Cost, Denied, MAX_BODY_BYTES, MAX_RECORDS, charge_daily_budget, check_authority_boundary,
    check_body_size_cap, merge_content_length, parse_chunk_size_hex, parse_content_length,
    valid_id, validate_http_framing,
};

#[kani::proof]
fn kani_content_length_strict_parsing_and_smuggling_rejection() {
    let raw: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 8);
    let mut i = 0;
    while i < len {
        kani::assume(raw[i].is_ascii());
        i += 1;
    }
    let s = core::str::from_utf8(&raw[..len]).unwrap();

    let parsed = parse_content_length(s);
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
        assert!(merge_content_length(Some(v), s).is_err());
        assert!(merge_content_length(None, s) == Ok(v));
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
            assert!(framing == Ok(Some(n)));
        }
    } else {
        assert!(framing == Ok(None));
    }

    // Overflowing Content-Length string (> usize::MAX) must be rejected.
    assert!(parse_content_length("999999999999999999999999999999").is_err());
}

#[kani::proof]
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
    let s = core::str::from_utf8(&raw[..len]).unwrap();

    let res = parse_chunk_size_hex(s, max_body);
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
    assert!(parse_chunk_size_hex("fffffffffffffffff", MAX_BODY_BYTES).is_err());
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
            assert!(res == Ok((nr, nb)));
            assert!(nr >= used_records);
            assert!(nb >= used_bytes);
        }
        _ => {
            assert!(res.is_err());
        }
    }
}

#[kani::proof]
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
    let s = core::str::from_utf8(&raw[..len]).unwrap();
    let ok = valid_id(s);

    if len == 0 || has_control {
        assert!(!ok);
    } else {
        assert!(ok);
    }

    // Explicit boundary check at the 128-byte cap (including CRLF rejection).
    let max_ok = [b'a'; 128];
    let too_long = [b'a'; 129];
    assert!(valid_id(core::str::from_utf8(&max_ok).unwrap()));
    assert!(!valid_id(core::str::from_utf8(&too_long).unwrap()));
    assert!(!valid_id("acme\r\nX-Injected: 1"));
}

#[kani::proof]
fn kani_authority_boundary_fail_closed() {
    let p_buf: [u8; 4] = kani::any();
    let p_len: usize = kani::any();
    kani::assume(p_len <= 4);
    let mut i = 0;
    while i < p_len {
        kani::assume(p_buf[i].is_ascii());
        i += 1;
    }
    let principal = core::str::from_utf8(&p_buf[..p_len]).unwrap();

    let t_buf: [u8; 4] = kani::any();
    let t_len: usize = kani::any();
    kani::assume(t_len <= 4);
    let mut j = 0;
    while j < t_len {
        kani::assume(t_buf[j].is_ascii());
        j += 1;
    }
    let tenant = core::str::from_utf8(&t_buf[..t_len]).unwrap();

    let perm_matches: bool = kani::any();
    let ctx_perm = if perm_matches { "read" } else { "write" };
    let record_count: usize = kani::any();

    let res = check_authority_boundary(principal, tenant, ctx_perm, "read", record_count);
    let should_allow =
        valid_id(principal) && valid_id(tenant) && perm_matches && record_count <= MAX_RECORDS;

    if should_allow {
        assert!(res == Ok(()));
    } else {
        assert!(res == Err(Denied::Unauthorized));
    }
}

#[kani::proof]
fn kani_body_size_cap_fail_closed() {
    let body_len: usize = kani::any();
    let max_bytes: usize = kani::any();

    let res = check_body_size_cap(body_len, max_bytes);
    if max_bytes == 0 || max_bytes > MAX_BODY_BYTES || body_len > max_bytes {
        assert!(res == Err(Denied::ByteLimit));
    } else {
        assert!(res == Ok(()));
    }
}
