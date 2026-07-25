//! UTF-8-safe, dependency-free byte scanners for each entity kind.
//!
//! Every scanner returns byte-offset [`Span`]s into the original `&str`. All of
//! the characters that make up a recognised entity are ASCII, and every
//! boundary test below uses ASCII predicates, so the returned offsets always
//! fall on UTF-8 character boundaries even when the surrounding text is
//! multi-byte (Turkish, emoji, ...). That makes the `&input[start..end]`
//! slicing in `lib.rs` panic-free.

use crate::EntityKind;

/// A located, not-yet-tokenized entity candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Span {
    pub kind: EntityKind,
    pub start: usize,
    pub end: usize,
}

impl Span {
    fn new(kind: EntityKind, start: usize, end: usize) -> Self {
        Span { kind, start, end }
    }
}

// ---------------------------------------------------------------------------
// E-mail
// ---------------------------------------------------------------------------

pub(crate) fn find_emails(input: &str) -> Vec<Span> {
    let bytes = input.as_bytes();
    let mut spans = Vec::new();

    for (idx, byte) in bytes.iter().enumerate() {
        if *byte != b'@' {
            continue;
        }

        let mut start = idx;
        while start > 0 && is_email_local(bytes[start - 1]) {
            start -= 1;
        }
        // The walk-back consumes whole UTF-8 chars (every byte of a multibyte
        // char is >= 0x80, hence accepted), so `start` already lands on a char
        // boundary; snap defensively so `&input[start..]` can never slice mid-char.
        while start > 0 && !input.is_char_boundary(start) {
            start -= 1;
        }

        // A local part cannot start with '.', '+' or '-'; drop such absorbed
        // prefix chars so the genuine address is still redacted (".a@b.co" ->
        // "a@b.co") instead of being rejected whole and leaking.
        while start < idx && matches!(bytes[start], b'.' | b'+' | b'-') {
            start += 1;
        }

        // A local part also cannot contain consecutive dots; if the absorbed run
        // has an interior "..", trim forward past the last dot of that run so the
        // genuine tail is still redacted ("a..b@c.com" -> "b@c.com") instead of
        // being rejected whole and leaking.
        let mut i = start;
        while i + 1 < idx {
            if bytes[i] == b'.' && bytes[i + 1] == b'.' {
                let mut j = i;
                while j < idx && bytes[j] == b'.' {
                    j += 1;
                }
                start = j;
                i = j;
            } else {
                i += 1;
            }
        }

        let mut end = idx + 1;
        while end < bytes.len() && is_email_domain(bytes[end]) {
            end += 1;
        }

        // A domain label cannot end in '.' or '-'; trim trailing punctuation
        // such as the sentence-ending period in "...@example.com.".
        while end > idx + 1 && matches!(bytes[end - 1], b'.' | b'-') {
            end -= 1;
        }

        // Accept the longest valid prefix. A trailing digit run glued to the
        // domain (e.g. "user@host.com12345") makes the greedily-captured domain
        // fail validation; shrink `end` toward the local part until it validates
        // rather than dropping the whole address — which would leak it whole.
        // The domain is ASCII, so every `end` is on a UTF-8 char boundary.
        let mut e = end;
        while e > idx + 1 {
            if start < idx && valid_email(&input[start..e]) {
                spans.push(Span::new(EntityKind::Email, start, e));
                break;
            }
            e -= 1;
        }
    }

    spans
}

fn valid_email(candidate: &str) -> bool {
    let Some((local, domain)) = candidate.split_once('@') else {
        return false;
    };

    // Local part: non-empty, no leading/trailing dot, no consecutive dots.
    if local.is_empty() || local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return false;
    }

    domain.contains('.')
        && domain.split('.').all(|part| {
            !part.is_empty()
                // Reject pure-hyphen junk ("-", "---") but allow a hyphen that
                // merely borders a real label ("b-.com") rather than leaking it.
                && part.bytes().any(|b| b.is_ascii_alphanumeric())
                && part.bytes().all(is_email_domain_part)
        })
        // The TLD must be alphabetic and >= 2 chars (rules out "user@1.2").
        && domain
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
}

fn is_email_local(byte: u8) -> bool {
    // '%' is RFC-legal but rare and the main driver of false positives such as
    // "50%@host.com"; we deliberately omit it. Bytes >= 0x80 (UTF-8 lead and
    // continuation bytes) are accepted so an IDN / Turkish local part such as
    // "müşteri@..." is captured and redacted whole rather than partly leaked.
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'-') || byte >= 0x80
}

fn is_email_domain(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-')
}

fn is_email_domain_part(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-'
}

// ---------------------------------------------------------------------------
// IBAN (any ISO 13616 country, mod-97 validated)
// ---------------------------------------------------------------------------

/// Returns the official IBAN length for a country code, if known. Unknown
/// countries are still accepted on a best-effort basis (length 15..=34 + mod97).
fn iban_country_length(country: &str) -> Option<usize> {
    Some(match country {
        "AL" => 28,
        "AD" => 24,
        "AT" => 20,
        "AZ" => 28,
        "BH" => 22,
        "BE" => 16,
        "BA" => 20,
        "BR" => 29,
        "BG" => 22,
        "CR" => 22,
        "HR" => 21,
        "CY" => 28,
        "CZ" => 24,
        "DK" => 18,
        "DO" => 28,
        "EE" => 20,
        "FO" => 18,
        "FI" => 18,
        "FR" => 27,
        "GE" => 22,
        "DE" => 22,
        "GI" => 23,
        "GR" => 27,
        "GL" => 18,
        "GT" => 28,
        "HU" => 28,
        "IS" => 26,
        "IE" => 22,
        "IL" => 23,
        "IT" => 27,
        "JO" => 30,
        "KW" => 30,
        "KZ" => 20,
        "LV" => 21,
        "LB" => 28,
        "LI" => 21,
        "LT" => 20,
        "LU" => 20,
        "MK" => 19,
        "MT" => 31,
        "MR" => 27,
        "MU" => 30,
        "MC" => 27,
        "MD" => 24,
        "ME" => 22,
        "NL" => 18,
        "NO" => 15,
        "PK" => 24,
        "PS" => 29,
        "PL" => 28,
        "PT" => 25,
        "QA" => 29,
        "RO" => 24,
        "SM" => 27,
        "SA" => 24,
        "RS" => 22,
        "SK" => 24,
        "SI" => 19,
        "ES" => 24,
        "SE" => 24,
        "CH" => 21,
        "TN" => 24,
        "TR" => 26,
        "AE" => 23,
        "GB" => 22,
        "VG" => 24,
        _ => return None,
    })
}

pub(crate) fn find_ibans(input: &str) -> Vec<Span> {
    let bytes = input.as_bytes();
    let mut spans = Vec::new();
    let mut idx = 0;

    while idx + 4 <= bytes.len() {
        // Candidate must begin at a word boundary with two ASCII letters.
        let boundary = idx == 0 || !is_alnum(bytes[idx - 1]);
        if !boundary || !bytes[idx].is_ascii_alphabetic() || !bytes[idx + 1].is_ascii_alphabetic() {
            idx += 1;
            continue;
        }

        // Collect the (uppercased) alphanumerics and remember the byte offset
        // immediately *after* each one, so we can cut at an exact length instead
        // of greedily swallowing a trailing word like "...013000 uzerinden".
        // Collect the (uppercased) alphanumerics into fixed-size stack buffers —
        // no heap allocation per candidate, which matters because *every*
        // two-letter word start in ordinary prose reaches this point. An IBAN is
        // at most 34 chars, so the buffers can never overflow. `ends[i]` is the
        // byte offset just past the i-th collected alphanumeric, so we can cut at
        // an exact length instead of swallowing a trailing word.
        let mut buf = [0u8; 34];
        let mut ends = [0usize; 34];
        let mut count = 0;
        let mut cursor = idx;
        while cursor < bytes.len() && count < 34 {
            let byte = bytes[cursor];
            if byte.is_ascii_alphanumeric() {
                buf[count] = byte.to_ascii_uppercase();
                ends[count] = cursor + 1;
                count += 1;
            } else if byte == b' ' || byte == b'-' {
                // grouping separator, keep scanning
            } else {
                break;
            }
            cursor += 1;
        }
        // Every collected byte is an ASCII alphanumeric, so this is always valid
        // UTF-8 and borrows the stack buffer without allocating.
        let chars = core::str::from_utf8(&buf[..count]).unwrap_or("");

        let mut matched_end = None;
        let country = if chars.len() >= 2 { &chars[..2] } else { "" };

        if let Some(expected) = iban_country_length(country) {
            // Known country: the IBAN has an exact length; cut precisely there.
            if chars.len() >= expected {
                let end = ends[expected - 1];
                if is_clean_alnum_tail(bytes, end) && valid_iban(&chars[..expected]) {
                    matched_end = Some(end);
                }
            }
        } else {
            // Unknown country: accept the longest checksum-valid prefix.
            let mut len = chars.len();
            while len >= 15 {
                let end = ends[len - 1];
                // Only accept a CONTIGUOUS alnum run (`end - idx == len` means no
                // space/hyphen separator was swallowed across a word boundary),
                // so ordinary prose like "tc10000000146 son" is not over-redacted
                // into a bogus unknown-country IBAN.
                if end - idx == len && is_clean_alnum_tail(bytes, end) && valid_iban(&chars[..len])
                {
                    matched_end = Some(end);
                    break;
                }
                len -= 1;
            }
        }

        if let Some(end) = matched_end {
            spans.push(Span::new(EntityKind::Iban, idx, end));
            idx = end;
        } else {
            idx += 1;
        }
    }

    spans
}

fn is_alnum(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
}

/// True when the byte at `pos` does not continue an alphanumeric token (i.e. we
/// did not slice through the middle of a longer word/number).
fn is_clean_alnum_tail(bytes: &[u8], pos: usize) -> bool {
    pos >= bytes.len() || !bytes[pos].is_ascii_alphanumeric()
}

fn valid_iban(iban: &str) -> bool {
    if iban.len() < 15 || iban.len() > 34 {
        return false;
    }
    let bytes = iban.as_bytes();
    // CC kk BBAN
    if !bytes[0].is_ascii_uppercase()
        || !bytes[1].is_ascii_uppercase()
        || !bytes[2].is_ascii_digit()
        || !bytes[3].is_ascii_digit()
    {
        return false;
    }
    if !bytes[4..].iter().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    if let Some(expected) = iban_country_length(&iban[0..2]) {
        if iban.len() != expected {
            return false;
        }
    }
    iban_mod97_is_valid(iban)
}

fn iban_mod97_is_valid(iban: &str) -> bool {
    let bytes = iban.as_bytes();
    let mut remainder: u32 = 0;

    // Streaming mod-97 over the rearranged value (BBAN followed by the leading
    // CCkk), computed without allocating the rearranged string.
    for &byte in bytes[4..].iter().chain(&bytes[..4]) {
        if byte.is_ascii_digit() {
            remainder = (remainder * 10 + (byte - b'0') as u32) % 97;
        } else if byte.is_ascii_uppercase() {
            let value = (byte - b'A' + 10) as u32;
            // Two-digit expansion (e.g. A -> 10) folded into the running mod.
            remainder = (remainder * 100 + value) % 97;
        } else {
            return false;
        }
    }

    remainder == 1
}

// ---------------------------------------------------------------------------
// Turkish national identity number (TCKN)
// ---------------------------------------------------------------------------

pub(crate) fn find_tckns(input: &str) -> Vec<Span> {
    let bytes = input.as_bytes();
    let mut spans = Vec::new();
    let mut idx = 0;

    while idx < bytes.len() {
        if !bytes[idx].is_ascii_digit()
            || (idx > 0 && bytes[idx - 1].is_ascii_digit())
            || idx + 11 > bytes.len()
        {
            idx += 1;
            continue;
        }

        let end = idx + 11;
        if bytes[idx..end].iter().all(u8::is_ascii_digit)
            && (end == bytes.len() || !bytes[end].is_ascii_digit())
            && valid_tckn(&input[idx..end])
        {
            spans.push(Span::new(EntityKind::TurkishNationalId, idx, end));
            idx = end;
        } else {
            idx += 1;
        }
    }

    spans
}

fn valid_tckn(candidate: &str) -> bool {
    let digits: Vec<u32> = candidate.bytes().map(|byte| (byte - b'0') as u32).collect();

    if digits.len() != 11 || digits[0] == 0 {
        return false;
    }

    let odd_sum = digits[0] + digits[2] + digits[4] + digits[6] + digits[8];
    let even_sum = digits[1] + digits[3] + digits[5] + digits[7];
    // tenth = ((odd_sum * 7) - even_sum) mod 10, computed without the unsigned
    // underflow the naive subtraction hits when even_sum > odd_sum * 7.
    let tenth = modsub(odd_sum * 7, even_sum, 10);
    let eleventh = digits[..10].iter().sum::<u32>() % 10;

    digits[9] == tenth && digits[10] == eleventh
}

/// `(a - b) mod m` for non-negative `a`, `b`, without unsigned underflow.
fn modsub(a: u32, b: u32, m: u32) -> u32 {
    ((a % m) + m - (b % m)) % m
}

// ---------------------------------------------------------------------------
// Payment card (Luhn + brand prefix)
// ---------------------------------------------------------------------------

pub(crate) fn find_credit_cards(input: &str) -> Vec<Span> {
    let bytes = input.as_bytes();
    let mut spans = Vec::new();
    let mut idx = 0;

    while idx < bytes.len() {
        // Start at a digit on a word boundary.
        if !bytes[idx].is_ascii_digit() || (idx > 0 && bytes[idx - 1].is_ascii_digit()) {
            idx += 1;
            continue;
        }

        let mut digits = String::with_capacity(19);
        let mut end = idx;
        let mut cursor = idx;
        let mut gap = 0;
        while cursor < bytes.len() && digits.len() < 19 {
            let byte = bytes[cursor];
            if byte.is_ascii_digit() {
                digits.push(byte as char);
                end = cursor + 1;
                gap = 0;
            } else if byte == b' ' || byte == b'-' {
                gap += 1;
                // Allow common group separators (single/double space, " - ",
                // triple-space columnar dumps); only a genuinely wide gap means
                // we have left this single card number.
                if gap > 4 {
                    break;
                }
            } else {
                break;
            }
            cursor += 1;
        }

        let clean_tail = end >= bytes.len() || !bytes[end].is_ascii_digit();
        if clean_tail && valid_card(&digits) {
            spans.push(Span::new(EntityKind::CreditCard, idx, end));
            idx = end;
        } else {
            idx += 1;
        }
    }

    spans
}

fn valid_card(digits: &str) -> bool {
    let len = digits.len();
    if !(13..=19).contains(&len) {
        return false;
    }
    known_card_brand(digits) && luhn_is_valid(digits)
}

/// Recognise a major-brand prefix so that arbitrary Luhn-passing numeric IDs
/// (order numbers, IMEIs) are far less likely to be flagged.
fn known_card_brand(digits: &str) -> bool {
    let len = digits.len();
    let p2: u32 = digits[..2].parse().unwrap_or(0);
    let p3: u32 = digits[..3].parse().unwrap_or(0);
    let p4: u32 = digits[..4].parse().unwrap_or(0);
    let first = digits.as_bytes()[0];

    // Visa
    if first == b'4' && (len == 13 || len == 16 || len == 19) {
        return true;
    }
    // Mastercard (51-55 or 2221-2720)
    if len == 16 && ((51..=55).contains(&p2) || (2221..=2720).contains(&p4)) {
        return true;
    }
    // American Express
    if len == 15 && (p2 == 34 || p2 == 37) {
        return true;
    }
    // Discover (6011, 65, 644-649, 622xxx)
    if (len == 16 || len == 19)
        && (p4 == 6011 || p2 == 65 || (644..=649).contains(&p3) || digits.starts_with("622"))
    {
        return true;
    }
    // Diners Club (300-305, 36, 38)
    if (len == 14 || len == 16) && ((300..=305).contains(&(p4 / 10)) || p2 == 36 || p2 == 38) {
        return true;
    }
    // JCB (3528-3589)
    if (len == 16 || len == 19) && (3528..=3589).contains(&p4) {
        return true;
    }
    // Troy (Turkish national scheme) commonly starts with 9792.
    if (len == 16 || len == 19) && digits.starts_with("9792") {
        return true;
    }
    false
}

fn luhn_is_valid(digits: &str) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for byte in digits.bytes().rev() {
        let mut d = (byte - b'0') as u32;
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum.is_multiple_of(10)
}

// ---------------------------------------------------------------------------
// Phone (Turkish mobile)
// ---------------------------------------------------------------------------

pub(crate) fn find_phones(input: &str) -> Vec<Span> {
    let bytes = input.as_bytes();
    let mut spans = Vec::new();
    let mut idx = 0;

    while idx < bytes.len() {
        if !is_phone_run_char(bytes[idx]) {
            idx += 1;
            continue;
        }

        // Bound the maximal run of phone-ish characters once, then extract one
        // or more valid numbers inside it. Extracting per-run (rather than over
        // the whole greedy match) prevents two space-separated numbers from
        // merging into one over-long, invalid digit run.
        let run_start = idx;
        let mut run_end = idx;
        while run_end < bytes.len() && is_phone_run_char(bytes[run_end]) {
            run_end += 1;
        }

        extract_phones_in_run(input, run_start, run_end, &mut spans);
        idx = run_end;
    }

    spans
}

fn extract_phones_in_run(input: &str, run_start: usize, run_end: usize, spans: &mut Vec<Span>) {
    let bytes = input.as_bytes();
    let mut pos = run_start;

    while pos < run_end {
        // Numbers anchor on a digit that begins a fresh group (start of run, or
        // preceded by a separator). Leading '+'/'(' noise is skipped here; a
        // single leading '+' is folded back into the span below.
        if !bytes[pos].is_ascii_digit() || (pos > run_start && !is_phone_separator(bytes[pos - 1]))
        {
            pos += 1;
            continue;
        }

        // Collect up to 12 digits. `gap` counts the *consecutive* separators
        // since the last digit (reset on each digit), so common group separators
        // like " - " or ")  " (width 3) are tolerated, while a genuinely wide
        // whitespace gap means two numbers far apart and ends collection.
        let mut digit_ends: Vec<usize> = Vec::with_capacity(12);
        let mut digits = String::with_capacity(12);
        let mut cursor = pos;
        let mut gap = 0;
        while cursor < run_end && digits.len() < 12 {
            let byte = bytes[cursor];
            if byte.is_ascii_digit() {
                digits.push(byte as char);
                digit_ends.push(cursor + 1);
                gap = 0;
            } else {
                gap += 1;
                if gap > 4 {
                    break;
                }
            }
            cursor += 1;
        }

        // Longest valid interpretation wins (12 > 11 > 10). Reject a length whose
        // final digit is *immediately* followed by another digit (we'd be
        // slicing a longer unbroken number); a digit after a separator is a new
        // adjacent number and is allowed.
        let mut matched = None;
        for len in [12usize, 11, 10] {
            if digits.len() >= len && valid_tr_phone_digits(&digits[..len]) {
                let end = digit_ends[len - 1];
                if end >= run_end || !bytes[end].is_ascii_digit() {
                    matched = Some(end);
                    break;
                }
            }
        }

        if let Some(end) = matched {
            // Fold a single leading '+' (international prefix) into the span.
            let start = if pos > run_start && bytes[pos - 1] == b'+' {
                pos - 1
            } else {
                pos
            };
            spans.push(Span::new(EntityKind::Phone, start, end));
            pos = end;
        } else {
            pos += 1;
        }
    }
}

fn is_phone_run_char(byte: u8) -> bool {
    byte.is_ascii_digit() || matches!(byte, b'+' | b'(' | b')' | b' ' | b'-' | b'.')
}

fn is_phone_separator(byte: u8) -> bool {
    matches!(byte, b'+' | b'(' | b')' | b' ' | b'-' | b'.')
}

fn valid_tr_phone_digits(digits: &str) -> bool {
    match digits.len() {
        10 => digits.starts_with('5'),
        11 => digits.starts_with("05"),
        12 => digits.starts_with("905"),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// IPv4
// ---------------------------------------------------------------------------

pub(crate) fn find_ipv4(input: &str) -> Vec<Span> {
    let bytes = input.as_bytes();
    let mut spans = Vec::new();
    let mut idx = 0;

    while idx < bytes.len() {
        let boundary = idx == 0 || !is_ip_inner(bytes[idx - 1]);
        if !boundary || !bytes[idx].is_ascii_digit() {
            idx += 1;
            continue;
        }

        let mut end = idx;
        while end < bytes.len() && is_ip_inner(bytes[end]) {
            end += 1;
        }
        // Reject if followed by another dotted segment (e.g. "1.2.3.4.5").
        let clean_tail = end >= bytes.len() || bytes[end] != b'.';
        // Validate against a slice with one trailing sentence-ending '.' trimmed,
        // mirroring the e-mail trim, so "8.8.8.8." at the end of a sentence is
        // still redacted. `clean_tail` still tests the original scan end.
        let vend = if end > idx + 1 && bytes[end - 1] == b'.' {
            end - 1
        } else {
            end
        };
        if clean_tail && valid_ipv4(&input[idx..vend]) {
            spans.push(Span::new(EntityKind::IpAddress, idx, vend));
            idx = end; // advance past the trailing '.' so it is not rescanned
        } else {
            idx += 1;
        }
    }

    spans
}

fn is_ip_inner(byte: u8) -> bool {
    byte.is_ascii_digit() || byte == b'.'
}

fn valid_ipv4(candidate: &str) -> bool {
    let mut octets = 0;
    for part in candidate.split('.') {
        octets += 1;
        if octets > 4 || part.is_empty() || part.len() > 3 {
            return false;
        }
        // No leading zeros like "01"; value must be 0..=255.
        if part.len() > 1 && part.starts_with('0') {
            return false;
        }
        match part.parse::<u32>() {
            Ok(v) if v <= 255 => {}
            _ => return false,
        }
    }
    octets == 4
}

// ---------------------------------------------------------------------------
// Custom dictionary terms
// ---------------------------------------------------------------------------

pub(crate) fn find_custom_terms(input: &str, terms: &[String]) -> Vec<Span> {
    let mut spans = Vec::new();

    // Fold the haystack with full Unicode lowercasing (not ASCII-only), so a
    // corporate term configured in one Turkish casing still matches the same
    // term written in another (e.g. "ŞIRKET" vs "şirket"). Folding can change
    // byte length (e.g. 'İ' -> "i\u{307}"), so we build a parallel map from each
    // folded byte index back to the ORIGINAL byte index; emitted spans therefore
    // index the original input on guaranteed char boundaries. The combining dot
    // above (U+0307) produced when folding 'İ' is dropped so dotted-İ folds to a
    // plain "i" and matches an ASCII "i" term.
    let mut haystack = String::with_capacity(input.len());
    let mut map: Vec<usize> = Vec::with_capacity(input.len() + 1);
    for (orig_idx, ch) in input.char_indices() {
        for lc in ch.to_lowercase() {
            if lc == '\u{0307}' {
                continue;
            }
            let mut tmp = [0u8; 4];
            let encoded = lc.encode_utf8(&mut tmp);
            for _ in 0..encoded.len() {
                map.push(orig_idx);
            }
            haystack.push_str(encoded);
        }
    }
    map.push(input.len()); // sentinel: folded-end maps to original end

    let raw = input.as_bytes();
    for term in terms {
        let needle: String = term
            .trim()
            .chars()
            .flat_map(char::to_lowercase)
            .filter(|c| *c != '\u{0307}')
            .collect();
        if needle.is_empty() {
            continue;
        }

        let mut from = 0;
        while let Some(rel) = haystack[from..].find(&needle) {
            let fstart = from + rel;
            let fend = fstart + needle.len();
            // Translate folded offsets back to original byte offsets (char
            // boundaries). `map` has one entry per folded byte plus the sentinel.
            let start = map[fstart];
            let end = map[fend];

            let left_ok = start == 0 || !is_word_byte(raw[start - 1]);
            let right_ok = end >= raw.len() || !is_word_byte(raw[end]);

            if left_ok && right_ok && end > start {
                spans.push(Span::new(EntityKind::Custom, start, end));
            }
            // Needle is non-empty, so `fend > fstart`: always makes progress.
            from = fend;
        }
    }

    spans
}

fn is_word_byte(byte: u8) -> bool {
    // Treat any non-ASCII byte (UTF-8 lead/continuation, e.g. Turkish letters) as
    // a word byte so a term glued to a multibyte letter ("cacme" with 'ç') is not
    // mistaken for a clean word boundary.
    byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
}

// ---------------------------------------------------------------------------
// Passport (Turkish format: one letter + eight digits, e.g. "U12345678")
// ---------------------------------------------------------------------------

pub(crate) fn find_passports(input: &str) -> Vec<Span> {
    let bytes = input.as_bytes();
    let mut spans = Vec::new();
    let mut idx = 0;

    while idx + 9 <= bytes.len() {
        let boundary = idx == 0 || !is_alnum(bytes[idx - 1]);
        // Exactly one ASCII letter then eight digits, not glued to more alnum on
        // either side — a tight shape so arbitrary serials rarely collide.
        if boundary
            && bytes[idx].is_ascii_alphabetic()
            && bytes[idx + 1..idx + 9].iter().all(u8::is_ascii_digit)
            && (idx + 9 == bytes.len() || !is_alnum(bytes[idx + 9]))
        {
            spans.push(Span::new(EntityKind::Passport, idx, idx + 9));
            idx += 9;
        } else {
            idx += 1;
        }
    }

    spans
}

// ---------------------------------------------------------------------------
// Address (Turkish, keyword-anchored; opt-in)
//
// Captures a door-number group ("No: 12", "No 12/3 Kat 4 Daire 5"), optionally
// including an immediately-preceding street-type keyword (Cadde(si) / Sokak /
// Mahalle(si) / Bulvar / Apartman / Site ...). Free-form street names are out of
// scope on purpose (that is the local-NER feature's job); this stays precise and
// is OFF by default so general prose is never over-redacted.
// ---------------------------------------------------------------------------

/// Street-type keywords, longest-first so e.g. "caddesi" is preferred over "cad".
const ADDRESS_STREET_KEYWORDS: [&str; 22] = [
    "mahallesi",
    "mahalle",
    "mah.",
    "mah",
    "caddesi",
    "cadde",
    "cad.",
    "cad",
    "sokak",
    "sok.",
    "sok",
    "sk.",
    "bulvarı",
    "bulvar",
    "blv.",
    "blv",
    "apartmanı",
    "apartman",
    "apt.",
    "apt",
    "sitesi",
    "site",
];

pub(crate) fn find_addresses(input: &str) -> Vec<Span> {
    // ASCII-lowercasing preserves byte length (Turkish multibyte letters are left
    // untouched), so offsets into `lower` index `input` on the same boundaries.
    let lower = input.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let raw = input.as_bytes();
    let mut spans = Vec::new();
    let mut idx = 0;

    while idx < bytes.len() {
        // Anchor on the door-number marker "no" at a word boundary, not part of a
        // longer word ("nokta", "normal").
        let boundary = idx == 0 || !is_word_byte(raw[idx - 1]);
        if !boundary || !lower[idx..].starts_with("no") {
            idx += 1;
            continue;
        }
        let mut p = idx + 2;
        if p < bytes.len() && is_word_byte(raw[p]) {
            idx += 1;
            continue;
        }
        while p < bytes.len() && matches!(bytes[p], b':' | b'.' | b' ') {
            p += 1;
        }
        // 1..=4 digit door number, ending at a boundary (not a longer number such
        // as an order id "No: 12345").
        let num_start = p;
        while p < bytes.len() && bytes[p].is_ascii_digit() && p - num_start < 4 {
            p += 1;
        }
        if p == num_start || (p < bytes.len() && bytes[p].is_ascii_digit()) {
            idx += 1;
            continue;
        }
        let mut end = p;
        // Optional "/<digits>" sub-number.
        if end < bytes.len() && bytes[end] == b'/' {
            let mut q = end + 1;
            while q < bytes.len() && bytes[q].is_ascii_digit() && q - (end + 1) < 4 {
                q += 1;
            }
            if q > end + 1 {
                end = q;
            }
        }
        // Optional trailing " kat N", " daire N", " blok X", " d:N" groups.
        loop {
            let mut q = end;
            while q < bytes.len() && bytes[q] == b' ' {
                q += 1;
            }
            let Some(kw) = ["kat", "daire", "blok", "d:", "d."]
                .iter()
                .find(|k| lower[q..].starts_with(**k))
            else {
                break;
            };
            let mut r = q + kw.len();
            while r < bytes.len() && matches!(bytes[r], b':' | b'.' | b' ') {
                r += 1;
            }
            let ns = r;
            while r < bytes.len() && bytes[r].is_ascii_alphanumeric() && r - ns < 5 {
                r += 1;
            }
            if r == ns {
                break;
            }
            end = r;
        }
        // Extend left over an immediately-preceding street-type keyword.
        let mut start = idx;
        let prefix = lower[..idx].trim_end();
        for kw in ADDRESS_STREET_KEYWORDS {
            if prefix.ends_with(kw) {
                let kws = prefix.len() - kw.len();
                if kws == 0 || !is_word_byte(raw[kws - 1]) {
                    start = kws;
                    break;
                }
            }
        }
        spans.push(Span::new(EntityKind::Address, start, end));
        idx = end;
    }

    spans
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(spans: &[Span]) -> Vec<EntityKind> {
        spans.iter().map(|s| s.kind).collect()
    }

    #[test]
    fn email_trims_trailing_period() {
        let spans = find_emails("write to a@b.com.");
        assert_eq!(spans.len(), 1);
        assert_eq!(
            &"write to a@b.com."[spans[0].start..spans[0].end],
            "a@b.com"
        );
    }

    #[test]
    fn email_requires_alpha_tld() {
        assert!(find_emails("noise user@1.2 here").is_empty());
    }

    #[test]
    fn email_rejects_malformed_domains_and_locals() {
        assert!(find_emails("a@---.com").is_empty());
        assert!(find_emails("x@-.com").is_empty());
        // '%' is no longer a local-part char, so the "price" is not an address.
        assert!(find_emails("discount 50%@home.com").is_empty());

        // A leading dot is trimmed and the genuine address is still redacted
        // (rather than rejected whole, which would leak it).
        let text = "see .a@b.co here";
        let recovered = find_emails(text);
        assert_eq!(recovered.len(), 1);
        assert_eq!(&text[recovered[0].start..recovered[0].end], "a@b.co");
    }

    #[test]
    fn iban_rejects_wrong_length_for_country() {
        // TR IBAN is 26 chars; a 25-char "TR..." must be rejected.
        assert!(find_ibans("TR3300061005197864578413").is_empty());
    }

    #[test]
    fn iban_not_swallowed_by_following_word() {
        let text = "Hesap DE89370400440532013000 uzerinden gonderildi.";
        let spans = find_ibans(text);
        assert_eq!(spans.len(), 1);
        assert_eq!(
            &text[spans[0].start..spans[0].end],
            "DE89370400440532013000"
        );
    }

    #[test]
    fn luhn_examples() {
        assert!(luhn_is_valid("4242424242424242"));
        assert!(!luhn_is_valid("4242424242424243"));
        assert!(luhn_is_valid("378282246310005")); // Amex test number
    }

    #[test]
    fn amex_15_digits_detected() {
        let spans = find_credit_cards("kart 3782 822463 10005 son");
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].kind, EntityKind::CreditCard);
    }

    #[test]
    fn two_adjacent_phones_both_detected() {
        let spans = find_phones("0532 111 22 33 0533 444 55 66");
        assert_eq!(kinds(&spans), vec![EntityKind::Phone, EntityKind::Phone]);
    }

    #[test]
    fn phone_prefix_of_longer_unbroken_number_is_not_matched() {
        // 14 unbroken digits: not a valid phone, and no 10/11/12 prefix should
        // be accepted because each is immediately followed by a digit.
        assert!(find_phones("05321112233456").is_empty());
    }

    #[test]
    fn phone_does_not_absorb_wide_whitespace() {
        // A 16-space gap must not be swallowed into one phone span.
        let spans = find_phones("0532                123 45 67");
        assert!(spans.is_empty());
    }

    #[test]
    fn phone_includes_leading_plus_but_not_noise() {
        let with_plus = find_phones("+90 532 123 45 67");
        assert_eq!(with_plus.len(), 1);
        assert_eq!(
            &"+90 532 123 45 67"[with_plus[0].start..with_plus[0].end],
            "+90 532 123 45 67"
        );

        let noisy = find_phones("+ + + 5325551234");
        assert_eq!(noisy.len(), 1);
        assert_eq!(
            &"+ + + 5325551234"[noisy[0].start..noisy[0].end],
            "5325551234"
        );
    }

    #[test]
    fn ipv4_validation() {
        assert!(find_ipv4("1.2.3.4.5").is_empty()); // 5 segments -> not IPv4
        assert!(find_ipv4("256.1.1.1").is_empty()); // octet out of range
        assert_eq!(find_ipv4("8.8.8.8").len(), 1);
    }

    #[test]
    fn custom_respects_word_boundaries() {
        let terms = vec!["acme".to_string()];
        let spans = find_custom_terms("ACME and acmecorp", &terms);
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].start, 0);
    }

    #[test]
    fn email_with_interior_dots_is_still_redacted() {
        let text = "mail a..b@c.com end";
        let spans = find_emails(text);
        assert_eq!(spans.len(), 1);
        // Genuine address recovered rather than leaked whole.
        assert_eq!(&text[spans[0].start..spans[0].end], "b@c.com");
    }

    #[test]
    fn email_with_hyphen_bordered_label_is_still_redacted() {
        let text = "mail a@b-.com here";
        let spans = find_emails(text);
        assert_eq!(spans.len(), 1);
        assert_eq!(&text[spans[0].start..spans[0].end], "a@b-.com");
    }

    #[test]
    fn discover_644_range_detected() {
        // Valid-Luhn 644x Discover card must be recognised (regression: the BIN
        // range was previously compared against a 2-digit prefix and never hit).
        assert!(known_card_brand("6440000000000005"));
        let spans = find_credit_cards("kart 6440 0000 0000 0005 son");
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].kind, EntityKind::CreditCard);
    }

    #[test]
    fn card_with_wide_separators_still_detected() {
        assert_eq!(find_credit_cards("4242   4242 4242 4242").len(), 1);
        assert_eq!(find_credit_cards("4242 - 4242 - 4242 - 4242").len(), 1);
    }

    #[test]
    fn phone_with_dash_separators_still_detected() {
        assert_eq!(find_phones("0532 - 123 - 45 - 67").len(), 1);
        assert_eq!(find_phones("(0532)  123 45 67").len(), 1);
    }

    #[test]
    fn ipv4_at_sentence_end_is_redacted() {
        let spans = find_ipv4("ping 8.8.8.8.");
        assert_eq!(spans.len(), 1);
        assert_eq!(&"ping 8.8.8.8."[spans[0].start..spans[0].end], "8.8.8.8");
        assert!(find_ipv4("1.2.3.4.5.").is_empty());
    }

    #[test]
    fn custom_term_not_matched_inside_non_ascii_word() {
        let terms = vec!["acme".to_string()];
        assert!(find_custom_terms("çacme", &terms).is_empty());
        assert!(find_custom_terms("acmeç", &terms).is_empty());
        // But a standalone occurrence next to a Turkish word still matches.
        assert_eq!(find_custom_terms("şirket acme ekibi", &terms).len(), 1);
    }

    #[test]
    fn email_with_non_ascii_local_part_is_fully_redacted() {
        // Regression: a Turkish/IDN local part used to leak its leading bytes.
        let text = "müşteri@example.com";
        let spans = find_emails(text);
        assert_eq!(spans.len(), 1);
        assert_eq!(&text[spans[0].start..spans[0].end], "müşteri@example.com");
    }

    #[test]
    fn email_followed_by_digits_is_redacted_as_longest_valid_prefix() {
        // Regression: a trailing digit run used to make the whole address evade
        // detection and leak in cleartext.
        let text = "john@corp.com12345";
        let spans = find_emails(text);
        assert_eq!(spans.len(), 1);
        assert_eq!(&text[spans[0].start..spans[0].end], "john@corp.com");
    }

    #[test]
    fn custom_term_matches_across_turkish_casing() {
        // Regression: ASCII-only folding missed Turkish-cased corporate terms.
        let terms = vec!["istanbul".to_string()];
        let text = "ofis İSTANBUL merkez";
        let spans = find_custom_terms(text, &terms);
        assert_eq!(spans.len(), 1);
        assert_eq!(&text[spans[0].start..spans[0].end], "İSTANBUL");

        // Shared Turkish letters fold case-insensitively in both directions.
        assert_eq!(
            find_custom_terms("ŞİRKET", &["şirket".to_string()]).len(),
            1
        );
    }

    #[test]
    fn unknown_country_iban_does_not_swallow_following_word() {
        // Regression: the unknown-country branch crossed a space separator to
        // forge a bogus IBAN out of "tc<tckn> son", over-redacting prose.
        assert!(find_ibans("no:tc10000000146 son")
            .iter()
            .all(|s| s.kind != EntityKind::Iban));
    }

    #[test]
    fn passport_tr_format_detected_and_shapes_validated() {
        let text = "Pasaport U12345678 gecerli";
        let spans = find_passports(text);
        assert_eq!(spans.len(), 1);
        assert_eq!(&text[spans[0].start..spans[0].end], "U12345678");
        assert!(find_passports("U1234567").is_empty()); // 7 digits
        assert!(find_passports("U123456789").is_empty()); // 9 digits
        assert!(find_passports("AB12345678").is_empty()); // two letters
        assert!(find_passports("xU12345678").is_empty()); // glued on the left
    }

    #[test]
    fn address_keyword_anchored_with_floor_and_door() {
        let text = "Atatürk Caddesi No: 12 Kat 3 Daire 5 adresinde";
        let spans = find_addresses(text);
        assert_eq!(spans.len(), 1);
        assert_eq!(
            &text[spans[0].start..spans[0].end],
            "Caddesi No: 12 Kat 3 Daire 5"
        );
    }

    #[test]
    fn address_ignores_order_numbers_and_inword_no() {
        assert!(find_addresses("Siparis No: 12345").is_empty()); // 5 digits -> not a door
        assert!(find_addresses("nokta atisi").is_empty()); // "no" inside a word
    }
}
