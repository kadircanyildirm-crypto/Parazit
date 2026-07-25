//! Heuristic local NER scaffold (Cargo feature `ner`, off by default).
//!
//! This is a deliberately dependency-free *starter*: it recognises person and
//! organization names by Turkish title/suffix anchors, not a statistical model.
//! It exists so the whole pipeline — kinds, masking strategies, audit records,
//! the gateway/CLI/WASM surfaces — already flows NER findings end-to-end. A
//! future model-backed recognizer (candle / tract / a quantized DistilBERT) can
//! replace these heuristics behind the same `ner` feature without touching any
//! caller. Kept off by default so the lean default / WASM build is unaffected.
//!
//! Both recognizers are intentionally *anchor-gated* (a title before, or a
//! company-form suffix after) to keep false positives low; bare capitalized
//! words are NOT treated as names.

use crate::detectors::Span;
use crate::EntityKind;

/// Turkish honorifics that reliably precede a person name (ASCII-lowercased
/// forms; Turkish-letter variants spelled out), longest-first so e.g. `dr.`
/// is tried before `dr`.
const PERSON_TITLES: [&str; 11] = [
    "prof.", "doç.", "doc.", "bayan", "sayın", "sayin", "dr.", "av.", "sn.", "bay", "dr",
];

/// Company-form suffixes that reliably follow an organization name, longest-first.
const ORG_SUFFIXES: [&str; 10] = [
    "ltd. şti.",
    "holding",
    "a.ş.",
    "ltd.",
    "şti.",
    "san.",
    "tic.",
    "gmbh",
    "inc.",
    "aş",
];

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
}

/// Byte-length-preserving lowercasing that also folds the common Turkish capital
/// letters (Ş Ç Ğ Ö Ü, each a 2-byte char that maps to a 2-byte lowercase), so
/// offsets into the result still index the original input. (`to_ascii_lowercase`
/// would leave `Ş` uppercase and miss anchors like `A.Ş.`; full `to_lowercase`
/// would change byte length via `İ`.)
fn lower_tr(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        out.push(match c {
            'A'..='Z' => (c as u8 + 32) as char,
            'Ş' => 'ş',
            'Ç' => 'ç',
            'Ğ' => 'ğ',
            'Ö' => 'ö',
            'Ü' => 'ü',
            other => other,
        });
    }
    out
}

/// Person: a title anchor followed by 1..=3 capitalized name words.
pub(crate) fn find_persons(input: &str) -> Vec<Span> {
    let hay = lower_tr(input); // byte-length preserving
    let raw = input.as_bytes();
    let mut spans = Vec::new();
    let mut idx = 0;

    while idx < raw.len() {
        let boundary = idx == 0 || !is_word_byte(raw[idx - 1]);
        if !boundary {
            idx += 1;
            continue;
        }
        let title = PERSON_TITLES.iter().copied().find(|t| {
            hay[idx..].starts_with(t) && {
                let e = idx + t.len();
                e >= raw.len() || !raw[e].is_ascii_alphanumeric()
            }
        });
        let Some(title) = title else {
            idx += 1;
            continue;
        };
        // Skip the title and any following spacing/punctuation.
        let mut q = idx + title.len();
        while q < raw.len() && matches!(raw[q], b' ' | b'.' | b',') {
            q += 1;
        }
        if let Some((start, end)) = capture_capitalized_words(input, q, 3) {
            spans.push(Span {
                kind: EntityKind::Person,
                start,
                end,
            });
            idx = end;
        } else {
            idx += 1;
        }
    }

    spans
}

/// Organization: 1..=4 capitalized words immediately followed by a company-form
/// suffix.
pub(crate) fn find_organizations(input: &str) -> Vec<Span> {
    let hay = lower_tr(input);
    let raw = input.as_bytes();
    let mut spans = Vec::new();
    let mut idx = 0;

    while idx < raw.len() {
        let boundary = idx == 0 || !is_word_byte(raw[idx - 1]);
        if !boundary {
            idx += 1;
            continue;
        }
        let suffix = ORG_SUFFIXES.iter().copied().find(|s| {
            hay[idx..].starts_with(s) && {
                let e = idx + s.len();
                e >= raw.len() || !raw[e].is_ascii_alphanumeric()
            }
        });
        let Some(suffix) = suffix else {
            idx += 1;
            continue;
        };
        let suffix_end = idx + suffix.len();
        if let Some(start) = capture_capitalized_words_left(input, idx, 4) {
            spans.push(Span {
                kind: EntityKind::Organization,
                start,
                end: suffix_end,
            });
        }
        idx = suffix_end;
    }

    spans
}

/// From byte position `from`, capture 1..=max consecutive capitalized words
/// (uppercase-initial, alphabetic), single-space separated. Returns the
/// `[start, end)` of the run, or `None` if the first word is not capitalized.
fn capture_capitalized_words(input: &str, from: usize, max: usize) -> Option<(usize, usize)> {
    let start = from;
    let mut end = from;
    let mut cur = from;
    let mut words = 0;

    while words < max {
        let Some(first) = input[cur..].chars().next() else {
            break;
        };
        if !first.is_uppercase() {
            break;
        }
        // Consume the alphabetic word.
        let mut w = cur;
        for (off, c) in input[cur..].char_indices() {
            if c.is_alphabetic() {
                w = cur + off + c.len_utf8();
            } else {
                break;
            }
        }
        end = w;
        words += 1;
        // A single space then another capitalized word continues the name.
        if w < input.len()
            && input.as_bytes()[w] == b' '
            && input[w + 1..]
                .chars()
                .next()
                .is_some_and(char::is_uppercase)
        {
            cur = w + 1;
            continue;
        }
        break;
    }

    (words >= 1).then_some((start, end))
}

/// Extend LEFT of `before`, returning the start offset of up to `max` capitalized
/// words (single-space separated) ending just before `before`.
fn capture_capitalized_words_left(input: &str, before: usize, max: usize) -> Option<usize> {
    let raw = input.as_bytes();
    let mut start = before;
    let mut words = 0;

    loop {
        // Skip exactly one separating space.
        let mut p = start;
        if p > 0 && raw[p - 1] == b' ' {
            p -= 1;
        }
        if p == 0 {
            break;
        }
        // Find the start of the alphabetic word ending at `p`.
        let word_end = p;
        let mut word_start = p;
        for (off, c) in input[..p].char_indices().rev() {
            if c.is_alphabetic() {
                word_start = off;
            } else {
                break;
            }
        }
        if word_start == word_end {
            break;
        }
        if !input[word_start..]
            .chars()
            .next()
            .is_some_and(char::is_uppercase)
        {
            break;
        }
        start = word_start;
        words += 1;
        if words >= max {
            break;
        }
    }

    (words >= 1).then_some(start)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn person_after_title() {
        let text = "Dr. Ahmet Yılmaz geldi";
        let spans = find_persons(text);
        assert_eq!(spans.len(), 1);
        assert_eq!(&text[spans[0].start..spans[0].end], "Ahmet Yılmaz");
    }

    #[test]
    fn org_before_suffix() {
        let text = "Acme Bilişim A.Ş. ile";
        let spans = find_organizations(text);
        assert_eq!(spans.len(), 1);
        assert_eq!(&text[spans[0].start..spans[0].end], "Acme Bilişim A.Ş.");
    }

    #[test]
    fn no_anchor_no_match() {
        // Lowercase / no title -> no person; no suffix -> no org.
        assert!(find_persons("ahmet yılmaz geldi").is_empty());
        assert!(find_organizations("acme bilisim burada").is_empty());
    }
}
