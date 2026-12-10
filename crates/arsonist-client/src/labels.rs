//! A run's labels: a client's own names for a run, which the daemon keeps
//! and returns but never acts on.

use std::collections::BTreeMap;

use anyhow::{Result, ensure};

pub type Labels = BTreeMap<String, String>;

pub const MAX_LABELS: usize = 32;
/// Label names and values are measured in bytes.
pub const MAX_LABEL_KEY: usize = 63;
pub const MAX_LABEL_VALUE: usize = 255;

/// Whether `labels` may go with a run: at most [`MAX_LABELS`], each named
/// by ASCII letters, digits and `-`, `_`, `.` or `/`, each value printable
/// text without control characters. The bounds keep a listing small and a
/// framed run's `X-Arsonist-Started` header within the head's limit.
// [spec:ars:req:sandbox.run.labels]
pub fn validate_labels(labels: &Labels) -> Result<()> {
    ensure!(
        labels.len() <= MAX_LABELS,
        "a run carries at most {MAX_LABELS} labels, not {}",
        labels.len()
    );
    for (key, value) in labels {
        ensure!(
            !key.is_empty()
                && key.len() <= MAX_LABEL_KEY
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b)),
            "label {key:?}: name it with 1..={MAX_LABEL_KEY} ASCII letters, digits, '-', '_', '.' or '/'"
        );
        ensure!(
            value.len() <= MAX_LABEL_VALUE && !value.chars().any(char::is_control),
            "label {key:?}: its value must be at most {MAX_LABEL_VALUE} bytes of printable text"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(pairs: &[(&str, &str)]) -> Labels {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    // [spec:ars:req:sandbox.run.labels/test]
    #[test]
    fn labels_stay_short_and_printable() {
        let ok = labels(&[("cicada/job", "4711"), ("repo", "necessary-nu/arsonist ✓")]);
        assert!(validate_labels(&ok).is_ok());
        assert!(validate_labels(&Labels::new()).is_ok());
        for (key, value) in [
            ("", "x"),
            ("has space", "x"),
            ("a\nb", "x"),
            (&"k".repeat(MAX_LABEL_KEY + 1), "x"),
            ("k", "line\nbreak"),
            ("k", "\u{1b}[31m"),
            ("k", &"v".repeat(MAX_LABEL_VALUE + 1)),
        ] {
            assert!(
                validate_labels(&labels(&[(key, value)])).is_err(),
                "{key:?}={value:?}"
            );
        }
        let many: Labels = (0..=MAX_LABELS)
            .map(|i| (format!("k{i}"), String::new()))
            .collect();
        assert!(validate_labels(&many).is_err());
    }
}
