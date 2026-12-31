//! What pools, hosts, networks, stacks and their units may be named.

pub const MAX_POOL_NAME: usize = 32;

// [spec:ars:syn:host.config.pool-table+3]
pub fn valid_pool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_POOL_NAME
        && name.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_lowercase_words_joined_by_hyphens() {
        let longest = "a".repeat(MAX_POOL_NAME);
        for good in ["a", "7", "arson-1", "a-b-c", &longest] {
            assert!(valid_pool_name(good), "{good}");
        }
        let too_long = "a".repeat(MAX_POOL_NAME + 1);
        for bad in ["", "-a", "a-", "a--b", "A", "a.b", "a_b", "é", &too_long] {
            assert!(!valid_pool_name(bad), "{bad}");
        }
    }
}
