use crate::config::{Config, Slot};

#[derive(Clone)]
pub struct Policy {
    pub bytes: u64,
    pub image: String,
    reset_image: bool,
    reset_usage: f64,
}

impl Policy {
    pub fn new(config: &Config, slot: &Slot, image: &str) -> Self {
        Self {
            bytes: config.pool(slot).cache.0,
            image: image.into(),
            reset_image: config.cache.reset_on_image_change,
            reset_usage: config.cache.reset_usage,
        }
    }

    pub fn identity(&self, existing_bytes: Option<u64>, made_for: &str) -> Option<String> {
        match existing_bytes {
            None => Some("there is none yet".into()),
            Some(bytes) if bytes != self.bytes => Some("its configured size changed".into()),
            Some(_) if self.reset_image && made_for.trim() != self.image => {
                Some(format!("the image is now {}", self.image))
            }
            Some(_) => None,
        }
    }

    pub fn usage(&self, used: u64, total: u64) -> Option<String> {
        let usage = used as f64 / total.max(1) as f64;
        (usage >= self.reset_usage).then(|| format!("it is {:.0}% full", usage * 100.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_policy_preserves_image_size_and_fullness_rules() {
        let mut policy = Policy {
            bytes: 100,
            image: "image@new".into(),
            reset_image: true,
            reset_usage: 0.9,
        };
        assert!(policy.identity(None, "image@new").is_some());
        assert!(policy.identity(Some(99), "image@new").is_some());
        assert!(policy.identity(Some(100), "image@old").is_some());
        assert!(policy.identity(Some(100), "image@new\n").is_none());
        policy.reset_image = false;
        assert!(policy.identity(Some(100), "image@old").is_none());
        assert!(policy.identity(Some(99), "image@old").is_some());
        assert!(policy.usage(89, 100).is_none());
        assert!(policy.usage(90, 100).is_some());
        assert!(policy.usage(100, 100).is_some());
        policy.reset_usage = 1.0;
        assert!(policy.usage(99, 100).is_none());
        assert!(policy.usage(100, 100).is_some());
    }
}
