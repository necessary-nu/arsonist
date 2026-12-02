use anyhow::{Result, ensure};

use super::protocol::CacheStatus;
use crate::slot::cache::Policy;

pub struct Inspection {
    pub(super) volume_uuid: String,
    pub(super) policy: Policy,
}

impl Inspection {
    pub(super) fn assess(&self, uuid: &str, status: CacheStatus) -> Result<Option<String>> {
        ensure!(
            self.volume_uuid.eq_ignore_ascii_case(uuid),
            "cache report belongs to another volume"
        );
        match status {
            CacheStatus::Ready { used, total } => {
                ensure!(
                    total > 0 && total <= self.policy.bytes && used <= total,
                    "cache report has invalid capacity or usage"
                );
                Ok(self.policy.usage(used, total))
            }
            CacheStatus::Unusable { message } => {
                ensure!(
                    !message.trim().is_empty() && message.len() <= 2048,
                    "invalid cache failure report"
                );
                Ok(Some(format!(
                    "guest cannot use the assigned cache: {message}"
                )))
            }
        }
    }
}
