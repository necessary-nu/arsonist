//! What the log and `mesh status` say of balanced names.

use super::Balance;
use super::files::Files;
use super::sight::Sight;
use crate::info;
use arsonist_mesh::status::{MemberReport, NameReport};

impl Balance {
    // [spec:ars:req:network.balanced.status]
    pub(super) fn report(&self, files: &Files, sights: &[Vec<Sight>]) -> Vec<NameReport> {
        let names = self.names.iter().zip(sights);
        names
            .map(|(name, sights)| NameReport {
                network: self.network(name).to_string(),
                name: name.name.clone(),
                address: files
                    .assignments
                    .names()
                    .get(self.network(name), &name.name),
                members: name
                    .members
                    .iter()
                    .zip(sights)
                    .map(|(member, sight)| MemberReport {
                        name: member.to_string(),
                        live: sight.live.is_ok(),
                        why: sight.live.clone().err(),
                    })
                    .collect(),
            })
            .collect()
    }

    /// Leaves `reports` for the status file, logging each member that
    /// starts or stops being live, and why.
    // [spec:ars:req:network.balanced.status]
    pub(super) fn publish(&self, reports: Vec<NameReport>) {
        let mut last = self.reports.lock().expect("reports lock");
        if *last == reports {
            return;
        }
        for (i, report) in reports.iter().enumerate() {
            for (j, member) in report.members.iter().enumerate() {
                let before = last.get(i).and_then(|r| r.members.get(j));
                if before.map(|m| (m.live, &m.why)) == Some((member.live, &member.why)) {
                    continue;
                }
                let whose = format!("{} on network {}", report.name, report.network);
                match &member.why {
                    None => info!("mesh: {whose}: {} is live", member.name),
                    Some(why) => info!("mesh: {whose}: {} is not live: {why}", member.name),
                }
            }
        }
        *last = reports;
    }
}
