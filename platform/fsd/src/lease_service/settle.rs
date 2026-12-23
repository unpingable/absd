//! One registry is the sole issuer holder. Sealing and PREPARE run on
//! the same serving turn, so no new derivation can interleave the cut.
use super::*;
use crate::generation::{Frame as Record, Message};
use crate::session::Grant;

impl<K: Kernel> Registry<K> {
    pub fn seal<D: Device>(&mut self, server: &mut Server<D>, fence: Record) -> Result<(), i64> {
        let mut seal = server.begin_seal(fence, true)?;
        if self.unknown || self.closing || self.last_start >= fence.request.id {
            return Err(status::IO);
        }
        let mut withdraw = Vec::new();
        for (row, entry) in self.rows.iter().enumerate() {
            let Some(entry) = entry else {
                continue;
            };
            let grant = entry.grant.ok_or(status::IO)?;
            if grant.request.is_none() {
                continue;
            }
            Self::include(&mut seal, fence, grant)?;
            withdraw.push(row);
        }
        for grant in &self.retired {
            Self::include(&mut seal, fence, *grant)?;
        }
        server.install_seal(seal);
        for row in withdraw {
            self.withdraw(server, row);
        }
        Ok(())
    }
    fn include(seal: &mut crate::settlement::Seal, fence: Record, grant: Grant) -> Result<(), i64> {
        let start = grant.request.ok_or(status::DENIED)?;
        if grant.issuer != fence.peer.issuer
            || start.generation != fence.request.generation
            || start.id >= fence.request.id
        {
            return Err(status::DENIED);
        }
        seal.add(Message::Retired(grant.member));
        Ok(())
    }
    /// Kernel retirement proves physical and filesystem settlement only.
    /// A process still ending is checked independently, by exact incarnation.
    /// If a row is reused before this observation, the evidence is lost:
    /// preserve Unknown, never credit the successor's status.
    pub(super) fn check_process<D: Device>(&mut self, server: &mut Server<D>, row: usize) {
        let Some(at) = self
            .retired
            .iter()
            .position(|g| g.member.reference.words()[0] == row as u64)
        else {
            return;
        };
        let grant = self.retired[at];
        let Ok(observation) = self.observe(grant.member.reference) else {
            return;
        };
        if observation.phase() == 4 && observation.process_settled() && matches(grant, observation)
        {
            server.confirm_retired(grant);
            self.retired.swap_remove(at);
        }
    }
    pub(super) fn record<D: Device>(
        &mut self,
        server: &mut Server<D>,
        grant: Grant,
        retired: LeaseStatus,
    ) -> Result<(), i64> {
        if !matches(grant, retired) {
            self.unknown = true;
            return Err(status::BAD_HANDLE);
        }
        if retired.process_settled() {
            server.confirm_retired(grant);
        } else {
            self.retired.push(grant);
        }
        Ok(())
    }
}
fn matches(grant: Grant, status: LeaseStatus) -> bool {
    let w = status.words();
    let m = grant.member;
    status.reference() == m.reference
        && [w[8], w[9]] == grant.issuer
        && w[3] == m.process
        && [w[5], w[6]] == m.account
        && w[7] == m.root
        && (if m.process == m.root {
            w[10] == 0 && [w[11], w[12]] == m.constructor && w[13] == 1
        } else {
            w[10] == 1
        })
}
