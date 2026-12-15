#![forbid(unsafe_code)]

//! `HOLARCHY` asynchronous observation-revision & deterministic offline replay journal.
//!
//! Closes superseded `(entity, attribute)` premises via `valid_to = Some(effective_epoch)`,
//! cascades invalidation to dependent derived commitments/conclusions via BFS, and enforces
//! idempotent event-ID acceptance with fail-closed conflict rejection.
//!
//! Time complexity: `O(log N_ep + D_dep)` per `apply_revision`; `O(log N_ep)` per
//! `register_dependent`; `O(N_ep * (log N_ep + D_dep))` for full offline replay.
//! Space complexity: `O(N_ep + E_dep)` across recorded premises and dependency edges.

use std::collections::{BTreeMap, VecDeque};

use hexcore_kernel::epistemic::EpistemicStatus;
use hexcore_ports::verification::sha256_bytes;

/// Monotonic identifier for a bi-temporal premise or dependent commitment node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PremiseId(pub u64);

/// Asynchronous environmental/carrier observation revision admitted into the journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationRevisionEvent {
    pub event_id: u64,
    pub entity: String,
    pub attribute: String,
    pub source: String,
    pub source_revision: u64,
    pub value: String,
    pub effective_epoch: u64,
}

/// Stored bi-temporal premise or derived commitment record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BiTemporalPremise {
    pub id: PremiseId,
    pub entity: String,
    pub attribute: String,
    pub source: String,
    pub source_revision: u64,
    pub value: String,
    pub valid_from: u64,
    pub valid_to: Option<u64>,
    pub status: EpistemicStatus,
}

/// Atomic receipt returned by [`BiTemporalReplayJournal::apply_revision`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevisionReceipt {
    pub event_id: u64,
    pub premise_id: PremiseId,
    pub closed_premise_ids: Vec<PremiseId>,
    pub invalidated_dependent_ids: Vec<PremiseId>,
    pub idempotent_replay: bool,
    pub state_digest: [u8; 32],
}

/// Errors emitted by [`BiTemporalReplayJournal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayError {
    ConflictingEventId {
        event_id: u64,
    },
    StaleSourceRevision {
        entity: String,
        attribute: String,
        current: u64,
        incoming: u64,
    },
    UnknownPremise(PremiseId),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JournalOp {
    Revision(ObservationRevisionEvent),
    Dependent {
        parent: PremiseId,
        label: String,
        effective_epoch: u64,
    },
}

/// Deterministic bi-temporal premise-revision & dependency-invalidation journal.
#[derive(Debug, Clone)]
pub struct BiTemporalReplayJournal {
    next_id: u64,
    premises: BTreeMap<PremiseId, BiTemporalPremise>,
    active_by_key: BTreeMap<(String, String), PremiseId>,
    dependents: BTreeMap<PremiseId, Vec<PremiseId>>,
    accepted_events: BTreeMap<u64, ([u8; 32], RevisionReceipt)>,
    ops: Vec<JournalOp>,
    digest: [u8; 32],
}

impl Default for BiTemporalReplayJournal {
    fn default() -> Self {
        Self::new()
    }
}

impl BiTemporalReplayJournal {
    /// Creates an empty replay journal (`O(1)` time & space).
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_id: 1,
            premises: BTreeMap::new(),
            active_by_key: BTreeMap::new(),
            dependents: BTreeMap::new(),
            accepted_events: BTreeMap::new(),
            ops: Vec::new(),
            digest: sha256_bytes(b"hexcore.holarchy.replay.v1"),
        }
    }

    /// Admits an asynchronous observation revision, closing any prior active premise on
    /// `(entity, attribute)` with `valid_to = Some(effective_epoch)` and invalidating
    /// transitive dependents (`O(log N_ep + D_dep)` time, `O(D_dep)` aux space).
    pub fn apply_revision(
        &mut self,
        event: ObservationRevisionEvent,
    ) -> Result<RevisionReceipt, ReplayError> {
        let ev_hash = hash_revision_event(&event);
        if let Some((prev_hash, prev_receipt)) = self.accepted_events.get(&event.event_id) {
            if *prev_hash == ev_hash {
                let mut replay = prev_receipt.clone();
                replay.idempotent_replay = true;
                return Ok(replay);
            }
            return Err(ReplayError::ConflictingEventId {
                event_id: event.event_id,
            });
        }

        let key = (event.entity.clone(), event.attribute.clone());
        let mut closed_premise_ids = Vec::new();
        let mut invalidated_dependent_ids = Vec::new();

        if let Some(&prev_id) = self.active_by_key.get(&key)
            && let Some(prev) = self.premises.get(&prev_id)
        {
            if prev.source == event.source && event.source_revision < prev.source_revision {
                return Err(ReplayError::StaleSourceRevision {
                    entity: event.entity,
                    attribute: event.attribute,
                    current: prev.source_revision,
                    incoming: event.source_revision,
                });
            }
            if let Some(prev_mut) = self.premises.get_mut(&prev_id) {
                prev_mut.valid_to = Some(event.effective_epoch);
            }
            closed_premise_ids.push(prev_id);
            self.cascade_invalidate(
                prev_id,
                event.effective_epoch,
                &mut invalidated_dependent_ids,
            );
        }

        let premise_id = PremiseId(self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        self.premises.insert(
            premise_id,
            BiTemporalPremise {
                id: premise_id,
                entity: event.entity.clone(),
                attribute: event.attribute.clone(),
                source: event.source.clone(),
                source_revision: event.source_revision,
                value: event.value.clone(),
                valid_from: event.effective_epoch,
                valid_to: None,
                status: EpistemicStatus::Observed,
            },
        );
        self.active_by_key.insert(key, premise_id);
        self.advance_digest(
            b"rev",
            premise_id,
            &ev_hash,
            &closed_premise_ids,
            &invalidated_dependent_ids,
        );

        let receipt = RevisionReceipt {
            event_id: event.event_id,
            premise_id,
            closed_premise_ids,
            invalidated_dependent_ids,
            idempotent_replay: false,
            state_digest: self.digest,
        };
        self.accepted_events
            .insert(event.event_id, (ev_hash, receipt.clone()));
        self.ops.push(JournalOp::Revision(event));
        Ok(receipt)
    }

    /// Registers a derived commitment/conclusion depending on `parent` (`O(log N_ep)` time & space).
    pub fn register_dependent(
        &mut self,
        parent: PremiseId,
        label: impl Into<String>,
        effective_epoch: u64,
    ) -> Result<PremiseId, ReplayError> {
        let Some(p) = self.premises.get(&parent) else {
            return Err(ReplayError::UnknownPremise(parent));
        };
        let label_str = label.into();
        let dep_status = if p.valid_to.is_some() || p.status == EpistemicStatus::Invalidated {
            EpistemicStatus::Invalidated
        } else {
            EpistemicStatus::Derived
        };
        let dep_id = PremiseId(self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        self.premises.insert(
            dep_id,
            BiTemporalPremise {
                id: dep_id,
                entity: label_str.clone(),
                attribute: String::from("depends_on"),
                source: String::from("derived"),
                source_revision: 0,
                value: format!("premise:{}", parent.0),
                valid_from: effective_epoch,
                valid_to: (dep_status == EpistemicStatus::Invalidated).then_some(effective_epoch),
                status: dep_status,
            },
        );
        self.dependents.entry(parent).or_default().push(dep_id);
        let label_hash = sha256_bytes(label_str.as_bytes());
        self.advance_digest(b"dep", dep_id, &label_hash, &[parent], &[]);
        self.ops.push(JournalOp::Dependent {
            parent,
            label: label_str,
            effective_epoch,
        });
        Ok(dep_id)
    }

    /// Looks up any recorded premise or dependent by [`PremiseId`] (`O(log N_ep)`).
    #[must_use]
    pub fn get(&self, id: PremiseId) -> Option<&BiTemporalPremise> {
        self.premises.get(&id)
    }

    /// Returns all active grounded premises (`valid_to.is_none() && status.is_grounded()`, `O(N_ep)`).
    #[must_use]
    pub fn active_premises(&self) -> Vec<&BiTemporalPremise> {
        self.premises
            .values()
            .filter(|p| p.valid_to.is_none() && p.status.is_grounded())
            .collect()
    }

    /// Returns the deterministic rolling semantic state digest (`O(1)`).
    #[must_use]
    pub const fn state_digest(&self) -> [u8; 32] {
        self.digest
    }

    /// Replays all logged revisions and dependents into a fresh journal offline (`O(N_ep * (log N_ep + D_dep))`).
    pub fn replay_offline(&self) -> Result<[u8; 32], ReplayError> {
        let mut fresh = Self::new();
        for op in &self.ops {
            match op {
                JournalOp::Revision(ev) => {
                    fresh.apply_revision(ev.clone())?;
                }
                JournalOp::Dependent {
                    parent,
                    label,
                    effective_epoch,
                } => {
                    fresh.register_dependent(*parent, label.clone(), *effective_epoch)?;
                }
            }
        }
        Ok(fresh.state_digest())
    }

    fn cascade_invalidate(&mut self, root: PremiseId, close_epoch: u64, out: &mut Vec<PremiseId>) {
        let mut queue = VecDeque::new();
        queue.push_back(root);
        while let Some(curr) = queue.pop_front() {
            let Some(children) = self.dependents.get(&curr).cloned() else {
                continue;
            };
            for child_id in children {
                if let Some(child) = self.premises.get_mut(&child_id)
                    && child.status != EpistemicStatus::Invalidated
                {
                    child.status = EpistemicStatus::Invalidated;
                    child.valid_to = Some(close_epoch);
                    out.push(child_id);
                    queue.push_back(child_id);
                }
            }
        }
    }

    fn advance_digest(
        &mut self,
        tag: &[u8],
        id: PremiseId,
        payload_hash: &[u8; 32],
        closed: &[PremiseId],
        invalidated: &[PremiseId],
    ) {
        let mut buf = Vec::with_capacity(80 + 8 * (closed.len() + invalidated.len()));
        buf.extend_from_slice(&self.digest);
        buf.extend_from_slice(tag);
        buf.extend_from_slice(&id.0.to_le_bytes());
        buf.extend_from_slice(payload_hash);
        for c in closed {
            buf.extend_from_slice(&c.0.to_le_bytes());
        }
        for inv in invalidated {
            buf.extend_from_slice(&inv.0.to_le_bytes());
        }
        self.digest = sha256_bytes(&buf);
    }
}

fn hash_revision_event(ev: &ObservationRevisionEvent) -> [u8; 32] {
    let mut buf = Vec::with_capacity(
        32 + ev.entity.len() + ev.attribute.len() + ev.source.len() + ev.value.len(),
    );
    buf.extend_from_slice(&ev.event_id.to_le_bytes());
    buf.extend_from_slice(&ev.source_revision.to_le_bytes());
    buf.extend_from_slice(&ev.effective_epoch.to_le_bytes());
    for part in [&ev.entity, &ev.attribute, &ev.source, &ev.value] {
        buf.extend_from_slice(&(part.len() as u32).to_le_bytes());
        buf.extend_from_slice(part.as_bytes());
    }
    sha256_bytes(&buf)
}
