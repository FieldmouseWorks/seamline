//! In-memory state store bridging TicketsCAD v4's API read/write asymmetry.
//!
//! Because `GET /api/external/v1/incidents/<id>` omits assignments and incident
//! action notes, and `responder.status_changed` for assignment updates carries
//! only `assign_id` (not `ticket_id` or `responder_id`), [`IncidentStore`]
//! maintains per-incident assignments, notes, disposition slugs, and a reverse
//! index from `assign_id` to `(ticket_id, responder_id)`.

use std::collections::BTreeMap;

use time::OffsetDateTime;

use crate::model::Responder;
use crate::webhook::ParsedEvent;

/// One responder assignment tracked from `assign.created` / `responder.status_changed`.
#[derive(Debug, Clone)]
pub struct TrackedAssignment {
    pub assign_id: i64,
    pub responder_id: i64,
    pub responder: Option<Responder>,
    pub status: String,
    pub dispatched_at: OffsetDateTime,
    pub status_at: OffsetDateTime,
}

/// One incident narrative note tracked from `incident.note_added`.
#[derive(Debug, Clone)]
pub struct TrackedNote {
    pub action_id: i64,
    pub at: OffsetDateTime,
    pub by: String,
    pub text: String,
    pub likely_truncated: bool,
}

/// Accumulated non-REST state for a single TicketsCAD incident.
#[derive(Debug, Clone, Default)]
pub struct IncidentState {
    pub assignments: BTreeMap<i64, TrackedAssignment>,
    pub notes: BTreeMap<i64, TrackedNote>,
    pub missing_text_note_count: usize,
    pub disposition_code: Option<String>,
    pub last_actor: Option<String>,
    pub last_event_time: Option<OffsetDateTime>,
    pub snapshot_seq: u32,
    /// Map of TicketsCAD numeric user IDs to usernames learned from webhooks
    /// (`GET /incidents/<id>` exposes only numeric `_by` with no users endpoint).
    pub known_users: BTreeMap<i64, String>,
}

/// Result of applying a [`ParsedEvent`] to [`IncidentStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyOutcome {
    /// Ticket IDs whose EIDO snapshot should now be refreshed and emitted.
    pub affected_tickets: Vec<i64>,
    /// Responder ID that should be fetched if not yet in the responder cache.
    pub needs_responder: Option<i64>,
    /// Diagnostic warnings (e.g. an assignment status webhook arrived for an
    /// `assign_id` created before the adapter started).
    pub warnings: Vec<String>,
}

/// Tracks live TicketsCAD incident state across webhook deliveries.
#[derive(Debug, Clone, Default)]
pub struct IncidentStore {
    incidents: BTreeMap<i64, IncidentState>,
    assign_index: BTreeMap<i64, (i64, i64)>,
    /// Assignments whose `assign.created` delivery is in-flight or awaiting
    /// sender retry after a transient failure (`assign_id -> (responder_id, seen_at)`).
    /// Entries stay active across transient failures until `assign.created`
    /// commits or the replay window expires, preventing dependent status
    /// retries that arrive first from committing with zero affected tickets.
    pending_assigns: BTreeMap<i64, (i64, OffsetDateTime)>,
    responders: BTreeMap<i64, Responder>,
    synthetic_action_seq: i64,
}

impl IncidentStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn incident(&self, ticket_id: i64) -> Option<&IncidentState> {
        self.incidents.get(&ticket_id)
    }

    pub fn has_responder(&self, responder_id: i64) -> bool {
        self.responders.contains_key(&responder_id)
    }

    /// Caches a responder fetched via REST and backfills any tracked assignment
    /// referencing that responder.
    pub fn cache_responder(&mut self, responder: Responder) {
        let id = responder.id;
        for state in self.incidents.values_mut() {
            for assign in state.assignments.values_mut() {
                if assign.responder_id == id {
                    assign.responder = Some(responder.clone());
                }
            }
        }
        self.responders.insert(id, responder);
    }

    /// Increments and returns the monotonic snapshot sequence for `ticket_id`.
    pub fn next_snapshot_seq(&mut self, ticket_id: i64) -> u32 {
        let st = self.incidents.entry(ticket_id).or_default();
        st.snapshot_seq = st.snapshot_seq.saturating_add(1);
        st.snapshot_seq
    }

    /// Marks an `assign.created` delivery as pending so concurrent or early
    /// dependent status/unassign events return retryable `409 Conflict` instead
    /// of dropping updates. Retained across transient `assign.created` failures
    /// until `clear_pending_assign` commits or `ttl_secs` elapses.
    pub fn mark_pending_assign(&mut self, assign_id: i64, responder_id: i64, now: OffsetDateTime) {
        self.pending_assigns.insert(assign_id, (responder_id, now));
    }

    /// Clears a pending `assign.created` marker once committed to `assign_index`.
    pub fn clear_pending_assign(&mut self, assign_id: i64) {
        self.pending_assigns.remove(&assign_id);
    }

    /// Returns `true` if `event` depends on an `assign.created` delivery that is
    /// in-flight or awaiting retry within `ttl_secs`.
    pub fn conflicts_with_pending_assign(
        &mut self,
        event: &ParsedEvent,
        now: OffsetDateTime,
        ttl_secs: i64,
    ) -> bool {
        let ttl = time::Duration::seconds(ttl_secs.max(1));
        self.pending_assigns
            .retain(|_, (_, seen_at)| (now - *seen_at) <= ttl);
        match event {
            ParsedEvent::AssignStatusChanged { assign_id, .. }
            | ParsedEvent::AssignRemoved { assign_id, .. } => {
                !self.assign_index.contains_key(assign_id)
                    && self.pending_assigns.contains_key(assign_id)
            }
            ParsedEvent::ResponderStatusChanged { responder_id, .. } => self
                .pending_assigns
                .values()
                .any(|(rid, _)| rid == responder_id),
            _ => false,
        }
    }

    /// Read-only inspection returning `(affected_tickets, needs_responder)` so
    /// callers can perform async REST fetches before mutating live store state.
    pub fn plan_event(&self, event: &ParsedEvent) -> (Vec<i64>, Option<i64>) {
        match event {
            ParsedEvent::IncidentChanged { ticket_id, .. }
            | ParsedEvent::NoteAdded { ticket_id, .. } => (vec![*ticket_id], None),
            ParsedEvent::AssignCreated {
                ticket_id,
                responder_id,
                ..
            } => {
                let needs = (!self.responders.contains_key(responder_id)).then_some(*responder_id);
                (vec![*ticket_id], needs)
            }
            ParsedEvent::AssignRemoved {
                assign_id,
                ticket_id,
                ..
            } => {
                let tid =
                    ticket_id.or_else(|| self.assign_index.get(assign_id).map(|(tid, _)| *tid));
                (tid.into_iter().collect(), None)
            }
            ParsedEvent::AssignStatusChanged { assign_id, .. } => {
                let Some(&(tid, responder_id)) = self.assign_index.get(assign_id) else {
                    return (Vec::new(), None);
                };
                let needs = (!self.responders.contains_key(&responder_id)).then_some(responder_id);
                (vec![tid], needs)
            }
            ParsedEvent::ResponderStatusChanged {
                responder_id,
                new_status: Some(_),
                ..
            } => {
                let affected = self
                    .incidents
                    .iter()
                    .filter_map(|(&tid, st)| {
                        st.assignments
                            .values()
                            .any(|a| a.responder_id == *responder_id)
                            .then_some(tid)
                    })
                    .collect();
                (affected, None)
            }
            ParsedEvent::ResponderStatusChanged {
                new_status: None, ..
            }
            | ParsedEvent::TestPing
            | ParsedEvent::IgnoredLegacy(_)
            | ParsedEvent::IgnoredOther(_) => (Vec::new(), None),
        }
    }

    /// Applies one parsed webhook event to the store and reports which ticket(s)
    /// should be refreshed via REST and re-emitted as EIDOs.
    pub fn apply_event(
        &mut self,
        event: &ParsedEvent,
        received_at: OffsetDateTime,
    ) -> ApplyOutcome {
        let mut out = ApplyOutcome {
            affected_tickets: Vec::new(),
            needs_responder: None,
            warnings: Vec::new(),
        };

        let record_actor =
            |st: &mut IncidentState, actor_id: Option<i64>, actor: &Option<String>| {
                if let Some(name) = actor {
                    st.last_actor = Some(name.clone());
                    if let Some(id) = actor_id {
                        st.known_users.insert(id, name.clone());
                    }
                }
            };

        match event {
            ParsedEvent::IncidentChanged {
                ticket_id,
                actor_id,
                actor,
                event_time,
                disposition_code,
                ..
            } => {
                let st = self.incidents.entry(*ticket_id).or_default();
                record_actor(st, *actor_id, actor);
                st.last_event_time = Some(event_time.unwrap_or(received_at));
                if let Some(code) = disposition_code {
                    st.disposition_code = Some(code.clone());
                }
                out.affected_tickets.push(*ticket_id);
            }
            ParsedEvent::NoteAdded {
                ticket_id,
                action_id,
                text,
                likely_truncated,
                actor_id,
                actor,
                event_time,
            } => {
                let st = self.incidents.entry(*ticket_id).or_default();
                let at = event_time.unwrap_or(received_at);
                record_actor(st, *actor_id, actor);
                st.last_event_time = Some(at);
                if let Some(body) = text {
                    let key = action_id.unwrap_or_else(|| {
                        self.synthetic_action_seq -= 1;
                        self.synthetic_action_seq
                    });
                    st.notes.insert(
                        key,
                        TrackedNote {
                            action_id: key,
                            at,
                            by: actor.clone().unwrap_or_else(|| "ticketscad".to_owned()),
                            text: body.clone(),
                            likely_truncated: *likely_truncated,
                        },
                    );
                } else {
                    st.missing_text_note_count += 1;
                }
                out.affected_tickets.push(*ticket_id);
            }
            ParsedEvent::AssignCreated {
                assign_id,
                ticket_id,
                responder_id,
                actor_id,
                actor,
                event_time,
            } => {
                let at = event_time.unwrap_or(received_at);
                self.assign_index
                    .insert(*assign_id, (*ticket_id, *responder_id));
                let cached = self.responders.get(responder_id).cloned();
                if cached.is_none() {
                    out.needs_responder = Some(*responder_id);
                }
                let st = self.incidents.entry(*ticket_id).or_default();
                record_actor(st, *actor_id, actor);
                st.last_event_time = Some(at);
                st.assignments.insert(
                    *assign_id,
                    TrackedAssignment {
                        assign_id: *assign_id,
                        responder_id: *responder_id,
                        responder: cached,
                        status: "dispatched".to_owned(),
                        dispatched_at: at,
                        status_at: at,
                    },
                );
                out.affected_tickets.push(*ticket_id);
            }
            ParsedEvent::AssignRemoved {
                assign_id,
                ticket_id,
                actor_id,
                actor,
                event_time,
                ..
            } => {
                let at = event_time.unwrap_or(received_at);
                let indexed_ticket = self.assign_index.remove(assign_id).map(|(tid, _)| tid);
                let Some(tid) = ticket_id.or(indexed_ticket) else {
                    out.warnings.push(format!(
                        "assign.removed for assign #{assign_id} had no ticket_id and was not \
                         present in local state (likely created before adapter startup)"
                    ));
                    return out;
                };
                let st = self.incidents.entry(tid).or_default();
                record_actor(st, *actor_id, actor);
                st.last_event_time = Some(at);
                st.assignments.remove(assign_id);
                out.affected_tickets.push(tid);
            }
            ParsedEvent::AssignStatusChanged {
                assign_id,
                new_status,
                actor_id,
                actor,
                event_time,
            } => {
                let at = event_time.unwrap_or(received_at);
                let Some(&(tid, responder_id)) = self.assign_index.get(assign_id) else {
                    out.warnings.push(format!(
                        "responder.status_changed for assign #{assign_id} (-> {new_status}) \
                         omits ticket_id/responder_id and assign #{assign_id} is unknown \
                         (likely assigned before adapter startup)"
                    ));
                    return out;
                };
                if !self.responders.contains_key(&responder_id) {
                    out.needs_responder = Some(responder_id);
                }
                let st = self.incidents.entry(tid).or_default();
                record_actor(st, *actor_id, actor);
                st.last_event_time = Some(at);
                if let Some(assign) = st.assignments.get_mut(assign_id) {
                    assign.status = new_status.clone();
                    assign.status_at = at;
                }
                out.affected_tickets.push(tid);
            }
            ParsedEvent::ResponderStatusChanged {
                responder_id,
                new_status,
                actor_id,
                actor,
                event_time,
            } => {
                let at = event_time.unwrap_or(received_at);
                let Some(status) = new_status else {
                    return out;
                };
                for (&tid, st) in &mut self.incidents {
                    let mut touched = false;
                    for assign in st.assignments.values_mut() {
                        if assign.responder_id == *responder_id {
                            assign.status = status.clone();
                            assign.status_at = at;
                            touched = true;
                        }
                    }
                    if touched {
                        record_actor(st, *actor_id, actor);
                        st.last_event_time = Some(at);
                        out.affected_tickets.push(tid);
                    }
                }
            }
            ParsedEvent::TestPing
            | ParsedEvent::IgnoredLegacy(_)
            | ParsedEvent::IgnoredOther(_) => {}
        }

        out
    }
}
