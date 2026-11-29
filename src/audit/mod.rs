//! High-risk audit intents, outcomes, and delivery outbox (RP-09 / C.10).
mod mask;
mod store;

pub use mask::mask_value;
pub use store::{
    begin_intent, complete_intent, deliver_pending_outbox, list_pending_outbox,
    mark_outbox_delivered, mark_outbox_retry, purge_audit, reconcile_stale_intents, AuditError,
    IntentSpec, Outcome,
};

// Jobs commits its intent/outcome atomically with the control state transition.
pub(crate) use store::{begin_intent_with_limits_conn, begin_intent_conn, complete_intent_conn, IntentHandle};
