//! The bodies of the live stream's operations, one file per operation
//! family (plan of mimid-1wgh.12 §3). The connection (`super::connection`)
//! decodes a request, calls the function here and encodes what it
//! returns, so the checks of an operation are in one place.

pub(super) mod chat_set;
pub(super) mod client;
pub(super) mod consent;
pub(super) mod group_info;
pub(super) mod key_material;
pub(crate) mod key_package;
pub(super) mod room_common;
pub(super) mod room_create;
pub(super) mod room_report_abuse;
pub(super) mod room_send;
pub(super) mod room_unbind;
pub(super) mod room_update;
