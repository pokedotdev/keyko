//! `--json`: one object on stdout, `{"version":1,"ok":true,"data":...}`, or on failure
//! `{"version":1,"ok":false,"error":{"code","message","action"}}` (plus `data` when a failing
//! command still has a report, as `check` does). Messages for people stay on stderr.

use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Value, json};

use crate::Error;

/// The version of the JSON shape; bumped only for incompatible changes.
pub const VERSION: u32 = 1;

static JSON: AtomicBool = AtomicBool::new(false);

pub fn set_json(on: bool) {
    JSON.store(on, Ordering::Relaxed);
}

/// Whether `--json` was given.
pub fn json() -> bool {
    JSON.load(Ordering::Relaxed)
}

pub fn error_value(err: &Error) -> Value {
    json!({
        "code": err.code,
        "message": err.message,
        "action": err.action,
    })
}

fn print(value: &Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).expect("JSON values always serialize")
    );
}

/// A successful result.
pub fn print_data(data: Value) {
    print(&json!({ "version": VERSION, "ok": true, "data": data }));
}

/// A failure.
pub fn print_error(err: &Error) {
    print(&json!({ "version": VERSION, "ok": false, "error": error_value(err) }));
}

/// A failure that still has a report; returns the error to propagate, already reported.
pub fn print_failed_report(data: Value, err: &Error) -> Error {
    print(&json!({ "version": VERSION, "ok": false, "data": data, "error": error_value(err) }));
    Error::reported()
}
