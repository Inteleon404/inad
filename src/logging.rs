//! Logging: terminal output plus an in-memory capture for the session log.
//!
//! `tracing` is configured with an env-filter and, next to the terminal
//! formatter (standard error, so standard output stays machine-readable), a
//! second layer that copies every event into a
//! [`LogCapture`]. The capture is what becomes `logs/collection.log` in the
//! session archive.
//!
//! Secret redaction rests on the [`Secret`](crate::credential::Secret) type,
//! which never prints its value. As a second line of defence,
//! [`redact`] removes any occurrence of a known secret from a text before it
//! is written into an archive.

use std::sync::{Arc, Mutex};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{fmt, EnvFilter, Layer};

/// The events emitted since [`init`].
#[derive(Clone, Default)]
pub struct LogCapture {
    lines: Arc<Mutex<Vec<String>>>,
}

impl LogCapture {
    /// A copy of the captured lines.
    pub fn lines(&self) -> Vec<String> {
        self.lines.lock().map(|l| l.clone()).unwrap_or_default()
    }
}

/// Copies events into the capture.
struct CaptureLayer {
    lines: Arc<Mutex<Vec<String>>>,
}

/// Formats an event's message and fields.
struct Fields {
    text: String,
}

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.text.push_str(&format!("{:?}", value));
        } else {
            self.text
                .push_str(&format!(" {}={:?}", field.name(), value));
        }
    }
}

impl<S: tracing::Subscriber> Layer<S> for CaptureLayer {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut fields = Fields {
            text: String::new(),
        };
        event.record(&mut fields);
        let line = format!(
            "{} {:<5} {}",
            chrono::Local::now().format("%Y-%m-%dT%H:%M:%S%.3f%:z"),
            event.metadata().level(),
            fields.text
        );
        if let Ok(mut lines) = self.lines.lock() {
            lines.push(line);
        }
    }
}

/// Initialise the global tracing subscriber and return the log capture.
///
/// - `verbose`: enable INFO-level events
/// - `debug`: enable DEBUG-level events and source locations
/// - `quiet`: suppress everything except WARN/ERROR
///
/// Events go to standard error; standard output carries only command output
/// (JSON, CSV, reports), so it can be piped safely. If `RUST_LOG` is set in
/// the environment, it overrides the flags.
pub fn init(verbose: bool, debug: bool, quiet: bool) -> LogCapture {
    let default = if debug {
        "debug"
    } else if verbose {
        "info"
    } else if quiet {
        "warn"
    } else {
        "warn,inad=info"
    };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default));
    let capture = LogCapture::default();
    let fmt_layer = fmt::layer()
        .with_writer(std::io::stderr)
        .with_ansi(color_enabled())
        .with_target(debug)
        .with_file(debug)
        .with_line_number(debug)
        .with_filter(filter);
    let capture_layer = CaptureLayer {
        lines: capture.lines.clone(),
    };
    // A second initialisation (tests, nested runs) keeps the first subscriber.
    let _ = tracing_subscriber::registry()
        .with(fmt_layer)
        .with(capture_layer)
        .try_init();
    capture
}

/// Colours only for an interactive terminal that does not opt out.
fn color_enabled() -> bool {
    std::env::var_os("NO_COLOR").is_none() && unsafe { libc::isatty(libc::STDERR_FILENO) == 1 }
}

/// Replace every non-empty secret in `text` with `[REDACTED]`.
pub fn redact(text: &str, secrets: &[&str]) -> String {
    let mut out = text.to_string();
    for secret in secrets.iter().filter(|s| !s.is_empty()) {
        if out.contains(secret) {
            out = out.replace(secret, "[REDACTED]");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_removes_known_secrets() {
        assert_eq!(
            redact("bind as user with pw", &["pw"]),
            "bind as user with [REDACTED]"
        );
        assert_eq!(redact("nothing here", &[""]), "nothing here");
        assert_eq!(redact("plain", &[]), "plain");
        assert_eq!(
            redact("twice pw and pw", &["pw"]),
            "twice [REDACTED] and [REDACTED]"
        );
    }

    #[test]
    fn capture_layer_records_events() {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let layer = CaptureLayer {
            lines: lines.clone(),
        };
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(host = "dc01", "connecting");
            tracing::warn!("something odd");
        });
        let lines = lines.lock().unwrap().clone();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].ends_with("INFO  connecting host=\"dc01\""));
        assert!(lines[1].contains("WARN  something odd"));
    }

    #[test]
    fn init_returns_a_capture() {
        let capture = init(false, false, true);
        assert!(capture.lines().is_empty());
    }
}
