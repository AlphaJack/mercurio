//! Sending a notification and rendering its result: the logs of the call as text, HTML or `{"error", "details"}`.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use mercurio::{AsyncMercurio, Message, Report, TagFilter, TemplateVars, transport::BoxFuture};
use serde_json::{Value, json};
use tokio::sync::{OwnedSemaphorePermit, mpsc};

use super::api::{self, types};
use super::call::Call;

/// One log line of a notification call.
#[derive(Debug, Clone)]
pub(super) struct LogEntry {
    pub level: &'static str,
    pub time: SystemTime,
    pub message: String,
    pub service: Option<String>,
}

impl LogEntry {
    pub(super) fn new(level: &'static str, message: String, service: Option<String>) -> Self {
        LogEntry { level, time: SystemTime::now(), message, service }
    }

    /// `[level, time, message]`, as a JSON reply's `details` and the webhook's `output` list it.
    pub(super) fn row(&self) -> Vec<Value> {
        vec![self.level.into(), self.asctime().into(), self.message.clone().into()]
    }

    /// `YYYY-MM-DD HH:MM:SS,mmm` (UTC).
    pub(super) fn asctime(&self) -> String {
        let d = self.time.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
        let (y, mo, da, h, mi, s) = mercurio::__private::utc_parts(d.as_secs());
        format!("{y:04}-{mo:02}-{da:02} {h:02}:{mi:02}:{s:02},{:03}", d.subsec_millis())
    }

    pub(super) fn line(&self) -> String {
        format!("{} - {} - {}", self.asctime(), self.level, self.message)
    }
}

/// Log entries for a finished call: one per service notified.
pub(super) fn report_logs(report: &Report) -> Vec<LogEntry> {
    let mut logs = Vec::new();
    for e in &report.entries {
        let service = Some(e.service.to_owned());
        if e.delivery.is_success() {
            logs.push(LogEntry::new("INFO", format!("Sent {} notification.", e.label), service));
        } else {
            for o in e.delivery.outcomes.iter().filter(|o| o.result.is_err()) {
                let why = o.result.as_ref().err().map(ToString::to_string).unwrap_or_default();
                logs.push(LogEntry::new(
                    "ERROR",
                    format!("Failed to send {} notification: {why}", e.label),
                    service.clone(),
                ));
            }
        }
    }
    logs
}

/// The logs of a call, in the format the client reads.
pub(super) enum Logs {
    Text(String),
    Html(String),
    Json(types::NotifyResult),
}

pub(super) fn render(call: &Call<'_>, logs: &[LogEntry], error: Option<&str>) -> Logs {
    if call.json {
        let details: Vec<Vec<Value>> = logs.iter().map(LogEntry::row).collect();
        // Each row is three strings, as the spec asks: the check never fails.
        return types::NotifyResultDetails::try_from(details).map_or_else(
            |e| Logs::Text(e.to_string()),
            |details| Logs::Json(types::NotifyResult { error: error.map(str::to_owned), details }),
        );
    }
    if call.html {
        let mut html = String::from("<ul class=\"logs\">");
        for l in logs {
            html.push_str(&format!(
                "<li class=\"log_{lvl}\"><div class=\"log_time\">{t}</div><div class=\"log_level\">{lvl}</div><div class=\"log_msg\">{m}</div></li>",
                lvl = l.level,
                t = l.asctime(),
                m = html_escape(&l.message)
            ));
        }
        html.push_str("</ul>");
        return Logs::Html(html);
    }
    let mut text = logs.iter().map(LogEntry::line).collect::<Vec<_>>().join("\n");
    if text.is_empty() {
        text = error.unwrap_or_default().to_owned();
    }
    Logs::Text(text)
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#x27;")
}

/// What to send.
pub(super) struct Job {
    pub notifier: AsyncMercurio,
    pub message: Message,
    pub filter: TagFilter,
    pub vars: TemplateVars,
    /// `Some(key)` for a stored configuration.
    pub key: Option<String>,
}

impl Job {
    /// Send, with every log line of the call (the library's own and one per finished service) going to `on_log` as it happens.
    pub(super) async fn run(&self, on_log: Arc<dyn Fn(LogEntry) + Send + Sync>) -> Report {
        let sink: crate::logging::Sink = {
            let on_log = on_log.clone();
            Arc::new(move |level, message| on_log(LogEntry::new(level_name(level), message, None)))
        };
        let on_entry = |entry: &mercurio::ReportEntry| {
            for l in entry_logs(entry) {
                on_log(l);
            }
        };
        let send = self.notifier.notify_with(
            &self.message,
            mercurio::NotifyOptions::new().tags(&self.filter).vars(&self.vars).on_entry(&on_entry),
        );
        crate::logging::capture(sink, send).await
    }

    /// The 424 message for this kind of call.
    pub(super) fn failure_message(&self) -> &'static str {
        if self.key.is_some() {
            "One or more notification could not be sent"
        } else {
            "One or more notifications could not be sent"
        }
    }
}

/// The outcome of a call: whether every service was notified, and its logs.
pub(super) struct Delivered {
    pub ok: bool,
    pub logs: Logs,
}

pub(super) async fn deliver(call: &Call<'_>, job: &Job, level: u8) -> (Delivered, Report, Vec<LogEntry>) {
    let collected = Arc::new(std::sync::Mutex::new(Vec::new()));
    let report = {
        let collected = collected.clone();
        job.run(Arc::new(move |l| collected.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(l))).await
    };
    let all = std::mem::take(&mut *collected.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
    let logs = filter_level(all.clone(), level);
    call.note("services", report.entries.len());
    call.note("failed", report.entries.iter().filter(|e| !e.delivery.is_success()).count());
    let delivered = if report.is_success() {
        Delivered { ok: true, logs: render(call, &logs, None) }
    } else {
        call.note("fault", job.failure_message());
        Delivered { ok: false, logs: render(call, &logs, Some(job.failure_message())) }
    };
    (delivered, report, all)
}

/// The name of a `tracing` level, as the logs show it.
fn level_name(level: tracing::Level) -> &'static str {
    match level {
        tracing::Level::ERROR => "ERROR",
        tracing::Level::WARN => "WARNING",
        tracing::Level::INFO => "INFO",
        tracing::Level::DEBUG => "DEBUG",
        tracing::Level::TRACE => "TRACE",
    }
}

/// Numeric log level of a level name (`TRACE` 5 ... `CRITICAL` 50).
pub(super) fn level_value(name: &str) -> Option<u8> {
    match name.trim().to_ascii_uppercase().as_str() {
        "TRACE" => Some(5),
        "DEBUG" => Some(10),
        "INFO" => Some(20),
        "WARNING" => Some(30),
        "ERROR" => Some(40),
        "CRITICAL" => Some(50),
        _ => None,
    }
}

/// Keep the entries at or above `level`.
pub(super) fn filter_level(logs: Vec<LogEntry>, level: u8) -> Vec<LogEntry> {
    logs.into_iter().filter(|l| level_value(l.level).unwrap_or(20) >= level).collect()
}

fn entry_logs(e: &mercurio::ReportEntry) -> Vec<LogEntry> {
    let mut report = Report::default();
    report.entries.push(e.clone());
    report_logs(&report)
}

/// One Server-Sent Event.
pub(super) fn sse(event: types::StreamEventEvent, data: &Value) -> honig::Sse<types::StreamEvent> {
    honig::Sse::Item(types::StreamEvent { event, data: data.to_string() })
}

fn log_event(l: &LogEntry) -> honig::Sse<types::StreamEvent> {
    let data = json!({"level": l.level, "asctime": l.asctime(), "message": l.message, "service": l.service});
    sse(types::StreamEventEvent::Log, &data)
}

/// Called once a streamed job has finished, with its report and logs.
pub(super) type OnDone = Box<dyn FnOnce(Report, Vec<LogEntry>) -> BoxFuture<'static, ()> + Send>;

/// Runs the job in a task, sending a `log` event as each service finishes and a final `result` event; `done` gets the report and logs. While idle the stream sends a heartbeat comment.
pub(super) fn stream(
    job: Job,
    level: u8,
    slot: OwnedSemaphorePermit,
    heartbeat: Duration,
    done: OnDone,
) -> api::Items<types::StreamEvent> {
    type Record = honig::Sse<types::StreamEvent>;
    let (tx, rx) = mpsc::unbounded_channel::<Record>();
    let send = move |tx: &mpsc::UnboundedSender<Record>, event: Record| {
        if tx.send(event).is_err() {
            log::debug!("stream client went away");
        }
    };
    send(&tx, honig::Sse::Comment("connected".into()));
    tokio::spawn(async move {
        let collected = Arc::new(std::sync::Mutex::new(Vec::new()));
        let report = {
            let (collected, tx) = (collected.clone(), tx.clone());
            job.run(Arc::new(move |l: LogEntry| {
                if level_value(l.level).unwrap_or(20) >= level {
                    send(&tx, log_event(&l));
                }
                collected.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(l);
            }))
            .await
        };
        let status = report.status().as_str().to_ascii_uppercase();
        send(&tx, sse(types::StreamEventEvent::Result, &json!({"status": status})));
        drop(tx);
        let logs = std::mem::take(&mut *collected.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        done(report, logs).await;
    });
    // The stream holds `slot` until the client has the last event; a heartbeat comment after `heartbeat` without one.
    api::Items::events(futures_util::stream::unfold((rx, slot), move |(mut rx, slot)| async move {
        let event = tokio::select! {
            e = rx.recv() => e?,
            () = tokio::time::sleep(heartbeat) => honig::Sse::Comment("heartbeat".into()),
        };
        Some((event, (rx, slot)))
    }))
    // The heartbeat above is the one apprise-api's clients know.
    .no_keep_alive()
}
