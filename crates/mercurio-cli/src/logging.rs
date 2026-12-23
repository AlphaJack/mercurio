//! One `tracing` subscriber for every command; the library's `log` records reach it through `tracing-log`.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Map, Value};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record as Values};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::layer::{Context, Layer};
use tracing_subscriber::prelude::*;
use tracing_subscriber::registry::LookupSpan;

/// Receives the library's log lines of one `serve` request: level and message, as they happen.
pub(crate) type Sink = Arc<dyn Fn(Level, String) + Send + Sync>;

tokio::task_local! {
    static SINK: Sink;
}

/// Run `fut` with the library's log lines (DEBUG and up) also going to `sink`; they still reach stderr at the `-v` level. Delivery runs inside the calling task, so the lines are this request's.
pub(crate) async fn capture<F: Future>(sink: Sink, fut: F) -> F::Output {
    SINK.scope(sink, fut).await
}

/// The binary's own modules: they share the library's `mercurio` crate name but are not library lines.
const BINARY_MODULES: [&str; 3] = ["mercurio::serve", "mercurio::storage", "mercurio::logging"];

/// Hands library events to the current request's [`Sink`], if any.
struct Capture;

impl<S: Subscriber> Layer<S> for Capture {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        // Library lines arrive from `log` (target `log`, the real one in `log.target`).
        if event.metadata().target() != "log" {
            return;
        }
        if SINK.try_with(|_| ()).is_err() {
            return;
        }
        let mut fields = Fields::default();
        event.record(&mut fields);
        let library = fields.target == "mercurio" || fields.target.starts_with("mercurio::");
        if !library || BINARY_MODULES.iter().any(|m| fields.target.starts_with(m)) {
            return;
        }
        let level = *event.metadata().level();
        SINK.with(|sink| sink(level, fields.message));
    }
}

/// The `message` and `log.target` of a `log` record.
#[derive(Default)]
struct Fields {
    message: String,
    target: String,
}

impl Visit for Fields {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "log.target" {
            self.target = value.to_owned();
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        }
    }
}

/// The target of a field that `serve` adds to the log line of a request (`call::note!`).
pub(crate) const NOTE: &str = "mercurio::note";

/// The span that the HTTP server opens for each request, and the target it opens it under.
const REQUEST_SPAN: (&str, &str) = ("request", "honig");

/// What one request's span and the notes inside it recorded, once the span closes.
pub(crate) struct Record {
    /// The fields by name, such as `http.response.status_code` and `key`.
    pub fields: Map<String, Value>,
    /// From the span's opening to its close.
    pub elapsed: Duration,
}

/// Gathers each request span's fields and notes, and passes them to its function when the span closes.
struct Requests(fn(&Record));

/// A request span's record so far, in the span's extensions.
struct Open {
    fields: Map<String, Value>,
    started: Instant,
}

impl Visit for Open {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields.insert(field.name().to_owned(), Value::from(value));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields.insert(field.name().to_owned(), Value::from(value));
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.fields.insert(field.name().to_owned(), Value::from(value));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields.insert(field.name().to_owned(), Value::from(value));
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.fields.insert(field.name().to_owned(), Value::from(format!("{value:?}")));
    }
}

impl<S: Subscriber + for<'a> LookupSpan<'a>> Layer<S> for Requests {
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let meta = attrs.metadata();
        if (meta.name(), meta.target().split("::").next().unwrap_or_default()) != REQUEST_SPAN {
            return;
        }
        let mut open = Open { fields: Map::new(), started: Instant::now() };
        attrs.record(&mut open);
        if let Some(span) = ctx.span(id) {
            span.extensions_mut().insert(open);
        }
    }

    fn on_record(&self, id: &Id, values: &Values<'_>, ctx: Context<'_, S>) {
        if let Some(span) = ctx.span(id)
            && let Some(open) = span.extensions_mut().get_mut::<Open>()
        {
            values.record(open);
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        if event.metadata().target() != NOTE {
            return;
        }
        for span in ctx.event_scope(event).into_iter().flatten() {
            if let Some(open) = span.extensions_mut().get_mut::<Open>() {
                event.record(open);
                return;
            }
        }
    }

    fn on_close(&self, id: Id, ctx: Context<'_, S>) {
        let Some(open) = ctx.span(&id).and_then(|span| span.extensions_mut().remove::<Open>()) else { return };
        (self.0)(&Record { fields: open.fields, elapsed: open.started.elapsed() });
    }
}

/// How the log looks on stderr.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Style {
    /// `LEVEL - message` lines on stderr (every command but `notify` and `serve`).
    Cli,
    /// `LEVEL - message` lines on stdout, as Apprise writes them: callers such as Uptime Kuma read stdout only.
    Notify,
    /// `serve`: timestamped `tracing` lines.
    Server,
    /// `serve --log-format json`: one JSON object per line, fields included.
    Json,
}

/// Log at the `-v` level, to stderr (stdout for [`Style::Notify`]). `serve` adds one `request` event per request at INFO and hands library lines to the request that caused them ([`capture`]). `on_request` gets the [`Record`] of each request.
pub(crate) fn init(verbose: u8, style: Style, on_request: fn(&Record)) {
    let level = match verbose {
        0 => LevelFilter::ERROR,
        1 => LevelFilter::WARN,
        2 => LevelFilter::INFO,
        3 => LevelFilter::DEBUG,
        _ => LevelFilter::TRACE,
    };
    let filter = Targets::new().with_default(level).with_target(NOTE, LevelFilter::OFF);
    let output = tracing_subscriber::fmt::layer().with_writer(std::io::stderr);
    let server = filter.clone().with_target("request", LevelFilter::INFO);
    // `Requests` sees each request span and the notes inside it, whatever the `-v` level.
    let requests = Targets::new().with_target(REQUEST_SPAN.1, LevelFilter::INFO).with_target(NOTE, LevelFilter::INFO);
    // `Capture` hands library lines to the request that caused them, whatever the `-v` level.
    let result = match style {
        Style::Server => tracing_subscriber::registry()
            .with(output.with_filter(server))
            .with(Capture.with_filter(LevelFilter::DEBUG))
            .with(Requests(on_request).with_filter(requests))
            .try_init(),
        Style::Json => tracing_subscriber::registry()
            .with(output.json().flatten_event(true).with_current_span(false).with_span_list(false).with_filter(server))
            .with(Capture.with_filter(LevelFilter::DEBUG))
            .with(Requests(on_request).with_filter(requests))
            .try_init(),
        Style::Cli => tracing_subscriber::registry().with(output.event_format(Plain)).with(filter).try_init(),
        Style::Notify => tracing_subscriber::registry()
            .with(tracing_subscriber::fmt::layer().with_writer(std::io::stdout).event_format(Plain))
            .with(filter)
            .try_init(),
    };
    if let Err(e) = result {
        errln!("logging: {e}");
    }
}

/// `WARNING - message`: the CLI's line format.
struct Plain;

impl<S, N> FormatEvent<S, N> for Plain
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(&self, ctx: &FmtContext<'_, S, N>, mut writer: Writer<'_>, event: &Event<'_>) -> fmt::Result {
        let tag = match *event.metadata().level() {
            Level::ERROR => "ERROR",
            Level::WARN => "WARNING",
            Level::INFO => "INFO",
            Level::DEBUG => "DEBUG",
            Level::TRACE => "TRACE",
        };
        write!(writer, "{tag} - ")?;
        ctx.format_fields(writer.by_ref(), event)?;
        writeln!(writer)
    }
}
