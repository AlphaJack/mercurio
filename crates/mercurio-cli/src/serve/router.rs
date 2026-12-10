//! The HTTP API: the route table (with its `--help` tables), the hyper service with its load, body and time limits,
//! and the generated server's hooks: who is calling, error answers, logs and metrics. The handlers are in `api`.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use futures_util::FutureExt as _;
use hyper::body::{Bytes, Frame};
use mercurio::transport::TokioTransport;
use tower::Service as _;

use super::api;
use super::auth::Role;
use super::call::{Caller, EXCHANGE, Exchange, Fault, media_type, wants_json};
use super::key::INVALID_KEY_HEADER;
use super::settings::Settings;
use super::store::ConfigStore;
use super::{Server, auth, metrics};

/// The HTTP API: paths, methods, purpose. The `routes_match_the_router` test checks every row against the server.
pub(crate) const ROUTES: &[(&str, &str, &str)] = &[
    ("/status, /status/{key}", "GET", "health check: OK or the problems found (JSON with Accept: application/json)"),
    ("/details", "GET", "supported services as JSON; ?all=yes includes disabled ones"),
    ("/metrics", "GET", "request counters in the Prometheus text format"),
    ("/notify", "POST", "stateless: send to the URLs in the request"),
    ("/notify/{key}", "POST", "send through the stored configuration"),
    ("/add/{key}", "POST", "store a configuration"),
    ("/get/{key}, /cfg/{key}", "POST", "return the stored configuration"),
    ("/del/{key}", "POST", "delete the stored configuration (and its login)"),
    ("/move/{key}", "POST", "move a configuration and its login to the free key `to`"),
    ("/json/urls/{key}", "GET", "the stored URLs, their tags and template names"),
    ("/cfg", "GET", "the stored keys (simple mode)"),
    ("/auth/{key}", "GET, POST, DELETE", "read, set or remove the key's login"),
];
/// Request fields: names, the endpoints that read them, meaning.
pub(crate) const FIELDS: &[(&str, &str, &str)] = &[
    ("urls", "/notify, /add", "URLs separated by commas or whitespace; a JSON list works too"),
    ("body", "notify", "message body; required unless there is an attachment"),
    ("title", "notify", "message title"),
    ("type", "notify", "info (default), success, warning, failure"),
    ("format", "notify", "input format: text, html, markdown"),
    ("tag, tags", "notify", "tag expression"),
    ("template", "notify", "${NAME} values: a JSON object, template[name]=value fields or NAME=VALUE strings"),
    (
        "attach, attachment, attachments",
        "notify",
        "http(s):// URLs to download; in JSON also {url, filename} or {base64, filename} objects",
    ),
    ("config", "/add", "TEXT or YAML configuration"),
    ("format", "/add", "text, yaml, or empty / auto to detect"),
    ("to (JSON), from + to (form)", "/move", "destination key (form: also the source)"),
];
/// Request headers and what they set.
pub(crate) const HEADERS: &[(&str, &str)] = &[
    ("X-Apprise-Title", "the title"),
    ("X-Apprise-Type", "the type"),
    ("X-Apprise-Tag", "the tag expression"),
    ("X-Apprise-Template", "template values as URL-encoded pairs (api_key=abc&room=ops)"),
    ("X-Apprise-Config-ID", "the key, instead of the path (kept out of access logs)"),
    ("X-Apprise-Log-Level", "detail of the returned logs: trace, debug, info, warning, error, critical"),
    ("X-Apprise-Recursion-Count", "servers this call already went through; above --recursion-max is 406"),
    ("X-Apprise-ID", "id of the call chain, passed on by apprise:// targets"),
];
/// The tables above as `mercurio serve --help` shows them.
pub(crate) fn help_tables() -> String {
    let mut out = String::from("Endpoints:\n");
    for (path, methods, purpose) in ROUTES {
        out.push_str(&format!("  {path:<24} {methods:<18} {purpose}\n"));
    }
    out.push_str("\nRequest fields:\n");
    for (fields, used_by, meaning) in FIELDS {
        out.push_str(&format!("  {fields:<33} {used_by:<14} {meaning}\n"));
    }
    out.push_str("\nHeaders:\n");
    for (name, sets) in HEADERS {
        out.push_str(&format!("  {name:<26} {sets}\n"));
    }
    out
}

/// A request body of any kind, as the generated server reads it.
type AnyBody = http_body_util::combinators::BoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>;
/// The generated server with its layers and the hooks below.
type ApiService = tower::util::BoxCloneSyncService<hyper::Request<AnyBody>, api::Response, Infallible>;
/// A request on its way to an operation, as the gate sees it.
type OperationRequest = api::OperationRequest<Api>;

/// The HTTP API with its shared limits: [`App::call`] answers one request.
#[derive(Clone)]
pub(crate) struct App {
    api: Arc<Api>,
    service: ApiService,
    /// [`BODY_BUDGET`] in [`BUDGET_UNIT`]s.
    bodies: Arc<tokio::sync::Semaphore>,
}

/// The generated server's implementation: the business is [`Server`]'s.
pub(crate) struct Api(pub(super) Arc<Server>);

pub(super) fn app(s: Settings) -> App {
    let store = ConfigStore::new(s.config_dir.clone(), s.stateful, s.secret.clone());
    // Live streams admitted at once (`APPRISE_STREAM_WORKER_COUNT` + `APPRISE_STREAM_QUEUE_SIZE`).
    let streams = Arc::new(tokio::sync::Semaphore::new(s.stream_slots.min(tokio::sync::Semaphore::MAX_PERMITS)));
    // Requests in progress past `max_requests` get `503` (`error_response`).
    let requests = s.max_requests;
    let limit = body_limit(s.attach_size);
    let server = Arc::new(Server {
        transport: Arc::new(TokioTransport::new()),
        s,
        store,
        metrics: Arc::new(metrics::Metrics::default()),
        verifier: auth::Verifier::default(),
        streams,
        details_cache: Default::default(),
    });
    let bodies = Arc::new(tokio::sync::Semaphore::new(BODY_BUDGET.max(limit) / BUDGET_UNIT));
    let api = Arc::new(Api(Arc::clone(&server)));
    let service = api::Server::new(api::server::Routes::from(Arc::clone(&api)))
        .max_body_bytes(limit)
        .operation_layer(tower::filter::FilterLayer::new(move |req: OperationRequest| authorize(&server, req)))
        .operation_layer(tower::load_shed::LoadShedLayer::new())
        .operation_layer(tower::limit::ConcurrencyLimitLayer::new(requests))
        .into_service();
    App { api, service: ApiService::new(service), bodies }
}

/// Largest request body read: one attachment of `attach_size` bytes plus the other fields, and never less than
/// [`MIN_BODY`].
pub(super) fn body_limit(attach_size: u64) -> usize {
    usize::try_from(attach_size).unwrap_or(usize::MAX).saturating_add(FIELDS_ALLOWANCE).max(MIN_BODY)
}
/// Room a request body keeps for its fields beside an upload.
const FIELDS_ALLOWANCE: usize = 1024 * 1024;
/// The body limit when attachments are off or small.
const MIN_BODY: usize = 8 * 1024 * 1024;
/// Bytes of request bodies read at once; a request that does not fit gets `503` instead of more memory.
const BODY_BUDGET: usize = 256 * 1024 * 1024;
/// What a body without a `Content-Length` (chunked) is charged.
const UNSIZED_BODY: usize = 1024 * 1024;
/// The budget's unit, so that it fits the semaphore's `u32` permits.
const BUDGET_UNIT: usize = 1024;

impl App {
    /// Answer one request from `remote`: within the request and body budgets, `/notify/` as `/notify`, the body read
    /// within the I/O timeout.
    pub(crate) async fn call<B>(
        &self,
        request: hyper::Request<B>,
        remote: SocketAddr,
    ) -> Result<hyper::Response<honig::Body>, Infallible>
    where
        B: hyper::body::Body<Data = Bytes> + Send + Sync + Unpin + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let length = request.headers().get("content-length").and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok());
        let units = u32::try_from(
            length.unwrap_or(UNSIZED_BODY).min(body_limit(self.api.0.s.attach_size)).div_ceil(BUDGET_UNIT),
        )
        .unwrap_or(u32::MAX);
        let Ok(_charge) = self.bodies.clone().try_acquire_many_owned(units) else { return Ok(busy()) };
        let started = Instant::now();
        let (mut parts, body) = request.into_parts();
        parts.uri = without_trailing_slash(&parts.uri);
        parts.extensions.insert(remote);
        let header = |name: &str| parts.headers.get(name).and_then(|v| v.to_str().ok());
        let exchange = Arc::new(Exchange {
            json: wants_json(header("accept"), &media_type(header("content-type").unwrap_or(""))),
            realm: self.api.0.s.auth.realm.clone(),
            ..Exchange::default()
        });
        let method = parts.method.clone();
        let body = ReadTimeout {
            body,
            timeout: Box::pin(tokio::time::sleep(self.api.0.s.io_timeout)),
            read: Arc::clone(&exchange.body_bytes),
        };
        let request = hyper::Request::from_parts(parts, AnyBody::new(body));
        // `ApiService` is always ready: no `poll_ready` before `call`.
        let call = std::panic::AssertUnwindSafe(self.service.clone().call(request)).catch_unwind();
        let answer = EXCHANGE.scope(Arc::clone(&exchange), call).await;
        let response = answer.map_or_else(|_| status(500), |r| r.unwrap_or_else(|never| match never {}));
        record(&self.api.0, &method, &exchange, &response, started.elapsed());
        Ok(response)
    }
}

/// [`App`] on one connection: a tower `Service`, as honig's hyper recipe serves.
#[derive(Clone)]
pub(crate) struct Connection {
    app: App,
    remote: SocketAddr,
}

impl Connection {
    /// The service that hyper serves on a connection from `remote`.
    pub(crate) fn serve(app: &App, remote: SocketAddr) -> hyper_util::service::TowerToHyperService<Self> {
        hyper_util::service::TowerToHyperService::new(Self { app: app.clone(), remote })
    }
}

impl tower::Service<hyper::Request<hyper::body::Incoming>> for Connection {
    type Response = api::Response;
    type Error = Infallible;
    type Future = futures_util::future::BoxFuture<'static, Result<api::Response, Infallible>>;

    fn poll_ready(&mut self, _: &mut TaskContext<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: hyper::Request<hyper::body::Incoming>) -> Self::Future {
        let (app, remote) = (self.app.clone(), self.remote);
        Box::pin(async move { app.call(request, remote).await })
    }
}

/// apprise-api's routes end in `/?`: `/notify/` is `/notify`.
fn without_trailing_slash(uri: &hyper::Uri) -> hyper::Uri {
    let path = uri.path();
    if path.len() < 2 || !path.ends_with('/') {
        return uri.clone();
    }
    let trimmed = path.trim_end_matches('/');
    let target = match uri.query() {
        Some(q) => format!("{trimmed}?{q}"),
        None => trimmed.to_owned(),
    };
    target.parse().unwrap_or_else(|_| uri.clone())
}

/// An empty answer.
fn status(code: u16) -> api::Response {
    let mut r = new_response(code);
    set_header(&mut r, "Connection", "close");
    r
}

/// A request beyond the body budget.
fn busy() -> api::Response {
    let mut r = new_response(503);
    set_body(&mut r, "text/plain; charset=utf-8", b"busy".to_vec());
    set_header(&mut r, "Retry-After", "1");
    set_header(&mut r, "Connection", "close");
    r
}

/// An empty answer with this status.
fn new_response(code: u16) -> api::Response {
    let mut r = api::Response::new(honig::Body::default());
    *r.status_mut() = api::http::StatusCode::from_u16(code).unwrap_or(api::http::StatusCode::INTERNAL_SERVER_ERROR);
    r
}

/// Sets a header whose name and value are valid by construction.
fn set_header(r: &mut api::Response, name: &'static str, value: impl Into<String>) {
    match api::http::HeaderValue::try_from(value.into()) {
        Ok(v) => {
            r.headers_mut().insert(name, v);
        }
        Err(e) => log::debug!("header {name}: {e}"),
    }
}

/// Sets the body and its `Content-Type`.
fn set_body(r: &mut api::Response, content_type: &'static str, body: Vec<u8>) {
    r.headers_mut().insert(api::http::header::CONTENT_TYPE, api::http::HeaderValue::from_static(content_type));
    *r.body_mut() = honig::Body::new(body);
}

/// A request body that fails once the I/O timeout passes before it is read, and counts the bytes read.
struct ReadTimeout<B> {
    body: B,
    timeout: Pin<Box<tokio::time::Sleep>>,
    read: Arc<AtomicUsize>,
}

impl<B> hyper::body::Body for ReadTimeout<B>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        if this.timeout.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Some(Err("the request body was not read in time".into())));
        }
        let frame = Pin::new(&mut this.body).poll_frame(cx).map_err(Into::into);
        if let Poll::Ready(Some(Ok(f))) = &frame
            && let Some(data) = f.data_ref()
        {
            this.read.fetch_add(data.len(), Ordering::Relaxed);
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

/// Who may reach an operation before its handler checks the key, when Basic Auth is required.
#[derive(Clone, Copy)]
enum Gate {
    /// The key is in the path; the handler checks it.
    Key,
    /// The key is in the `X-Apprise-Config-ID` header, else only the administrator.
    Header,
    /// Only the administrator.
    Admin,
}

/// An operation's view name in the metrics (apprise-api's Django view names) and its [`Gate`].
fn operation(name: &str) -> (&'static str, Gate) {
    match name {
        "status" => ("health", Gate::Header),
        "status_key" => ("health_key", Gate::Key),
        "status_current" => ("health_current", Gate::Admin),
        "details" => ("details", Gate::Header),
        "metrics" => ("prometheus-django-metrics", Gate::Admin),
        "notify_stateless" => ("s_notify", Gate::Header),
        "notify" => ("notify", Gate::Key),
        "list_configs" => ("config_list", Gate::Admin),
        "config_current" | "config_current_post" => ("config_current", Gate::Admin),
        "config_alias" => ("config", Gate::Key),
        "get_config_by_header" => ("get_by_header", Gate::Header),
        "get_config" => ("get", Gate::Key),
        "add_config_by_header" => ("add_by_header", Gate::Header),
        "add_config" => ("add", Gate::Key),
        "delete_config_by_header" => ("del_by_header", Gate::Header),
        "delete_config" => ("del", Gate::Key),
        "move_config_by_header" => ("move_by_header", Gate::Header),
        "move_config" => ("move", Gate::Key),
        "get_auth_by_header" | "set_auth_by_header" | "delete_auth_by_header" => ("auth_by_header", Gate::Header),
        "auth_current" | "auth_current_post" | "auth_current_delete" => ("auth_current", Gate::Admin),
        "get_auth" | "set_auth" | "delete_auth" => ("auth", Gate::Key),
        "json_urls_by_header" => ("json_urls_by_header", Gate::Header),
        "json_urls" => ("json_urls", Gate::Key),
        _ => ("<unnamed view>", Gate::Key),
    }
}

/// Who is calling (Basic Auth), attached to the request as its [`Caller`], and `401` to an anonymous caller the
/// operation's [`Gate`] does not admit.
fn authorize(server: &Server, mut req: OperationRequest) -> Result<OperationRequest, api::ApiError> {
    let name = honig::Operation::name(req.operation());
    let exchange = Exchange::current();
    exchange.operation.set(Some(req.operation()));
    exchange.set_note("remote", honig::client_addr(&*req).map(|p| p.ip().to_string()));
    let auth = &server.s.auth;
    let credentials = api::server::credentials(&req).into_iter().next().map(|c| match c {
        api::server::Credential::BasicAuth { user, password } => (user.trim().to_owned(), password.to_owned()),
    });
    let role = if !auth.required {
        Role::Open
    } else if auth.is_admin(credentials.as_ref()) {
        Role::Admin
    } else {
        Role::Anonymous
    };
    let admitted = match operation(name).1 {
        Gate::Key => true,
        Gate::Header => req
            .headers()
            .get("x-apprise-config-id")
            .and_then(|h| h.to_str().ok())
            .is_some_and(|h| super::text::non_blank(&h)),
        Gate::Admin => false,
    };
    if role == Role::Anonymous && !admitted {
        let realm = format!("Basic realm=\"{}\"", auth.realm);
        let body = api::types::Error { error: "Access Denied".to_owned(), field: None };
        let mut e = api::ApiError::new(api::http::StatusCode::UNAUTHORIZED, &body);
        if let Ok(v) = api::http::HeaderValue::from_str(&realm) {
            e = e.with_header(api::http::header::WWW_AUTHENTICATE, v);
        }
        return Err(e);
    }
    let caller = Caller { role: super::call::Slot::new(role), credentials, ..Caller::default() };
    req.extensions_mut().insert(Arc::new(caller));
    Ok(req)
}

/// apprise-api's answers: an empty `404` for no route, `405` with `Allow`, `413` and closing for a body too
/// large, and the message of each other failure as text or `{"error": ...}` for JSON clients.
pub(super) fn error_response(rejection: api::RejectedRequest) -> api::Response {
    let exchange = Exchange::current();
    exchange.error.set(Some(rejection.rejection.name()));
    if rejection.operation.is_some() {
        exchange.operation.set(rejection.operation);
    }
    let json = exchange.json;
    let operation = rejection.operation.map(honig::Operation::name);
    let is_denied = matches!(rejection.rejection, api::Rejection::Layer(_));
    let message = rejection.message();
    let fault = match rejection.rejection {
        api::Rejection::NotFound => return new_response(404),
        api::Rejection::MethodNotAllowed(methods) => {
            let mut r = new_response(405);
            set_header(&mut r, "Allow", methods.join(", "));
            return r;
        }
        api::Rejection::PayloadTooLarge(_) => {
            let mut r = new_response(413);
            set_body(
                &mut r,
                "text/plain; charset=utf-8",
                b"Failed to buffer the request body: length limit exceeded".to_vec(),
            );
            set_header(&mut r, "Connection", "close");
            return r;
        }
        api::Rejection::Decode(_) => Fault::new(400, "Invalid JSON Payload provided"),
        // The connection broke or the I/O timeout passed while the body was read: plain text, as for a body too
        // large, and the connection is not reused.
        api::Rejection::Unreadable(_) => {
            let mut r = error_body(false, 400, "Failed to buffer the request body: failed to read the body", None);
            set_header(&mut r, "Connection", "close");
            return r;
        }
        // A Config ID in the path that breaks its pattern is no route, as in apprise-api's URL patterns.
        api::Rejection::Invalid(v) if v.instance_location.starts_with("/path/") => return new_response(404),
        api::Rejection::Invalid(v) => violation_fault(operation, &v.instance_location, &v.message),
        api::Rejection::Unauthorized => Fault::unauthorized(&exchange.realm),
        api::Rejection::Layer(e) | api::Rejection::Handler(e) => {
            // The body of an error of ours is an `Error`; one of honig or of a tower layer says what went wrong.
            let message = serde_json::from_str::<api::types::Error>(&message).map_or(message, |b| b.error);
            let mut r = error_body(json, e.status.as_u16(), &message, None);
            r.headers_mut().extend(*e.headers);
            // A request past `max_requests`: `LoadShedLayer` refused it.
            if is_denied && e.status == api::http::StatusCode::SERVICE_UNAVAILABLE {
                set_header(&mut r, "Retry-After", "1");
                set_header(&mut r, "Connection", "close");
            }
            return r;
        }
        api::Rejection::Encode(e) => Fault::new(500, e),
        // `Rejection` is non-exhaustive: one that honig adds later answers with its own status and detail too.
        other @ (api::Rejection::NotAcceptable(_) | api::Rejection::UnsupportedMediaType(..) | _) => {
            Fault::new(other.status().as_u16(), other.detail().unwrap_or_default())
        }
    };
    let mut r = error_body(json, fault.status, &fault.message, fault.field);
    if fault.status == 401 {
        set_header(&mut r, "WWW-Authenticate", fault.challenge);
    }
    r
}

/// apprise-api's message for the first thing wrong in a request: a body field of the wrong type, a value outside its
/// allowed set, or a parameter that does not decode.
fn violation_fault(operation: Option<&str>, pointer: &str, message: &str) -> Fault {
    // A value of the wrong type: serde's decode error, or the schema check of a field that is a union (a union
    // nested in an object reports `matches no variant`).
    let wrong_type = message.starts_with("invalid type")
        || message.starts_with("must be of type")
        || message.contains("of `oneOf`")
        || message.contains("of `anyOf`")
        || message == "matches no variant";
    // A body that is not JSON at all: serde's syntax error, at the body itself.
    if pointer == "/body" && !wrong_type {
        return Fault::new(400, "Invalid JSON Payload provided");
    }
    if pointer == "/body" || (pointer.starts_with("/body/") && wrong_type) {
        return decode_fault(operation, pointer);
    }
    if pointer.starts_with("/body") || pointer.contains("X-Apprise-Log-Level") {
        return invalid_fault(operation, pointer);
    }
    if pointer.ends_with("/X-Apprise-Config-ID") {
        return Fault::new(400, INVALID_KEY_HEADER);
    }
    if pointer.ends_with("/X-Apprise-Recursion-Count") {
        return Fault::new(400, "An invalid recursion value was specified");
    }
    let name = pointer.rsplit('/').next().unwrap_or(pointer);
    Fault::new(400, format!("The {name} value is invalid"))
}

/// Counts every request and logs it as one line (see `docs/book/src/server.md`).
fn record(server: &Server, method: &api::http::Method, exchange: &Exchange, response: &api::Response, elapsed: Duration) {
    let op = exchange.operation.get();
    let view = operation(op.map_or("", honig::Operation::name)).0;
    let status = response.status().as_u16();
    let streamed = exchange.note("stream").is_some_and(|v| v == true);
    let bytes_in = exchange.body_len();
    let bytes_out = (!streamed).then_some(response.body().len() as u64);
    server.metrics.record(method.as_str(), view, status, elapsed, bytes_in as u64, bytes_out);
    let route = op.map_or("", honig::Operation::route);
    // As apprise-api's nginx: a passing health check or metrics scrape is not logged (the container checks
    // `/status` every 30 s).
    if status < 400 && (route.starts_with("/status") || route == "/metrics") {
        return;
    }
    let field = |k: &str| exchange.note(k).map(|v| super::text::value_text(&v));
    tracing::info!(
        target: "request",
        method = method.as_str(),
        route = (!route.is_empty()).then_some(route),
        status,
        duration_ms = %format_args!("{:.3}", elapsed.as_secs_f64() * 1000.0),
        remote = field("remote"),
        key = field("key"),
        apprise_id = field("apprise_id"),
        recursion = field("recursion"),
        bytes_in,
        services = field("services"),
        failed = field("failed"),
        stream = streamed.then_some(true),
        error = field("fault").or_else(|| exchange.error.get().map(str::to_owned)),
        detail = field("detail"),
    );
}

/// An error answer as text, or `{"error": ..., "field": ...}` for JSON clients.
fn error_body(json: bool, status: u16, message: &str, field: Option<&str>) -> api::Response {
    let mut r = new_response(status);
    if json {
        let body = api::types::Error { error: message.to_owned(), field: field.map(str::to_owned) };
        set_body(&mut r, "application/json", serde_json::to_vec(&body).unwrap_or_default());
    } else {
        set_body(&mut r, "text/plain; charset=utf-8", message.as_bytes().to_vec());
    }
    r
}

/// The field a pointer into the body names: `/body/urls/0` is `urls`.
fn body_field(pointer: &str) -> &str {
    let rest = pointer.strip_prefix("/body").unwrap_or(pointer);
    rest.trim_start_matches('/').split('/').next().unwrap_or("")
}

/// apprise-api's message for a body field of the wrong type.
fn decode_fault(operation: Option<&str>, pointer: &str) -> Fault {
    let field = body_field(pointer);
    let (message, name): (&str, &'static str) = match field {
        "urls" => ("The urls field must be a string or list of strings", "urls"),
        "format" if !operation.is_some_and(|o| o.contains("config")) => {
            ("The format field must be a string or null", "format")
        }
        "template" => ("The template field must be an object of name/value pairs", "template"),
        "to" => ("A valid destination (to), different from the source, is required", "to"),
        "body" => ("The body field must be a string", "body"),
        "title" => ("The title field must be a string", "title"),
        "type" => ("The type field must be a string", "type"),
        "config" => ("The config field must be a string", "config"),
        "format" => ("The format field must be a string", "format"),
        "" => return Fault::new(400, "The JSON payload must be an object"),
        _ => return Fault::new(400, "Invalid payload structure provided"),
    };
    Fault::new(400, message).field(name)
}

/// apprise-api's message for a value outside its allowed set.
fn invalid_fault(operation: Option<&str>, pointer: &str) -> Fault {
    match (operation.unwrap_or(""), body_field(pointer)) {
        (_, "type") => Fault::new(400, "Payload lacks minimum requirements"),
        (_, "format") => Fault::new(400, "An invalid body input format was specified"),
        (_, "access") => Fault::new(400, "Select a valid choice: user, locked, public or disabled").field("access"),
        _ if pointer.contains("X-Apprise-Log-Level") => Fault::new(400, "An invalid log level was specified"),
        _ => Fault::new(400, "Invalid payload structure provided"),
    }
}
