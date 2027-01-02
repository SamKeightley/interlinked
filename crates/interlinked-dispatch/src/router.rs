//! Declarative non-OOP MV-Dispatch router and deterministic multi-platform view
//! projections (HTML, TUI, and canonical JSON).
//!
//! 100% Ring-1 Sans-I/O: zero filesystem, network, process, or UI-framework
//! dependencies, compiling cleanly to `wasm32-wasip1`.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use interlinked_core::json::JsonValue;
use interlinked_model::FocusEpoch;

use crate::intent::Principal;
use crate::policy_gate::{AgentGrantFlags, PolicyGate};

/// Pure Rust reducer callback invoked by [`DispatchRouter`] after all security gates pass.
pub type RouteHandler<M> = fn(&mut M, &RouteRequest) -> Result<String, String>;

/// Internal capability marker minted through [`PolicyGate`] for routed dispatches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RouteDispatchCap;

/// Platform-agnostic declarative view tree projected from a pure model `M`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewNode {
    Container {
        id: String,
        title: String,
        children: Vec<ViewNode>,
    },
    Text {
        value: String,
    },
    Badge {
        label: String,
        tone: String,
    },
    ActionButton {
        label: String,
        route: String,
        enabled: bool,
    },
    SplitPane {
        horizontal: bool,
        first: Box<ViewNode>,
        second: Box<ViewNode>,
    },
    CanvasViewport {
        id: String,
        width_px: u32,
        height_px: u32,
        frame_hash_hex: String,
    },
}

/// Strictly escapes HTML special characters (`&`, `<`, `>`, `"`, `'`) to prevent XSS.
#[must_use]
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

/// Deterministically renders a [`ViewNode`] tree to semantic, strictly XSS-escaped HTML
/// carrying `data-il-route="<escaped>"` attributes on interactive actions.
#[must_use]
pub fn render_view_html(node: &ViewNode) -> String {
    let mut out = String::new();
    write_view_html(node, &mut out);
    out
}

fn escape_js_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\'' => out.push_str("\\'"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            other => out.push(other),
        }
    }
    out
}

const SOVEREIGN_FORGE_CSS: &str = concat!(
    ":root{color-scheme:dark;--bg:#0d1117;--panel:#161b22;--border:#30363d;",
    "--fg:#e6edf3;--muted:#8b949e;--accent:#58a6ff;--danger:#f85149;--ok:#3fb950;}",
    "*{box-sizing:border-box;}body{margin:0;padding:16px;background:var(--bg);color:var(--fg);",
    "font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;}",
    "#il-root{max-width:1080px;margin:0 auto;display:flex;flex-direction:column;gap:12px;}",
    ".il-container{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:12px;}",
    ".il-container>h2{margin:0 0 8px;font-size:15px;color:var(--accent);}",
    ".il-text{margin:4px 0;color:var(--fg);}.il-badge{display:inline-block;margin:0 6px 6px 0;",
    "padding:2px 8px;border-radius:999px;border:1px solid var(--border);font-size:12px;}",
    ".il-badge[data-il-tone=\"ok\"]{border-color:var(--ok);color:var(--ok);}",
    ".il-badge[data-il-tone=\"danger\"]{border-color:var(--danger);color:var(--danger);}",
    ".il-action{margin:4px 6px 4px 0;padding:6px 10px;border-radius:6px;cursor:pointer;",
    "background:#21262d;color:var(--fg);border:1px solid var(--border);font:inherit;}",
    ".il-action:hover:not(:disabled){border-color:var(--accent);}",
    ".il-action:disabled{opacity:.45;cursor:not-allowed;}",
    ".il-split{display:flex;gap:10px;}.il-split[data-il-axis=\"vertical\"]{flex-direction:column;}",
    ".il-pane{flex:1;min-width:0;}.il-viewport{display:block;max-width:100%;",
    "background:#010409;border:1px solid var(--border);border-radius:6px;margin-top:8px;}"
);

/// Renders a complete self-contained HTML5 document wrapping [`render_view_html`] inside
/// `<main id="il-root">`, paired with dark Sovereign Forge styling, delegated `[data-il-route]`
/// `POST /action/<route>` dispatch, and live `EventSource` (`event: view`) refresh.
///
/// Strictly escapes `page_title`, `events_path` (for both HTML attribute and JavaScript string
/// contexts), and every [`ViewNode`] field to prevent XSS or `<script>` breakout.
#[must_use]
pub fn render_view_document_html(node: &ViewNode, page_title: &str, events_path: &str) -> String {
    let escaped_title = escape_html(page_title);
    let escaped_events_attr = escape_html(events_path);
    let escaped_events_js = escape_js_string(events_path);
    let body_html = render_view_html(node);

    let mut out = String::with_capacity(body_html.len() + SOVEREIGN_FORGE_CSS.len() + 1024);
    let _ = write!(
        out,
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>{escaped_title}</title><style>{SOVEREIGN_FORGE_CSS}</style></head>\
<body><main id=\"il-root\" data-il-events=\"{escaped_events_attr}\">{body_html}</main>\
<script>(function(){{\
const root=document.getElementById('il-root');\
const eventsPath=\"{escaped_events_js}\";\
async function refreshRoot(){{\
try{{const res=await fetch('/',{{headers:{{'Accept':'text/html'}}}});\
if(!res.ok||!root)return;\
const html=await res.text();\
const doc=new DOMParser().parseFromString(html,'text/html');\
const next=doc.getElementById('il-root');\
root.innerHTML=next?next.innerHTML:html;}}catch(_){{}}}}\
if(root){{root.addEventListener('click',async function(ev){{\
const btn=ev.target&&ev.target.closest?ev.target.closest('[data-il-route]'):null;\
if(!btn||btn.disabled)return;\
const route=btn.getAttribute('data-il-route');\
if(!route)return;\
try{{await fetch('/action/'+route,{{method:'POST',headers:{{'Content-Type':'application/json'}},body:'{{}}'}});\
await refreshRoot();}}catch(_){{}}}});}}\
if(typeof EventSource!=='undefined'&&eventsPath){{\
const es=new EventSource(eventsPath);\
es.addEventListener('view',function(){{refreshRoot();}});}}\
}})();</script></body></html>"
    );
    out
}

fn write_view_html(node: &ViewNode, out: &mut String) {
    match node {
        ViewNode::Container {
            id,
            title,
            children,
        } => {
            let _ = write!(
                out,
                "<section class=\"il-container\" data-il-id=\"{}\">",
                escape_html(id)
            );
            if !title.is_empty() {
                let _ = write!(out, "<h2>{}</h2>", escape_html(title));
            }
            for child in children {
                write_view_html(child, out);
            }
            out.push_str("</section>");
        }
        ViewNode::Text { value } => {
            let _ = write!(out, "<p class=\"il-text\">{}</p>", escape_html(value));
        }
        ViewNode::Badge { label, tone } => {
            let _ = write!(
                out,
                "<span class=\"il-badge\" data-il-tone=\"{}\">{}</span>",
                escape_html(tone),
                escape_html(label)
            );
        }
        ViewNode::ActionButton {
            label,
            route,
            enabled,
        } => {
            let disabled = if *enabled { "" } else { " disabled" };
            let _ = write!(
                out,
                "<button type=\"button\" class=\"il-action\" data-il-route=\"{}\"{disabled}>{}</button>",
                escape_html(route),
                escape_html(label)
            );
        }
        ViewNode::SplitPane {
            horizontal,
            first,
            second,
        } => {
            let axis = if *horizontal {
                "horizontal"
            } else {
                "vertical"
            };
            let _ = write!(out, "<div class=\"il-split\" data-il-axis=\"{axis}\">");
            out.push_str("<div class=\"il-pane\">");
            write_view_html(first, out);
            out.push_str("</div><div class=\"il-pane\">");
            write_view_html(second, out);
            out.push_str("</div></div>");
        }
        ViewNode::CanvasViewport {
            id,
            width_px,
            height_px,
            frame_hash_hex,
        } => {
            let _ = write!(
                out,
                "<canvas class=\"il-viewport\" data-il-id=\"{}\" width=\"{width_px}\" height=\"{height_px}\" data-il-frame-hash=\"{}\"></canvas>",
                escape_html(id),
                escape_html(frame_hash_hex)
            );
        }
    }
}

/// Deterministically renders a [`ViewNode`] into a compact bordered ASCII TUI frame
/// where every line is strictly bounded to at most `width_cols` characters.
#[must_use]
pub fn render_view_tui(node: &ViewNode, width_cols: usize) -> String {
    if width_cols == 0 {
        return String::new();
    }
    let mut raw_lines = Vec::new();
    collect_tui_lines(node, 0, &mut raw_lines);

    if width_cols < 4 {
        return raw_lines
            .into_iter()
            .map(|line| fit_tui_cols(&line, width_cols))
            .collect::<Vec<_>>()
            .join("\n");
    }

    let inner_total = width_cols - 2;
    let use_padding = inner_total >= 4;
    let content_cols = if use_padding {
        inner_total - 2
    } else {
        inner_total
    };

    let border = format!("+{}+", "-".repeat(inner_total));
    let mut framed = Vec::with_capacity(raw_lines.len() + 2);
    framed.push(border.clone());
    for line in &raw_lines {
        let fitted = fit_tui_cols(line, content_cols);
        let pad = content_cols.saturating_sub(fitted.chars().count());
        if use_padding {
            framed.push(format!("| {fitted}{} |", " ".repeat(pad)));
        } else {
            framed.push(format!("|{fitted}{}|", " ".repeat(pad)));
        }
    }
    framed.push(border);
    framed.join("\n")
}

fn collect_tui_lines(node: &ViewNode, depth: usize, out: &mut Vec<String>) {
    let indent = "  ".repeat(depth);
    match node {
        ViewNode::Container {
            id,
            title,
            children,
        } => {
            let heading = if title.is_empty() { id } else { title };
            out.push(format!("{indent}[{}]", sanitize_tui_inline(heading)));
            for child in children {
                collect_tui_lines(child, depth + 1, out);
            }
        }
        ViewNode::Text { value } => {
            if value.is_empty() {
                out.push(indent);
            } else {
                for segment in value.split('\n') {
                    out.push(format!("{indent}{}", sanitize_tui_inline(segment)));
                }
            }
        }
        ViewNode::Badge { label, tone } => {
            out.push(format!(
                "{indent}<{}: {}>",
                sanitize_tui_inline(tone),
                sanitize_tui_inline(label)
            ));
        }
        ViewNode::ActionButton {
            label,
            route,
            enabled,
        } => {
            let tag = if *enabled { "BTN" } else { "BTN:disabled" };
            out.push(format!(
                "{indent}[{tag}: {} -> {}]",
                sanitize_tui_inline(label),
                sanitize_tui_inline(route)
            ));
        }
        ViewNode::SplitPane {
            horizontal,
            first,
            second,
        } => {
            let axis = if *horizontal { "H" } else { "V" };
            out.push(format!("{indent}-- split:{axis} [1] --"));
            collect_tui_lines(first, depth + 1, out);
            out.push(format!("{indent}-- split:{axis} [2] --"));
            collect_tui_lines(second, depth + 1, out);
        }
        ViewNode::CanvasViewport {
            id,
            width_px,
            height_px,
            frame_hash_hex,
        } => {
            let clean_hash = sanitize_tui_inline(frame_hash_hex);
            let short_hash: String = clean_hash.chars().take(12).collect();
            out.push(format!(
                "{indent}[Canvas {} {width_px}x{height_px} #{short_hash}]",
                sanitize_tui_inline(id)
            ));
        }
    }
}

fn sanitize_tui_inline(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch == '\t' {
            out.push(' ');
        } else if !ch.is_control() {
            out.push(ch);
        }
    }
    out
}

fn fit_tui_cols(input: &str, max_cols: usize) -> String {
    let count = input.chars().count();
    if count <= max_cols {
        return input.to_string();
    }
    if max_cols <= 3 {
        return input.chars().take(max_cols).collect();
    }
    let mut truncated: String = input.chars().take(max_cols - 3).collect();
    truncated.push_str("...");
    truncated
}

/// Converts a [`ViewNode`] into its canonical deterministic [`JsonValue`] tree for
/// cross-platform diff/patch parity.
#[must_use]
pub fn view_node_to_json(node: &ViewNode) -> JsonValue {
    let mut map = BTreeMap::new();
    match node {
        ViewNode::Container {
            id,
            title,
            children,
        } => {
            map.insert("kind".to_string(), JsonValue::Str("container".to_string()));
            map.insert("id".to_string(), JsonValue::Str(id.clone()));
            map.insert("title".to_string(), JsonValue::Str(title.clone()));
            map.insert(
                "children".to_string(),
                JsonValue::Array(children.iter().map(view_node_to_json).collect()),
            );
        }
        ViewNode::Text { value } => {
            map.insert("kind".to_string(), JsonValue::Str("text".to_string()));
            map.insert("value".to_string(), JsonValue::Str(value.clone()));
        }
        ViewNode::Badge { label, tone } => {
            map.insert("kind".to_string(), JsonValue::Str("badge".to_string()));
            map.insert("label".to_string(), JsonValue::Str(label.clone()));
            map.insert("tone".to_string(), JsonValue::Str(tone.clone()));
        }
        ViewNode::ActionButton {
            label,
            route,
            enabled,
        } => {
            map.insert(
                "kind".to_string(),
                JsonValue::Str("action_button".to_string()),
            );
            map.insert("label".to_string(), JsonValue::Str(label.clone()));
            map.insert("route".to_string(), JsonValue::Str(route.clone()));
            map.insert("enabled".to_string(), JsonValue::Bool(*enabled));
        }
        ViewNode::SplitPane {
            horizontal,
            first,
            second,
        } => {
            map.insert("kind".to_string(), JsonValue::Str("split_pane".to_string()));
            map.insert("horizontal".to_string(), JsonValue::Bool(*horizontal));
            map.insert("first".to_string(), view_node_to_json(first));
            map.insert("second".to_string(), view_node_to_json(second));
        }
        ViewNode::CanvasViewport {
            id,
            width_px,
            height_px,
            frame_hash_hex,
        } => {
            map.insert(
                "kind".to_string(),
                JsonValue::Str("canvas_viewport".to_string()),
            );
            map.insert("id".to_string(), JsonValue::Str(id.clone()));
            map.insert("width_px".to_string(), JsonValue::Int(i64::from(*width_px)));
            map.insert(
                "height_px".to_string(),
                JsonValue::Int(i64::from(*height_px)),
            );
            map.insert(
                "frame_hash_hex".to_string(),
                JsonValue::Str(frame_hash_hex.clone()),
            );
        }
    }
    JsonValue::Object(map)
}

/// Incoming declarative route dispatch request.
#[derive(Debug, Clone, PartialEq)]
pub struct RouteRequest {
    pub path: String,
    pub principal: Principal,
    pub focus_epoch: FocusEpoch,
    pub payload: JsonValue,
}

/// Outcome status produced by [`DispatchRouter::dispatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteStatus {
    Ok,
    DeniedPolicy(String),
    NotFound(String),
    RejectedKillSwitch,
}

/// Full result of dispatching a [`RouteRequest`], carrying status, freshly projected
/// [`ViewNode`], and an audit note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteOutcome {
    pub status: RouteStatus,
    pub view: ViewNode,
    pub audit_note: String,
}

/// Declarative fail-closed authorization policy attached to a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutePolicy {
    pub require_hardware_local: bool,
    pub required_grant: AgentGrantFlags,
    pub min_autonomy: u8,
}

impl RoutePolicy {
    /// Policy requiring physical local hardware input plus autonomy and grants.
    #[must_use]
    pub const fn hardware_local(min_autonomy: u8, required_grant: AgentGrantFlags) -> Self {
        Self {
            require_hardware_local: true,
            required_grant,
            min_autonomy,
        }
    }

    /// Policy allowing remote peers that satisfy autonomy and grant requirements.
    #[must_use]
    pub const fn remote_allowed(min_autonomy: u8, required_grant: AgentGrantFlags) -> Self {
        Self {
            require_hardware_local: false,
            required_grant,
            min_autonomy,
        }
    }

    /// Permissive read-only policy (no hardware-local requirement, no grants, autonomy 0).
    #[must_use]
    pub const fn read_only() -> Self {
        Self {
            require_hardware_local: false,
            required_grant: AgentGrantFlags::NONE,
            min_autonomy: 0,
        }
    }
}

/// Registered route entry binding a [`RoutePolicy`] and pure reducer [`RouteHandler`].
pub struct RouteEntry<M> {
    pub policy: RoutePolicy,
    pub mutating: bool,
    pub handler: RouteHandler<M>,
}

impl<M> Clone for RouteEntry<M> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<M> Copy for RouteEntry<M> {}

impl<M> fmt::Debug for RouteEntry<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouteEntry")
            .field("policy", &self.policy)
            .field("mutating", &self.mutating)
            .finish_non_exhaustive()
    }
}

/// Declarative non-OOP MV-Dispatch router pairing pure Rust reducer routes with a
/// deterministic `M -> ViewNode` projector, `FocusEpoch` guard, and kill-switch gate.
pub struct DispatchRouter<M> {
    routes: BTreeMap<String, RouteEntry<M>>,
    view_projector: fn(&M) -> ViewNode,
    current_focus_epoch: FocusEpoch,
    kill_switch_revoked: bool,
}

impl<M> fmt::Debug for DispatchRouter<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DispatchRouter")
            .field("route_count", &self.routes.len())
            .field("current_focus_epoch", &self.current_focus_epoch)
            .field("kill_switch_revoked", &self.kill_switch_revoked)
            .finish()
    }
}

impl<M> DispatchRouter<M> {
    /// Creates a new router with the given pure `M -> ViewNode` projector.
    #[must_use]
    pub fn new(view_projector: fn(&M) -> ViewNode) -> Self {
        Self {
            routes: BTreeMap::new(),
            view_projector,
            current_focus_epoch: FocusEpoch::ZERO,
            kill_switch_revoked: false,
        }
    }

    /// Registers a mutating route (enforcing [`FocusEpoch`] freshness).
    pub fn register(
        &mut self,
        path: impl Into<String>,
        policy: RoutePolicy,
        handler: RouteHandler<M>,
    ) -> &mut Self {
        self.register_entry(
            path,
            RouteEntry {
                policy,
                mutating: true,
                handler,
            },
        )
    }

    /// Registers a read-only route (exempt from [`FocusEpoch`] freshness checks).
    pub fn register_read_only(
        &mut self,
        path: impl Into<String>,
        policy: RoutePolicy,
        handler: RouteHandler<M>,
    ) -> &mut Self {
        self.register_entry(
            path,
            RouteEntry {
                policy,
                mutating: false,
                handler,
            },
        )
    }

    /// Registers a fully specified [`RouteEntry`].
    pub fn register_entry(&mut self, path: impl Into<String>, entry: RouteEntry<M>) -> &mut Self {
        self.routes.insert(path.into(), entry);
        self
    }

    /// Projects `model` into its canonical [`ViewNode`] tree.
    #[must_use]
    pub fn project_view(&self, model: &M) -> ViewNode {
        (self.view_projector)(model)
    }

    /// Returns the router's active [`FocusEpoch`].
    #[must_use]
    pub const fn current_focus_epoch(&self) -> FocusEpoch {
        self.current_focus_epoch
    }

    /// Sets the active [`FocusEpoch`].
    pub fn set_focus_epoch(&mut self, epoch: FocusEpoch) {
        self.current_focus_epoch = epoch;
    }

    /// Monotonically advances and returns the active [`FocusEpoch`].
    pub fn advance_focus_epoch(&mut self) -> FocusEpoch {
        self.current_focus_epoch.next()
    }

    /// Returns `true` iff the hardware kill-switch has revoked all non-local routes.
    #[must_use]
    pub const fn is_kill_switch_revoked(&self) -> bool {
        self.kill_switch_revoked
    }

    /// Latches the monotonic hardware kill-switch, immediately blocking all non-local principals.
    pub fn trigger_kill_switch(&mut self) {
        self.kill_switch_revoked = true;
    }

    /// Lists all registered route paths in deterministic sorted order.
    #[must_use]
    pub fn route_paths(&self) -> Vec<&str> {
        self.routes.keys().map(String::as_str).collect()
    }

    /// Dispatches `req` against `model`, enforcing kill-switch revocation, `FocusEpoch`
    /// freshness for mutating routes, and [`RoutePolicy`] via [`PolicyGate`].
    pub fn dispatch(&mut self, model: &mut M, req: RouteRequest) -> RouteOutcome {
        if self.kill_switch_revoked && !req.principal.origin.is_hardware_local() {
            return RouteOutcome {
                status: RouteStatus::RejectedKillSwitch,
                view: self.project_view(model),
                audit_note: format!(
                    "rejected route '{}': kill-switch revoked non-local input",
                    req.path
                ),
            };
        }

        let Some(entry) = self.routes.get(&req.path).copied() else {
            return RouteOutcome {
                status: RouteStatus::NotFound(req.path.clone()),
                view: self.project_view(model),
                audit_note: format!("route not found: '{}'", req.path),
            };
        };

        if entry.mutating && !FocusEpoch::matches(req.focus_epoch, self.current_focus_epoch) {
            let reason = format!(
                "stale focus epoch: expected {}, current {}",
                req.focus_epoch.raw(),
                self.current_focus_epoch.raw()
            );
            return RouteOutcome {
                status: RouteStatus::DeniedPolicy(reason.clone()),
                view: self.project_view(model),
                audit_note: format!("denied route '{}': {reason}", req.path),
            };
        }

        if let Err(err) = evaluate_route_policy(req.principal, entry.policy) {
            return RouteOutcome {
                status: RouteStatus::DeniedPolicy(err.clone()),
                view: self.project_view(model),
                audit_note: format!("denied route '{}': {err}", req.path),
            };
        }

        match (entry.handler)(model, &req) {
            Ok(audit_note) => RouteOutcome {
                status: RouteStatus::Ok,
                view: self.project_view(model),
                audit_note,
            },
            Err(reason) => RouteOutcome {
                status: RouteStatus::DeniedPolicy(reason.clone()),
                view: self.project_view(model),
                audit_note: format!("handler rejected route '{}': {reason}", req.path),
            },
        }
    }
}

fn evaluate_route_policy(principal: Principal, policy: RoutePolicy) -> Result<(), String> {
    PolicyGate::authorize_mutation::<RouteDispatchCap>(
        principal,
        policy.min_autonomy,
        policy.require_hardware_local,
    )
    .map_err(|err| err.to_string())?;
    PolicyGate::authorize_mutation_with_grants::<RouteDispatchCap>(
        principal,
        policy.min_autonomy,
        policy.require_hardware_local,
        policy.required_grant,
    )
    .map(|_| ())
    .map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use interlinked_core::json::parse_json;

    use super::*;
    use crate::intent::InputOrigin;

    #[derive(Debug, Default)]
    struct CounterModel {
        title: String,
        count: i64,
        status_tone: String,
    }

    fn project_counter(model: &CounterModel) -> ViewNode {
        ViewNode::Container {
            id: "counter-root".to_string(),
            title: model.title.clone(),
            children: vec![
                ViewNode::Text {
                    value: format!("count={}", model.count),
                },
                ViewNode::Badge {
                    label: "active".to_string(),
                    tone: model.status_tone.clone(),
                },
                ViewNode::ActionButton {
                    label: "Increment".to_string(),
                    route: "counter/inc".to_string(),
                    enabled: true,
                },
                ViewNode::SplitPane {
                    horizontal: true,
                    first: Box::new(ViewNode::Text {
                        value: "left".to_string(),
                    }),
                    second: Box::new(ViewNode::CanvasViewport {
                        id: "preview".to_string(),
                        width_px: 320,
                        height_px: 180,
                        frame_hash_hex: "deadbeef01234567".to_string(),
                    }),
                },
            ],
        }
    }

    fn handle_inc(model: &mut CounterModel, req: &RouteRequest) -> Result<String, String> {
        let delta = req
            .payload
            .get("delta")
            .and_then(JsonValue::as_i64)
            .unwrap_or(1);
        model.count = model.count.saturating_add(delta);
        Ok(format!("incremented by {delta} -> {}", model.count))
    }

    fn handle_admin_reset(model: &mut CounterModel, _req: &RouteRequest) -> Result<String, String> {
        model.count = 0;
        Ok("reset counter".to_string())
    }

    fn handle_read_status(model: &mut CounterModel, _req: &RouteRequest) -> Result<String, String> {
        Ok(format!("count={}", model.count))
    }

    fn local_principal(level: u8, grants: AgentGrantFlags) -> Principal {
        Principal::local_hardware([0x11; 32], level, grants)
    }

    fn remote_principal(level: u8, grants: AgentGrantFlags) -> Principal {
        Principal::new(
            [0x22; 32],
            level,
            InputOrigin::RemotePeer {
                peer_key_id: [0x99; 32],
            },
            grants,
        )
    }

    fn build_router() -> DispatchRouter<CounterModel> {
        let mut router = DispatchRouter::new(project_counter);
        router.register(
            "counter/inc",
            RoutePolicy::remote_allowed(2, AgentGrantFlags::WRITE_FS),
            handle_inc,
        );
        router.register(
            "counter/reset",
            RoutePolicy::hardware_local(3, AgentGrantFlags::WRITE_FS),
            handle_admin_reset,
        );
        router.register_read_only(
            "counter/status",
            RoutePolicy::read_only(),
            handle_read_status,
        );
        router
    }

    #[test]
    fn router_enforces_origin_grants_autonomy_epoch_and_kill_switch() {
        let mut model = CounterModel {
            title: "Demo".to_string(),
            count: 0,
            status_tone: "ok".to_string(),
        };
        let mut router = build_router();
        let epoch = router.advance_focus_epoch();

        // HardwareLocal succeeds on local-only route and mutating route.
        let local = local_principal(3, AgentGrantFlags::WRITE_FS);
        let inc_ok = router.dispatch(
            &mut model,
            RouteRequest {
                path: "counter/inc".to_string(),
                principal: local,
                focus_epoch: epoch,
                payload: JsonValue::Null,
            },
        );
        assert_eq!(inc_ok.status, RouteStatus::Ok);
        assert_eq!(model.count, 1);

        // Unauthorized RemotePeer (missing WRITE_FS grant) is denied.
        let remote_no_grant = remote_principal(3, AgentGrantFlags::READ_FS);
        let denied_grant = router.dispatch(
            &mut model,
            RouteRequest {
                path: "counter/inc".to_string(),
                principal: remote_no_grant,
                focus_epoch: epoch,
                payload: JsonValue::Null,
            },
        );
        assert!(matches!(denied_grant.status, RouteStatus::DeniedPolicy(_)));
        assert_eq!(model.count, 1);

        // RemotePeer on hardware-local-only route is denied even with grants & high autonomy.
        let remote_ok = remote_principal(4, AgentGrantFlags::WRITE_FS);
        let denied_origin = router.dispatch(
            &mut model,
            RouteRequest {
                path: "counter/reset".to_string(),
                principal: remote_ok,
                focus_epoch: epoch,
                payload: JsonValue::Null,
            },
        );
        assert!(matches!(denied_origin.status, RouteStatus::DeniedPolicy(_)));

        // Stale FocusEpoch is rejected on mutating route, but allowed on read-only route.
        let stale_mut = router.dispatch(
            &mut model,
            RouteRequest {
                path: "counter/inc".to_string(),
                principal: remote_ok,
                focus_epoch: FocusEpoch::ZERO,
                payload: JsonValue::Null,
            },
        );
        assert!(matches!(stale_mut.status, RouteStatus::DeniedPolicy(_)));

        let stale_read = router.dispatch(
            &mut model,
            RouteRequest {
                path: "counter/status".to_string(),
                principal: remote_ok,
                focus_epoch: FocusEpoch::ZERO,
                payload: JsonValue::Null,
            },
        );
        assert_eq!(stale_read.status, RouteStatus::Ok);

        // Authorized RemotePeer succeeds before kill-switch.
        let remote_inc = router.dispatch(
            &mut model,
            RouteRequest {
                path: "counter/inc".to_string(),
                principal: remote_ok,
                focus_epoch: epoch,
                payload: JsonValue::Null,
            },
        );
        assert_eq!(remote_inc.status, RouteStatus::Ok);
        assert_eq!(model.count, 2);

        // Trigger kill-switch: remote peer is blocked immediately while HardwareLocal still works.
        router.trigger_kill_switch();
        assert!(router.is_kill_switch_revoked());

        let killed_remote = router.dispatch(
            &mut model,
            RouteRequest {
                path: "counter/inc".to_string(),
                principal: remote_ok,
                focus_epoch: epoch,
                payload: JsonValue::Null,
            },
        );
        assert_eq!(killed_remote.status, RouteStatus::RejectedKillSwitch);
        assert_eq!(model.count, 2);

        let local_after_kill = router.dispatch(
            &mut model,
            RouteRequest {
                path: "counter/reset".to_string(),
                principal: local,
                focus_epoch: epoch,
                payload: JsonValue::Null,
            },
        );
        assert_eq!(local_after_kill.status, RouteStatus::Ok);
        assert_eq!(model.count, 0);

        // Unknown route returns NotFound.
        let missing = router.dispatch(
            &mut model,
            RouteRequest {
                path: "does/not/exist".to_string(),
                principal: local,
                focus_epoch: epoch,
                payload: JsonValue::Null,
            },
        );
        assert_eq!(
            missing.status,
            RouteStatus::NotFound("does/not/exist".to_string())
        );
    }

    #[test]
    fn html_renderer_escapes_all_xss_vectors() {
        let payload = "<script>alert(\"x\" & 'y')</script>";
        assert_eq!(
            escape_html(payload),
            "&lt;script&gt;alert(&quot;x&quot; &amp; &#x27;y&#x27;)&lt;/script&gt;"
        );

        let hostile = ViewNode::Container {
            id: "id\" onclick=\"evil()".to_string(),
            title: payload.to_string(),
            children: vec![
                ViewNode::Text {
                    value: "<img src=x onerror='alert(1)'>".to_string(),
                },
                ViewNode::Badge {
                    label: "a & b".to_string(),
                    tone: "\"warn\"".to_string(),
                },
                ViewNode::ActionButton {
                    label: "<b>Go</b>".to_string(),
                    route: "do\" data-x='1'".to_string(),
                    enabled: false,
                },
                ViewNode::CanvasViewport {
                    id: "<vp>".to_string(),
                    width_px: 640,
                    height_px: 480,
                    frame_hash_hex: "ab\"cd".to_string(),
                },
            ],
        };

        let html = render_view_html(&hostile);
        assert!(!html.contains("<script>"));
        assert!(!html.contains("<img "));
        assert!(!html.contains("<b>Go</b>"));
        assert!(html.contains("data-il-route=\"do&quot; data-x=&#x27;1&#x27;\""));
        assert!(html.contains("disabled"));
        assert!(html.contains("data-il-frame-hash=\"ab&quot;cd\""));
    }

    #[test]
    fn render_view_document_html_emits_html5_sse_and_delegated_actions() {
        let model = CounterModel {
            title: "Sovereign Forge".to_string(),
            count: 3,
            status_tone: "ok".to_string(),
        };
        let view = project_counter(&model);
        let doc = render_view_document_html(&view, "Forge Console", "/events");

        assert!(doc.starts_with("<!DOCTYPE html><html lang=\"en\">"));
        assert!(doc.ends_with("</body></html>"));
        assert!(doc.contains("<title>Forge Console</title>"));
        assert!(doc.contains("<main id=\"il-root\" data-il-events=\"/events\">"));
        assert!(doc.contains("data-il-route=\"counter/inc\""));
        assert!(doc.contains("fetch('/action/'+route"));
        assert!(doc.contains("new EventSource(eventsPath)"));
        assert!(doc.contains("addEventListener('view'"));
        assert!(doc.contains("const eventsPath=\"/events\";"));
        assert_eq!(doc.matches("</script>").count(), 1);
    }

    #[test]
    fn render_view_document_html_escapes_xss_in_title_events_path_and_view_node() {
        let xss = "</script><img src=x onerror=1>";
        let hostile_events =
            "/events?\";alert('pwn')\\\n\r\u{2028}\u{2029}</script><img src=x onerror=1>";
        let hostile_view = ViewNode::Container {
            id: format!("root-{xss}"),
            title: xss.to_string(),
            children: vec![
                ViewNode::Text {
                    value: xss.to_string(),
                },
                ViewNode::ActionButton {
                    label: xss.to_string(),
                    route: format!("act/{xss}"),
                    enabled: true,
                },
            ],
        };

        let doc = render_view_document_html(&hostile_view, xss, hostile_events);

        assert!(doc.starts_with("<!DOCTYPE html>"));
        assert!(doc.contains("EventSource"));
        assert!(doc.contains("data-il-route="));
        // Only the single legitimate closing script tag may appear in the entire document.
        assert_eq!(doc.matches("</script>").count(), 1);
        assert!(!doc.contains("<img src=x"));
        assert!(!doc.contains("<img "));
        assert!(doc.contains("<title>&lt;/script&gt;&lt;img src=x onerror=1&gt;</title>"));
        assert!(doc.contains(
            "const eventsPath=\"/events?\\\";alert(\\'pwn\\')\\\\\\n\\r\\u2028\\u2029\\u003c/script\\u003e\\u003cimg src=x onerror=1\\u003e\";"
        ));
    }

    #[test]
    fn tui_renderer_bounds_every_line_to_width_cols() {
        let model = CounterModel {
            title: "Very Long Workspace Title That Must Truncate Cleanly In Narrow Terminals"
                .to_string(),
            count: 42,
            status_tone: "ok".to_string(),
        };
        let view = project_counter(&model);

        for width in [12usize, 24, 40, 80] {
            let frame = render_view_tui(&view, width);
            let lines: Vec<&str> = frame.lines().collect();
            assert!(lines.len() >= 3);
            for line in &lines {
                assert!(
                    line.chars().count() <= width,
                    "line exceeded {width} cols: {line}"
                );
            }
            assert!(lines[0].starts_with('+') && lines[0].ends_with('+'));
            assert_eq!(lines[0], lines[lines.len() - 1]);
        }
    }

    #[test]
    fn view_node_to_json_is_deterministic_and_roundtrips_compact_json()
    -> Result<(), interlinked_core::CoreError> {
        let model = CounterModel {
            title: "Parity".to_string(),
            count: 7,
            status_tone: "good".to_string(),
        };
        let view = project_counter(&model);
        let json_a = view_node_to_json(&view);
        let json_b = view_node_to_json(&view);
        assert_eq!(json_a, json_b);

        let serialized = json_a.to_compact_string();
        let reparsed = parse_json(&serialized)?;
        assert_eq!(reparsed, json_a);
        assert_eq!(
            reparsed.get("kind").and_then(JsonValue::as_str),
            Some("container")
        );
        assert_eq!(
            reparsed.get("title").and_then(JsonValue::as_str),
            Some("Parity")
        );
        let children = reparsed
            .get("children")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| interlinked_core::CoreError::InvalidJson("missing children".into()))?;
        assert_eq!(children.len(), 4);
        assert_eq!(
            children[2].get("route").and_then(JsonValue::as_str),
            Some("counter/inc")
        );
        Ok(())
    }
}
