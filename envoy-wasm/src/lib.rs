use std::time::Duration;

use proxy_wasm::{
    traits::{Context, HttpContext, RootContext},
    types::{Action, ContextType, LogLevel},
};
use serde::Deserialize;

const AGENT_CLUSTER: &str = "revivor_agent";
const RULES_KEY: &str = "revivor_proxy_rules";
const ROUTE_REFRESH_HEADER: &str = "x-revivor-route-refresh";
const MAX_RULES_BODY: usize = 64 * 1024;
const MAX_RULES: usize = 256;

fn log(level: LogLevel, message: &str) {
    proxy_wasm::hostcalls::log(level, message).unwrap();
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum RerouteTarget {
    Primary,
    Quarantine,
}

impl RerouteTarget {
    fn authority(&self) -> &'static str {
        match self {
            Self::Primary => "revivor-primary.local",
            Self::Quarantine => "revivor-quarantine.local",
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum ProxyAction {
    Block,
    Reroute { target: RerouteTarget },
}

#[derive(Deserialize)]
struct ProxyRule {
    id: String,
    path_prefix: String,
    #[serde(flatten)]
    action: ProxyAction,
}

#[derive(Deserialize)]
struct ProxyRulesSnapshot {
    revision: u64,
    rules: Vec<ProxyRule>,
}

struct RevivorRoot {
    request_in_flight: bool,
    revision: Option<u64>,
}

impl RevivorRoot {
    fn poll_rules(&mut self) {
        if self.request_in_flight {
            return;
        }

        match self.dispatch_http_call(
            AGENT_CLUSTER,
            vec![
                (":method", "GET"),
                (":path", "/api/envoy/rules"),
                (":authority", "revivor-agent"),
            ],
            None,
            vec![],
            Duration::from_secs(2),
        ) {
            Ok(_) => self.request_in_flight = true,
            Err(status) => log(
                LogLevel::Warn,
                &format!("failed to request live rules from agent: {status:?}"),
            ),
        }
    }
}

impl Context for RevivorRoot {
    fn on_http_call_response(
        &mut self,
        _token_id: u32,
        _num_headers: usize,
        body_size: usize,
        _num_trailers: usize,
    ) {
        self.request_in_flight = false;
        if self.get_http_call_response_header(":status").as_deref() != Some("200") {
            log(
                LogLevel::Warn,
                "agent returned a non-200 live-rules response",
            );
            return;
        }
        if body_size > MAX_RULES_BODY {
            log(
                LogLevel::Warn,
                "agent live-rules response exceeded the size limit",
            );
            return;
        }

        let Some(body) = self.get_http_call_response_body(0, body_size) else {
            log(
                LogLevel::Warn,
                "agent returned an unreadable live-rules response",
            );
            return;
        };
        let snapshot: ProxyRulesSnapshot = match serde_json::from_slice(&body) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                log(
                    LogLevel::Warn,
                    &format!("agent returned invalid live-rules JSON: {error}"),
                );
                return;
            }
        };

        if !valid_snapshot(&snapshot) {
            log(LogLevel::Warn, "agent returned invalid live proxy rules");
            return;
        }
        if self
            .revision
            .is_some_and(|revision| snapshot.revision <= revision)
        {
            return;
        }

        match self.set_shared_data(RULES_KEY, Some(body.as_ref()), None) {
            Ok(()) => self.revision = Some(snapshot.revision),
            Err(status) => log(
                LogLevel::Warn,
                &format!("failed to publish live proxy rules: {status:?}"),
            ),
        }
    }
}

impl RootContext for RevivorRoot {
    fn on_configure(&mut self, _plugin_configuration_size: usize) -> bool {
        self.set_tick_period(Duration::from_secs(1));
        self.poll_rules();
        true
    }

    fn on_tick(&mut self) {
        self.poll_rules();
    }

    fn create_http_context(&self, _context_id: u32) -> Option<Box<dyn HttpContext>> {
        Some(Box::new(RevivorHttp))
    }

    fn get_type(&self) -> Option<ContextType> {
        Some(ContextType::HttpContext)
    }
}

struct RevivorHttp;

impl Context for RevivorHttp {}

impl HttpContext for RevivorHttp {
    fn on_http_request_headers(&mut self, _num_headers: usize, _end_of_stream: bool) -> Action {
        self.set_http_request_header(ROUTE_REFRESH_HEADER, None);
        let (Some(rules_json), _cas) = self.get_shared_data(RULES_KEY) else {
            return Action::Continue;
        };
        let snapshot: ProxyRulesSnapshot = match serde_json::from_slice(&rules_json) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                log(
                    LogLevel::Warn,
                    &format!("cached proxy rules could not be decoded: {error}"),
                );
                return Action::Continue;
            }
        };
        let Some(path) = self.get_http_request_header(":path") else {
            return Action::Continue;
        };
        let request_path = path.split('?').next().unwrap_or(&path);
        let Some(rule) = snapshot
            .rules
            .iter()
            .find(|rule| path_prefix_matches(request_path, &rule.path_prefix))
        else {
            return Action::Continue;
        };

        match &rule.action {
            ProxyAction::Block => {
                log(
                    LogLevel::Info,
                    &format!("blocked by Revivor rule {}", rule.id),
                );
                self.send_http_response(
                    403,
                    vec![("content-type", "text/plain; charset=utf-8")],
                    Some(b"Blocked by Revivor policy\n"),
                );
                Action::Pause
            }
            ProxyAction::Reroute { target } => {
                self.set_http_request_header(":authority", Some(target.authority()));
                self.set_http_request_header(ROUTE_REFRESH_HEADER, Some("true"));
                Action::Continue
            }
        }
    }
}

fn valid_snapshot(snapshot: &ProxyRulesSnapshot) -> bool {
    if snapshot.rules.len() > MAX_RULES {
        return false;
    }
    let mut ids = std::collections::HashSet::with_capacity(snapshot.rules.len());
    snapshot.rules.iter().all(|rule| {
        !rule.id.is_empty()
            && rule.id.len() <= 64
            && rule
                .id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            && ids.insert(rule.id.as_str())
            && !rule.path_prefix.is_empty()
            && rule.path_prefix.len() <= 1024
            && rule.path_prefix.starts_with('/')
            && !rule
                .path_prefix
                .bytes()
                .any(|byte| byte.is_ascii_control() || matches!(byte, b'?' | b'#' | b'\\'))
    })
}

fn path_prefix_matches(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    let prefix = prefix.trim_end_matches('/');
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|remaining| remaining.starts_with('/'))
}

#[cfg(not(test))]
proxy_wasm::main! {{
    proxy_wasm::set_log_level(LogLevel::Info);
    proxy_wasm::set_root_context(|_| {
        Box::new(RevivorRoot {
            request_in_flight: false,
            revision: None,
        })
    });
}}

#[cfg(test)]
mod tests {
    use super::path_prefix_matches;

    #[test]
    fn path_prefix_matches_only_path_boundaries() {
        assert!(path_prefix_matches("/admin", "/admin"));
        assert!(path_prefix_matches("/admin/users", "/admin"));
        assert!(!path_prefix_matches("/administrator", "/admin"));
    }
}
