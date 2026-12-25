use crate::{
    config::{Config, Kind, key, leaf},
    divert::{Routes, Target, Worker},
    store::{self, CONFIG, STATUS},
    win::{self, Process},
};
use anyhow::{Context, Result};
use std::{
    collections::HashSet,
    ffi::OsString,
    path::Path,
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};
use windows_service::{
    define_windows_service,
    service::{
        ServiceAccess, ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState,
        ServiceStatus, ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
    service_manager::{ServiceManager, ServiceManagerAccess},
};

const NAME: &str = "WinDSCP";
const POLL: Duration = Duration::from_millis(500);

pub fn state() -> String {
    (|| -> windows_service::Result<_> {
        let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
        Ok(mgr
            .open_service(NAME, ServiceAccess::QUERY_STATUS)?
            .query_status()?
            .current_state)
    })()
    .map(|s| format!("{s:?}"))
    .unwrap_or_else(|e| format!("unavailable: {e}"))
}

#[derive(Default)]
struct Engine {
    worker: Option<Worker>,
    tracked: usize,
    failure: Option<(Instant, String)>,
}
impl Engine {
    fn scan(&mut self, c: &Config) -> Result<Vec<String>> {
        self.tracked = 0;
        if c.rules.is_empty() {
            self.worker = None;
            self.failure = None;
            return Ok(Vec::new());
        }
        if let Some((when, error)) = &self.failure
            && when.elapsed() < Duration::from_secs(5)
        {
            anyhow::bail!("{error}");
        }
        self.failure = None;
        let mut routes = Routes {
            config: Some(Arc::new(c.clone())),
            ..Default::default()
        };
        let mut messages = vec![];
        let need_apps = c
            .rules
            .iter()
            .any(|r| matches!(r.kind, Kind::Appid | Kind::Package));
        let need_services = c.rules.iter().any(|r| r.kind == Kind::Service);
        let names: HashSet<_> = c
            .rules
            .iter()
            .filter(|r| r.kind == Kind::Exe)
            .map(|r| key(leaf(&r.target)))
            .collect();
        let mut services = if need_services {
            win::services()?
        } else {
            Default::default()
        };
        for (pid, exe) in win::processes()? {
            routes.known.insert(pid);
            let matched_service = services.get(&pid).is_some_and(|names| {
                names
                    .iter()
                    .any(|s| c.rules.iter().any(|r| r.same(Kind::Service, s)))
            });
            let matched_name = names.contains(&key(&exe));
            if !need_apps && !matched_name && !matched_service {
                continue;
            }
            let p =
                match Process::inspect(pid, services.remove(&pid).unwrap_or_default(), need_apps) {
                    Ok(p) => p,
                    Err(e) => {
                        if matched_name || matched_service {
                            messages.push(format!("ERROR pid={pid} inspect: {e:#}"));
                        }
                        continue;
                    }
                };
            match c.select(&p.id) {
                Ok(Some(r)) => {
                    let summary = format!("pid={pid} dscp={} {:?} {}", r.dscp, r.kind, r.target);
                    routes.marked.insert(
                        pid,
                        Target {
                            process: p,
                            dscp: r.dscp,
                        },
                    );
                    messages.push(format!("MATCHED {summary}"));
                }
                Err(e) => messages.push(format!("SKIP pid={pid} {e:#}")),
                Ok(None) => (),
            }
        }
        let tracked = routes.marked.len();
        if let Some(worker) = &mut self.worker {
            worker.update(routes)?;
        } else {
            self.worker = Some(Worker::start(routes)?);
        }
        self.tracked = tracked;
        messages.sort();
        Ok(messages)
    }
}

struct Live {
    last: Option<String>,
    config: Config,
    rev: String,
    error: Option<String>,
}
impl Live {
    fn new() -> Self {
        Self {
            last: None,
            config: Config::empty(),
            rev: "none".into(),
            error: None,
        }
    }
    fn refresh(&mut self, input: Result<String>) {
        match input {
            Ok(text) if self.last.as_ref() == Some(&text) => (),
            Ok(text) => {
                match Config::parse(&text) {
                    Ok(c) => {
                        self.config = c;
                        self.rev = store::revision(&text);
                        self.error = None;
                    }
                    Err(e) => {
                        self.error = Some(format!("invalid config, keeping last good rules: {e:#}"))
                    }
                }
                self.last = Some(text);
            }
            Err(e) => {
                self.last = None;
                self.error = Some(format!("read failed, keeping last good rules: {e:#}"));
            }
        }
    }
}

fn run(dir: &Path, stop: mpsc::Receiver<()>) -> Result<()> {
    let file = dir.join(CONFIG);
    store::initialize(
        &file,
        &std::env::current_exe()?.with_file_name("default.toml"),
    )?;
    let mut live = Live::new();
    let mut engine = Engine::default();
    let mut last = String::new();
    let mut heartbeat = Instant::now();
    loop {
        live.refresh(store::read(&file));
        let mut messages = match engine.scan(&live.config) {
            Ok(lines) => lines,
            Err(e) => {
                engine.worker = None;
                engine
                    .failure
                    .get_or_insert_with(|| (Instant::now(), format!("{e:#}")));
                vec![format!("ERROR marking unavailable: {e:#}")]
            }
        };
        let state = if let Some(err) = &live.error {
            messages.insert(0, format!("ERROR {err}"));
            "degraded"
        } else if engine.failure.is_some() {
            "degraded"
        } else {
            "running"
        };
        let text = format!(
            "{state} {} rules={} tracked={}\n{}\n",
            live.rev,
            live.config.rules.len(),
            engine.tracked,
            messages.join("\n")
        );
        if text != last || heartbeat.elapsed() >= Duration::from_secs(5) {
            let mut output = text.clone();
            if let Some(worker) = &engine.worker {
                output.push_str(&worker.status());
                output.push('\n');
            }
            if store::atomic_write(&dir.join(STATUS), &output).is_ok() {
                last = text;
                heartbeat = Instant::now();
            }
        }
        if !matches!(
            stop.recv_timeout(POLL),
            Err(mpsc::RecvTimeoutError::Timeout)
        ) {
            break;
        }
    }
    drop(engine);
    store::atomic_write(&dir.join(STATUS), "stopped\n")?;
    Ok(())
}

define_windows_service!(ffi_main, service_main);
pub fn dispatch() -> Result<()> {
    service_dispatcher::start(NAME, ffi_main).context("connect to SCM")
}
fn service_main(_: Vec<OsString>) {
    let (tx, rx) = mpsc::channel();
    let handler = move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = tx.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(h) = service_control_handler::register(NAME, handler) else {
        return;
    };
    let status = |current_state, code| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state,
        controls_accepted: if current_state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: ServiceExitCode::Win32(code),
        checkpoint: 0,
        wait_hint: Duration::ZERO,
        process_id: None,
    };
    let result = (|| -> Result<()> {
        let dir = store::provision()?;
        h.set_service_status(status(ServiceState::Running, 0))?;
        run(&dir, rx)
    })();
    if let Err(ref e) = result
        && let Ok(dir) = store::installed()
    {
        let _ = store::atomic_write(&dir.join(STATUS), &format!("stopped ERROR {e:#}\n"));
    }
    let _ = h.set_service_status(status(
        ServiceState::Stopped,
        if result.is_ok() { 0 } else { 1066 },
    ));
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reload_retains_last_valid_revision() {
        let mut live = Live::new();
        live.refresh(Ok(crate::config::fixture("sample.toml")));
        let good = live.rev.clone();
        for text in ["", "bad", "version = 3\nrules=[]"] {
            live.refresh(Ok(text.into()));
            assert_eq!(live.rev, good);
            assert!(live.error.is_some());
            assert_eq!(live.config.rules.len(), 4);
        }
        live.refresh(Ok("version = 1\nrules = []\n".into()));
        assert!(live.error.is_none());
        assert!(live.config.rules.is_empty());
    }
}
