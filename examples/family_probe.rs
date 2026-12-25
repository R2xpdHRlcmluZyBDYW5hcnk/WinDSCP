//! CI-only service -> helper -> UDP sender. Only the grandchild sends packets.
use std::{
    ffi::OsString,
    io::{self, Write},
    process::{Command, Stdio},
    sync::mpsc,
    time::Duration,
};
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

const NAME: &str = "WinDSCPFamilyProbe";
define_windows_service!(entry, service);

fn main() -> anyhow::Result<()> {
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "branch")
    {
        let path = std::env::current_exe()?.with_file_name("WinDSCPLeaf.exe");
        let status = Command::new(path).stdin(Stdio::inherit()).status()?;
        anyhow::ensure!(status.success(), "UDP sender failed");
    } else {
        service_dispatcher::start(NAME, entry)?;
    }
    Ok(())
}

fn service(_: Vec<OsString>) {
    run().expect("family probe service failed");
}
fn run() -> anyhow::Result<()> {
    let (tx, rx) = mpsc::channel();
    let handler = service_control_handler::register(NAME, move |event| {
        match event {
            ServiceControl::Stop => {
                let _ = tx.send(false);
            }
            ServiceControl::UserEvent(_) => {
                let _ = tx.send(true);
            }
            ServiceControl::Interrogate => (),
            _ => return ServiceControlHandlerResult::NotImplemented,
        }
        ServiceControlHandlerResult::NoError
    })?;
    let status = |state| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::ZERO,
        process_id: None,
    };
    let path = std::env::current_exe()?.with_file_name("WinDSCPBranch.exe");
    let mut branch = Command::new(path)
        .arg("branch")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let mut input = branch
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("missing input pipe"))?;
    handler.set_service_status(status(ServiceState::Running))?;
    while let Ok(true) = rx.recv() {
        writeln!(input, "send")?;
    }
    drop(input);
    let result = branch.wait()?;
    handler.set_service_status(status(ServiceState::Stopped))?;
    anyhow::ensure!(result.success(), "branch failed");
    Ok(())
}
