use crate::config::Identity;
use anyhow::{Context, Result, bail, ensure};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::{
    collections::HashMap,
    io,
    mem::{size_of, size_of_val},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::*,
    Storage::Packaging::Appx::{GetApplicationUserModelId, GetPackageFamilyName},
    System::{Diagnostics::ToolHelp::*, JobObjects::*, Services::*, Threading::*},
};

fn check(ok: i32) -> Result<()> {
    if ok == 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}
fn owned(raw: HANDLE) -> Result<OwnedHandle> {
    ensure_handle(raw)?;
    // Only called with new process, snapshot or job handles that CloseHandle owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}
fn ensure_handle(raw: HANDLE) -> Result<()> {
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}
fn wide_string(buf: &[u16]) -> String {
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..n])
}

pub fn processes() -> Result<Vec<(u32, String)>> {
    let h = owned(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) })?;
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut rows = Vec::new();
    unsafe {
        check(Process32FirstW(h.as_raw_handle(), &mut entry))?;
        loop {
            let pid = entry.th32ProcessID;
            if pid > 4 && pid != std::process::id() {
                rows.push((pid, wide_string(&entry.szExeFile)));
            }
            if Process32NextW(h.as_raw_handle(), &mut entry) == 0 {
                if GetLastError() != ERROR_NO_MORE_FILES {
                    return Err(io::Error::last_os_error().into());
                }
                break;
            }
        }
    }
    Ok(rows)
}

struct Scm(SC_HANDLE);
impl Drop for Scm {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

pub fn services() -> Result<HashMap<u32, Vec<String>>> {
    // Enumerate all services, not only the requested ones. A second tenant vetoes a service rule.
    let handle = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ENUMERATE_SERVICE) };
    ensure_handle(handle)?;
    let scm = Scm(handle);
    let mut rows = HashMap::<u32, Vec<String>>::new();
    let mut resume = 0;
    const BYTES: usize = 256 * 1024;
    let mut buf = vec![0usize; BYTES / size_of::<usize>()];
    loop {
        let (mut needed, mut count) = (0, 0);
        let result = unsafe {
            EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                buf.as_mut_ptr().cast(),
                BYTES as u32,
                &mut needed,
                &mut count,
                &mut resume,
                null(),
            )
        };
        if result == 0 && (unsafe { GetLastError() } != ERROR_MORE_DATA || count == 0) {
            return Err(io::Error::last_os_error().into());
        }
        // The SCM returns an aligned array followed by the names, all in buf.
        let records = unsafe {
            std::slice::from_raw_parts(
                buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(),
                count as usize,
            )
        };
        for r in records {
            let pid = r.ServiceStatusProcess.dwProcessId;
            if pid == 0 {
                continue;
            }
            let mut n = 0;
            unsafe {
                while *r.lpServiceName.add(n) != 0 {
                    n += 1
                }
                let name = String::from_utf16(std::slice::from_raw_parts(r.lpServiceName, n))?;
                rows.entry(pid).or_default().push(name);
            }
        }
        if result != 0 {
            break;
        }
    }
    Ok(rows)
}

fn born(h: HANDLE) -> Result<u64> {
    let mut start = FILETIME::default();
    let mut end = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    unsafe {
        check(GetProcessTimes(
            h,
            &mut start,
            &mut end,
            &mut kernel,
            &mut user,
        ))?;
    }
    Ok((u64::from(start.dwHighDateTime) << 32) | u64::from(start.dwLowDateTime))
}

pub struct Process {
    pub pid: u32,
    pub created: u64,
    pub id: Identity,
    _handle: OwnedHandle,
}
impl Process {
    pub fn inspect(pid: u32, services: Vec<String>, apps: bool) -> Result<Self> {
        let handle = owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })?;
        let h = handle.as_raw_handle();
        let created = born(h)?;
        let mut path = vec![0u16; 32768];
        let mut n = path.len() as u32;
        unsafe {
            check(QueryFullProcessImageNameW(h, 0, path.as_mut_ptr(), &mut n))?;
        }
        let mut id = Identity {
            path: String::from_utf16(&path[..n as usize])?,
            services,
            ..Default::default()
        };
        if apps {
            let mut buf = [0u16; 1024];
            n = buf.len() as u32;
            if unsafe { GetApplicationUserModelId(h, &mut n, buf.as_mut_ptr()) } == 0 {
                id.appid = Some(wide_string(&buf));
            }
            n = buf.len() as u32;
            if unsafe { GetPackageFamilyName(h, &mut n, buf.as_mut_ptr()) } == 0 {
                id.package = Some(wide_string(&buf));
            }
        }
        Ok(Self {
            pid,
            created,
            id,
            _handle: handle,
        })
    }
}

pub struct Job {
    job: OwnedHandle,
    pub created: u64,
    pub mark: Option<u8>,
}
impl Job {
    pub fn attach(p: &Process, dscp: u8) -> Result<Self> {
        let rights = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA | PROCESS_TERMINATE;
        let proc = owned(unsafe { OpenProcess(rights, 0, p.pid) }).context("open target")?;
        let h = proc.as_raw_handle();
        ensure!(born(h)? == p.created, "process changed");
        let mut critical = 0;
        unsafe {
            check(IsProcessCritical(h, &mut critical)).context("critical flag")?;
        }
        ensure!(critical == 0, "critical process, skipped");
        let name: Vec<u16> = format!("Global\\WinDSCP-{}-{:016x}\0", p.pid, p.created)
            .encode_utf16()
            .collect();
        let raw = unsafe {
            SetLastError(0);
            CreateJobObjectW(null(), name.as_ptr())
        };
        let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        let job = owned(raw).context("create job")?;
        if existed {
            // Do not assign a process to a pre-existing named object.
            let mut member = 0;
            unsafe {
                check(IsProcessInJob(h, raw, &mut member))?;
            }
            ensure!(member != 0, "existing job does not own target");
        } else {
            // Children must match independently. Never use a kill-on-close limit.
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
            unsafe {
                check(SetInformationJobObject(
                    raw,
                    JobObjectExtendedLimitInformation,
                    (&raw const limits).cast(),
                    size_of_val(&limits) as u32,
                ))
                .context("set silent breakaway")?;
            }
        }
        let mut item = Self {
            job,
            created: p.created,
            mark: None,
        };
        item.change(Some(dscp))?;
        if !existed {
            unsafe {
                check(AssignProcessToJobObject(raw, h)).context("assign job")?;
            }
        }
        Ok(item)
    }

    pub fn change(&mut self, mark: Option<u8>) -> Result<()> {
        let h = self.job.as_raw_handle();
        let flags = if mark.is_some() {
            JOB_OBJECT_NET_RATE_CONTROL_ENABLE | JOB_OBJECT_NET_RATE_CONTROL_DSCP_TAG
        } else {
            0
        };
        let info = JOBOBJECT_NET_RATE_CONTROL_INFORMATION {
            MaxBandwidth: 0,
            ControlFlags: flags,
            DscpTag: mark.unwrap_or(0),
        };
        let len = size_of_val(&info) as u32;
        let mut actual = JOBOBJECT_NET_RATE_CONTROL_INFORMATION::default();
        unsafe {
            check(SetInformationJobObject(
                h,
                JobObjectNetRateControlInformation,
                (&raw const info).cast(),
                len,
            ))
            .context("set job network policy")?;
            self.mark = mark;
            check(QueryInformationJobObject(
                h,
                JobObjectNetRateControlInformation,
                (&raw mut actual).cast(),
                len,
                null_mut(),
            ))
            .context("read job network policy")?;
        }
        if actual.ControlFlags != flags || mark.is_some_and(|d| actual.DscpTag != d) {
            bail!("network policy readback mismatch");
        }
        Ok(())
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        if self.mark.is_some() {
            let _ = self.change(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    #[test]
    fn windows_job_roundtrip() -> Result<()> {
        let mut child = Command::new("cmd.exe")
            .args(["/d", "/q"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()?;
        let result = (|| -> Result<()> {
            let p = Process::inspect(child.id(), Vec::new(), true).context("inspect child")?;
            let mut job = Job::attach(&p, 2).context("attach")?;
            job.change(Some(4)).context("change Some(4)")?;
            job.change(Some(63)).context("change Some(63)")?;
            job.change(Some(0)).context("change Some(0)")?;
            job.change(None).context("change None")?;
            drop(job);
            let again = Job::attach(&p, 2).context("reattach")?;
            drop(again);
            ensure!(child.try_wait()?.is_none(), "job closed child");
            Ok(())
        })();
        drop(child.stdin.take());
        child.wait()?;
        result
    }
    #[test]
    fn scm_and_snapshot() -> Result<()> {
        ensure!(!processes()?.is_empty(), "no process data");
        ensure!(
            services()?
                .values()
                .flatten()
                .any(|s| s.eq_ignore_ascii_case("RpcSs")),
            "missing RpcSs"
        );
        Ok(())
    }
}
