use crate::config::Identity;
use anyhow::Result;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::{collections::HashMap, io, mem::size_of, ptr::null};
use windows_sys::Win32::{
    Foundation::*,
    Storage::Packaging::Appx::{GetApplicationUserModelId, GetPackageFamilyName},
    System::{Diagnostics::ToolHelp::*, Services::*, Threading::*},
};

fn check(ok: i32) -> Result<()> {
    if ok == 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}
fn owned(raw: HANDLE) -> Result<OwnedHandle> {
    ensure_handle(raw)?;
    // Only called with new process or snapshot handles that CloseHandle owns.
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

pub fn processes() -> Result<Vec<(u32, u32, String)>> {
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
                rows.push((
                    pid,
                    entry.th32ParentProcessID,
                    wide_string(&entry.szExeFile),
                ));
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

pub struct Process {
    pub pid: u32,
    pub created: u64,
    pub id: Identity,
    _handle: OwnedHandle,
}
impl Process {
    fn times(h: HANDLE) -> Result<(u64, u64)> {
        let [mut start, mut end, mut kernel, mut user] = [FILETIME::default(); 4];
        unsafe {
            check(GetProcessTimes(
                h,
                &mut start,
                &mut end,
                &mut kernel,
                &mut user,
            ))?;
        }
        let ticks = |v: FILETIME| (u64::from(v.dwHighDateTime) << 32) | u64::from(v.dwLowDateTime);
        Ok((ticks(start), ticks(end)))
    }

    pub fn exit_time(&self) -> Option<u64> {
        if self.live() {
            return Some(0);
        }
        Self::times(self._handle.as_raw_handle())
            .ok()
            .map(|(_, end)| end)
            .filter(|end| *end != 0)
    }

    pub fn inspect(pid: u32, services: Vec<String>, apps: bool) -> Result<Self> {
        let handle = owned(unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        })?;
        let h = handle.as_raw_handle();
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
            created: Self::times(h)?.0,
            id,
            _handle: handle,
        })
    }
}

impl Process {
    // An open handle identifies the original instance even if the PID gets reused.
    pub fn live(&self) -> bool {
        unsafe { WaitForSingleObject(self._handle.as_raw_handle(), 0) == WAIT_TIMEOUT }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::ensure;
    use std::process::{Command, Stdio};
    #[test]
    fn process_exit_invalidates_target() -> Result<()> {
        let mut child = Command::new("cmd.exe")
            .args(["/d", "/q"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()?;
        let p = Process::inspect(child.id(), Vec::new(), true)?;
        assert!(p.live());
        drop(child.stdin.take());
        child.wait()?;
        assert!(!p.live());
        Ok(())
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
