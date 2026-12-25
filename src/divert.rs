//! User-mode WinDivert NETWORK worker. No packet contents are logged.
use crate::{
    config::{Config, Kind},
    family::Family,
    mark,
    owners::Owners,
    packet, win,
    win::Process,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{HashMap, HashSet},
    ffi::{CStr, c_void},
    io,
    mem::{size_of, size_of_val},
    os::windows::ffi::OsStrExt,
    ptr::null_mut,
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::FreeLibrary,
    System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
        LoadLibraryExW,
    },
};

type Handle = isize;
type Open = unsafe extern "system" fn(*const u8, i32, i16, u64) -> Handle;
type Recv = unsafe extern "system" fn(
    Handle,
    *mut u8,
    u32,
    *mut u32,
    u64,
    *mut Addr,
    *mut u32,
    *mut c_void,
) -> i32;
type SendBatch = unsafe extern "system" fn(
    Handle,
    *const u8,
    u32,
    *mut u32,
    u64,
    *const Addr,
    u32,
    *mut c_void,
) -> i32;
type Close = unsafe extern "system" fn(Handle) -> i32;
type Shutdown = unsafe extern "system" fn(Handle, i32) -> i32;
type SetParam = unsafe extern "system" fn(Handle, i32, u64) -> i32;

// WINDIVERT_ADDRESS v2.2 x64, including the complete 64-byte metadata union.
// Preserve the address and all checksum/offload flags on reinjection.
#[repr(C, align(8))]
#[derive(Copy, Clone)]
struct Addr([u8; 80]);
const _: () = assert!(size_of::<Addr>() == 80);

struct Module(isize);
impl Drop for Module {
    fn drop(&mut self) {
        unsafe {
            FreeLibrary(self.0 as _);
        }
    }
}
impl Module {
    fn proc(&self, name: &CStr) -> Result<unsafe extern "system" fn() -> isize> {
        unsafe { GetProcAddress(self.0 as _, name.as_ptr().cast()) }
            .context("missing WinDivert export")
    }
}
struct Driver {
    _lib: Module,
    handle: Handle,
    recv: Recv,
    send: SendBatch,
    shutdown: Shutdown,
    close: Close,
}
impl Driver {
    fn open() -> Result<Self> {
        let path = std::env::current_exe()?.with_file_name("WinDivert.dll");
        let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        // Only load the side-by-side DLL from the administrator-owned install directory.
        unsafe {
            let h = LoadLibraryExW(
                path.as_ptr(),
                null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            );
            if h.is_null() {
                return Err(io::Error::last_os_error()).context("load WinDivert.dll");
            }
            let lib = Module(h as isize);
            type Proc = unsafe extern "system" fn() -> isize;
            // Prototypes match the pinned windivert.h on Windows x64.
            let open = std::mem::transmute::<Proc, Open>(lib.proc(c"WinDivertOpen")?);
            let recv = std::mem::transmute::<Proc, Recv>(lib.proc(c"WinDivertRecvEx")?);
            let send = std::mem::transmute::<Proc, SendBatch>(lib.proc(c"WinDivertSendEx")?);
            let shutdown = std::mem::transmute::<Proc, Shutdown>(lib.proc(c"WinDivertShutdown")?);
            let close = std::mem::transmute::<Proc, Close>(lib.proc(c"WinDivertClose")?);
            let set = std::mem::transmute::<Proc, SetParam>(lib.proc(c"WinDivertSetParam")?);
            let filter = c"outbound and !loopback and !impostor and (tcp or udp)";
            let handle = open(filter.as_ptr().cast(), 0, -611, 0);
            if handle == -1 {
                return Err(io::Error::last_os_error()).context("WinDivertOpen");
            }
            set(handle, 0, 8192);
            set(handle, 2, 16 * 1024 * 1024);
            Ok(Self {
                _lib: lib,
                handle,
                recv,
                send,
                shutdown,
                close,
            })
        }
    }
}
impl Drop for Driver {
    fn drop(&mut self) {
        unsafe {
            (self.close)(self.handle);
        }
    }
}

pub struct Target {
    pub process: Arc<Process>,
    pub dscp: u8,
}
#[derive(Default)]
pub struct Routes {
    pub marked: HashMap<u32, Target>,
    pub known: HashSet<u32>,
    pub config: Option<Arc<Config>>,
    pub family: Option<Arc<Family>>,
}

impl Routes {
    // Resolve a PID created since the last process scan on its first observed packet.
    fn new_target(&self, pid: u32) -> Option<Target> {
        let config = self.config.as_ref()?;
        let apps = config
            .rules
            .iter()
            .any(|r| matches!(r.kind, Kind::Appid | Kind::Package));
        let mut services =
            if self.family.is_some() || config.rules.iter().any(|r| r.kind == Kind::Service) {
                win::services().ok()?
            } else {
                HashMap::new()
            };
        let process =
            Arc::new(Process::inspect(pid, services.remove(&pid).unwrap_or_default(), apps).ok()?);
        let dscp = match &self.family {
            Some(family) => family.first_packet(config, &process, services, apps)?,
            None => config.select(&process.id).ok()??.dscp,
        };
        Some(Target { process, dscp })
    }
}

#[derive(Default)]
struct Stats {
    tcp: AtomicU64,
    udp: AtomicU64,
    changed: AtomicU64,
    ambiguous: AtomicU64,
    lookup_errors: AtomicU64,
    send_errors: AtomicU64,
}
type Shared = Arc<RwLock<Arc<Routes>>>;

pub struct Worker {
    routes: Shared,
    stats: Arc<Stats>,
    driver: Arc<Driver>,
    worker: Option<JoinHandle<io::Result<()>>>,
}

impl Worker {
    pub fn start(first: Routes) -> Result<Self> {
        let driver = Arc::new(Driver::open()?);
        let routes = Arc::new(RwLock::new(Arc::new(first)));
        let stats = Arc::new(Stats::default());
        let (d, r, s) = (driver.clone(), routes.clone(), stats.clone());
        let worker = thread::Builder::new()
            .name("windscp-packets".into())
            .spawn(move || run(d, r, s))?;
        Ok(Self {
            routes,
            stats,
            driver,
            worker: Some(worker),
        })
    }
    pub fn update(&mut self, next: Routes) -> Result<()> {
        if self.worker.as_ref().is_some_and(|h| h.is_finished()) {
            let result = self.worker.take().unwrap().join();
            if let Ok(Err(e)) = result {
                return Err(e).context("WinDivert worker");
            }
            anyhow::bail!("WinDivert worker exited");
        }
        ensure!(self.worker.is_some(), "WinDivert stopped");
        *self.routes.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(next);
        Ok(())
    }
    pub fn status(&self) -> String {
        let s = &self.stats;
        format!(
            "WinDivert tcp={} udp={} changed={} ambiguous={} lookup_errors={} send_errors={}",
            s.tcp.load(Relaxed),
            s.udp.load(Relaxed),
            s.changed.load(Relaxed),
            s.ambiguous.load(Relaxed),
            s.lookup_errors.load(Relaxed),
            s.send_errors.load(Relaxed)
        )
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        *self.routes.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(Routes::default());
        unsafe {
            (self.driver.shutdown)(self.driver.handle, 1);
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

// Shut down diversion immediately on I/O failure or panic, even before
// the service scan observes the worker exit and releases its handle.
struct StopReceive(Arc<Driver>);
impl Drop for StopReceive {
    fn drop(&mut self) {
        unsafe {
            (self.0.shutdown)(self.0.handle, 1);
        }
    }
}

fn run(driver: Arc<Driver>, shared: Shared, stats: Arc<Stats>) -> io::Result<()> {
    let _guard = StopReceive(driver.clone());
    let mut data = vec![0u8; 1024 * 1024];
    let mut addresses = [Addr([0; 80]); 128];
    let mut owners = Owners::default();
    let mut routes = Arc::new(Routes::default());
    let mut extra = HashMap::new();
    let mut last_send_error = None;
    loop {
        let mut bytes = 0;
        let mut n = size_of_val(&addresses) as u32;
        let ok = unsafe {
            (driver.recv)(
                driver.handle,
                data.as_mut_ptr(),
                data.len() as u32,
                &mut bytes,
                0,
                addresses.as_mut_ptr(),
                &mut n,
                null_mut(),
            )
        };
        if ok == 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(232) {
                return Ok(());
            }
            return Err(e);
        }
        if bytes as usize > data.len()
            || n as usize > size_of_val(&addresses)
            || n == 0
            || !(n as usize).is_multiple_of(size_of::<Addr>())
        {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        let latest = shared.read().unwrap_or_else(|e| e.into_inner()).clone();
        if !Arc::ptr_eq(&latest, &routes) {
            routes = latest;
            extra.clear();
        }
        owners.begin_batch();
        let mut rest = &mut data[..bytes as usize];
        for _ in 0..(n as usize / size_of::<Addr>()) {
            let Some(len) = packet::length(rest) else {
                break;
            };
            let (b, next) = rest.split_at_mut(len);
            rest = next;
            if routes.config.is_none() {
                continue;
            }
            let Some(tuple) = packet::parse(b) else {
                continue;
            };
            let pid = match owners.lookup(tuple) {
                Ok(id) => id,
                Err(_) => {
                    stats.lookup_errors.fetch_add(1, Relaxed);
                    continue;
                }
            };
            if pid == u32::MAX {
                stats.ambiguous.fetch_add(1, Relaxed);
                continue;
            }
            if pid <= 4 {
                continue;
            }
            let target = if routes.known.contains(&pid) {
                routes.marked.get(&pid)
            } else {
                extra
                    .entry(pid)
                    .or_insert_with(|| routes.new_target(pid))
                    .as_ref()
            };
            let Some(t) = target else { continue };
            let value = mark::decision(pid, t.process.pid, t.process.live(), t.dscp);
            if value >= 64 {
                continue;
            }
            if tuple.tcp {
                stats.tcp.fetch_add(1, Relaxed);
            } else {
                stats.udp.fetch_add(1, Relaxed);
            }
            if packet::rewrite(b, value) {
                stats.changed.fetch_add(1, Relaxed);
            }
        }
        // Reinject every received packet exactly once, including unmatched packets.
        let mut sent = 0;
        let ok = unsafe {
            (driver.send)(
                driver.handle,
                data.as_ptr(),
                bytes,
                &mut sent,
                0,
                addresses.as_ptr(),
                n,
                null_mut(),
            )
        };
        if ok == 0 || sent != bytes {
            stats.send_errors.fetch_add(1, Relaxed);
            let now = Instant::now();
            if last_send_error.is_some_and(|at| now.duration_since(at) < Duration::from_secs(1)) {
                return Err(io::Error::other("repeated packet reinjection failure"));
            }
            last_send_error = Some(now);
        } else {
            last_send_error = None;
        }
    }
}
