use crate::config::Config;
use anyhow::{Context, Result, ensure};
use std::{
    ffi::OsString,
    fs::{self, OpenOptions},
    hash::{DefaultHasher, Hash, Hasher},
    io::{Read, Write},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    ptr::null_mut,
    sync::atomic::{AtomicUsize, Ordering},
};
use windows_sys::Win32::{
    Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        MoveFileExW,
    },
    System::Com::CoTaskMemFree,
    UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath},
};

pub const CONFIG: &str = "config.toml";
pub const STATUS: &str = "status.txt";

pub fn root() -> Result<PathBuf> {
    let mut p = null_mut();
    unsafe {
        let hr = SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, null_mut(), &mut p);
        ensure!(
            hr >= 0 && !p.is_null(),
            "ProgramData lookup failed: {hr:#x}"
        );
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1
        }
        let mut path = PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(p, n)));
        CoTaskMemFree(p.cast());
        path.push("WinDSCP");
        Ok(path)
    }
}
pub fn installed() -> Result<PathBuf> {
    let path = root()?;
    let meta = fs::symlink_metadata(&path).context("install windscp first")?;
    ensure!(
        meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "unsafe ProgramData directory"
    );
    verify_owner(&path)?;
    Ok(path)
}

pub fn read(path: &Path) -> Result<String> {
    const LIMIT: u64 = 2 * 1024 * 1024;
    let mut s = String::new();
    fs::File::open(path)
        .with_context(|| format!("open {}", path.display()))?
        .take(LIMIT + 1)
        .read_to_string(&mut s)?;
    ensure!(s.len() <= LIMIT as usize, "file exceeds 2 MiB");
    Ok(s)
}

pub fn revision(s: &str) -> String {
    let mut hasher = DefaultHasher::new();
    s.hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

pub fn initialize(path: &Path, template: &Path) -> Result<()> {
    if path.try_exists()? {
        return Ok(());
    }
    let data = read(template)?;
    Config::parse(&data).with_context(|| format!("invalid template {}", template.display()))?;
    // A concurrent CLI write must win even if it lands after try_exists().
    publish(path, &data, false)
}

pub fn atomic_write(path: &Path, data: &str) -> Result<()> {
    publish(path, data, true)
}

fn publish(path: &Path, data: &str, replace: bool) -> Result<()> {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let tmp = path.with_extension(format!(
        "{}.{}.tmp",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .context("create temporary file (administrator rights required)")?;
    let result = (|| -> Result<()> {
        f.write_all(data.as_bytes())?;
        f.sync_all()?;
        drop(f);
        let wide = |p: &Path| p.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
        let (a, b) = (wide(&tmp), wide(path));
        let mut flags = MOVEFILE_WRITE_THROUGH;
        if replace {
            flags |= MOVEFILE_REPLACE_EXISTING;
        }
        if unsafe { MoveFileExW(a.as_ptr(), b.as_ptr(), flags) } == 0 {
            let error = std::io::Error::last_os_error();
            if !replace && error.kind() == std::io::ErrorKind::AlreadyExists {
                fs::remove_file(&tmp)?;
                return Ok(());
            }
            return Err(error.into());
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

pub fn update(
    replacement: Option<Config>,
    action: impl FnOnce(&mut Config) -> Result<()>,
) -> Result<()> {
    let dir = installed()?;
    let _lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .share_mode(0)
        .open(dir.join("config.lock"))
        .context("another CLI writer or not elevated")?;
    let path = dir.join(CONFIG);
    let mut cfg = match replacement {
        Some(c) => c,
        None => Config::parse(&read(&path)?)?,
    };
    action(&mut cfg)?;
    cfg.validate()?;
    let text = toml::to_string_pretty(&cfg)?;
    ensure!(text.len() <= 2 * 1024 * 1024, "configuration exceeds 2 MiB");
    atomic_write(&path, &text)?;
    let rev = revision(&text);
    println!(
        "Saved {} rules to {} ({rev})",
        cfg.rules.len(),
        path.display()
    );
    drop(_lock);
    for _ in 0..30 {
        if let Ok(status) = read(&dir.join(STATUS))
            && status.starts_with(&format!("running {rev} "))
        {
            println!("{}", status.trim_end());
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    eprintln!("Saved, service has not acknowledged this revision. Check windscp status.");
    Ok(())
}

use windows_sys::Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, GetLastError, LocalFree},
    Security::{
        Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
            SDDL_REVISION_1, SE_FILE_OBJECT,
        },
        IsWellKnownSid, OWNER_SECURITY_INFORMATION, SECURITY_ATTRIBUTES,
        WinBuiltinAdministratorsSid, WinLocalSystemSid,
    },
    Storage::FileSystem::CreateDirectoryW,
};

fn verify_owner(dir: &Path) -> Result<()> {
    let name: Vec<_> = dir.as_os_str().encode_wide().chain([0]).collect();
    let (mut sid, mut sd) = (null_mut(), null_mut());
    unsafe {
        let rc = GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut sid,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        );
        ensure!(rc == 0, "cannot determine directory owner ({rc})");
        let trusted = !sid.is_null()
            && (IsWellKnownSid(sid, WinLocalSystemSid) != 0
                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0);
        LocalFree(sd);
        ensure!(trusted, "untrusted ProgramData directory owner");
    }
    Ok(())
}

// Create the machine data directory with a protected ACL in a single call.
// Do not silently adopt a directory pre-created by an unprivileged user.
pub fn provision() -> Result<PathBuf> {
    let path = root()?;
    let name: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    let sddl: Vec<_> = "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)\0"
        .encode_utf16()
        .collect();
    let mut sd = null_mut();
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        ) == 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let ok = CreateDirectoryW(name.as_ptr(), &sa);
        let err = GetLastError();
        LocalFree(sd);
        if ok == 0 && err != ERROR_ALREADY_EXISTS {
            return Err(std::io::Error::from_raw_os_error(err as i32).into());
        }
    }
    installed()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_run_validates_external_template_and_preserves_user_file() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("windscp-init-{}", std::process::id()));
        fs::create_dir(&dir)?;
        let path = dir.join(CONFIG);
        let template = dir.join("default.toml");
        assert!(initialize(&path, &template).is_err());
        fs::write(&template, "invalid")?;
        assert!(initialize(&path, &template).is_err());
        assert!(!path.try_exists()?);
        let custom = "version=1\nrules=[{kind='exe',target='test-fixture.exe',dscp=13}]\n";
        fs::write(&template, custom)?;
        initialize(&path, &template)?;
        assert_eq!(read(&path)?, custom);
        let empty = "version=1\nrules=[]\n";
        atomic_write(&path, empty)?;
        publish(&path, custom, false)?;
        fs::remove_file(&template)?;
        initialize(&path, &template)?;
        assert_eq!(read(&path)?, empty);
        fs::remove_file(path)?;
        fs::remove_dir(dir)?;
        Ok(())
    }
}
