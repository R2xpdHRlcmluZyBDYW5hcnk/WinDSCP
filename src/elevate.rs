use anyhow::{Context, Result, ensure};
use std::{
    env,
    ffi::OsStr,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
};
use windows_sys::Win32::{
    Foundation::WAIT_OBJECT_0,
    System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject},
    UI::Shell::{
        IsUserAnAdmin, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
        ShellExecuteExW,
    },
};
pub fn admin() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}

// Quote for the Windows argv parser. ShellExecuteEx receives an executable path,
// not a cmd.exe or PowerShell command line.
fn append(args: &mut Vec<u16>, arg: &OsStr) {
    args.extend([32, 34]);
    let mut slashes = 0;
    for c in arg.encode_wide() {
        if c == 92 {
            slashes += 1;
            continue;
        }
        let count = if c == 34 { 2 * slashes + 1 } else { slashes };
        args.extend(std::iter::repeat_n(92, count));
        slashes = 0;
        args.push(c);
    }
    args.extend(std::iter::repeat_n(92, slashes * 2));
    args.push(34);
}
pub fn run() -> Result<()> {
    let wide = |p: &OsStr| p.encode_wide().chain([0]).collect::<Vec<_>>();
    let program = wide(env::current_exe()?.as_os_str());
    let dir = wide(env::current_dir()?.as_os_str());
    let verb = wide(OsStr::new("runas"));
    let mut args: Vec<_> = "--elevated".encode_utf16().collect();
    for arg in env::args_os().skip(1) {
        append(&mut args, &arg);
    }
    args.push(0);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOASYNC | SEE_MASK_NOCLOSEPROCESS,
        lpVerb: verb.as_ptr(),
        lpFile: program.as_ptr(),
        lpDirectory: dir.as_ptr(),
        lpParameters: args.as_ptr(),
        nShow: 0,
        ..Default::default()
    };
    unsafe {
        if ShellExecuteExW(&mut info) == 0 {
            return Err(std::io::Error::last_os_error()).context("administrator consent required");
        }
        ensure!(!info.hProcess.is_null(), "missing elevated process handle");
        let child = OwnedHandle::from_raw_handle(info.hProcess);
        ensure!(
            WaitForSingleObject(child.as_raw_handle(), INFINITE) == WAIT_OBJECT_0,
            "wait for elevation failed"
        );
        let mut exit = 0;
        ensure!(
            GetExitCodeProcess(child.as_raw_handle(), &mut exit) != 0 && exit == 0,
            "elevated write failed ({exit}); retry from an administrator terminal for details"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn command_line_roundtrip() {
        use windows_sys::Win32::{Foundation::LocalFree, UI::Shell::CommandLineToArgvW};
        let sample = [
            "",
            "abc",
            r"C:\Some App\App.exe",
            r#"x\"y"#,
            r"end\\",
            "游戏 & Test!",
        ];
        let mut args: Vec<_> = "windscp".encode_utf16().collect();
        for arg in sample {
            append(&mut args, OsStr::new(arg));
        }
        args.push(0);
        unsafe {
            let mut n = 0;
            let v = CommandLineToArgvW(args.as_ptr(), &mut n);
            assert!(!v.is_null());
            assert_eq!(n as usize, sample.len() + 1);
            for (i, arg) in sample.iter().enumerate() {
                let expected: Vec<_> = arg.encode_utf16().chain([0]).collect();
                let actual = std::slice::from_raw_parts(*v.add(i + 1), expected.len());
                assert_eq!(actual, expected);
            }
            LocalFree(v.cast());
        }
    }
}
