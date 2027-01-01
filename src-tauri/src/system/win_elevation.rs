use std::time::Duration;

/// Check whether the current process is running with elevated (Administrator) privileges.
pub fn is_elevated() -> bool {
    #[cfg(target_os = "windows")]
    {
        static CACHED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *CACHED.get_or_init(win_impl::is_process_elevated)
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

/// Extract a positive PID following `--wait-pid` from an iterator of CLI arguments.
pub fn parse_wait_pid<I, S>(args: I) -> Option<u32>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        if arg.as_ref() == "--wait-pid" {
            let val = iter.next()?;
            return val.as_ref().trim().parse::<u32>().ok().filter(|&p| p > 0);
        }
    }
    None
}

/// Parse `--wait-pid <pid>` from the current process's command-line arguments.
pub fn parse_wait_pid_from_args() -> Option<u32> {
    parse_wait_pid(std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()))
}

/// Wait for a previous instance process to exit before continuing startup.
pub fn wait_for_process_exit(pid: u32, timeout: Duration) {
    #[cfg(target_os = "windows")]
    win_impl::wait_for_process_exit(pid, timeout);
    #[cfg(not(target_os = "windows"))]
    let _ = (pid, timeout);
}

/// Launch a new elevated (UAC `runas`) copy of the current executable, passing `--wait-pid`.
pub fn spawn_elevated_self(current_pid: u32) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        win_impl::spawn_elevated_self(current_pid)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = current_pid;
        Err("仅 Windows 平台支持以管理员身份重启。".into())
    }
}

#[cfg(target_os = "windows")]
mod win_impl {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::time::Duration;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Com::{
        CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
    };
    use windows::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, WaitForSingleObject,
        PROCESS_SYNCHRONIZE,
    };
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOASYNC, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    struct ComGuard(bool);

    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub(super) fn is_process_elevated() -> bool {
        unsafe {
            let mut token = HANDLE::default();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION::default();
            let mut return_len = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                Some((&mut elevation as *mut TOKEN_ELEVATION).cast::<c_void>()),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut return_len,
            )
            .is_ok();
            let _ = CloseHandle(token);
            ok && elevation.TokenIsElevated != 0
        }
    }

    pub(super) fn wait_for_process_exit(pid: u32, timeout: Duration) {
        if pid == 0 || pid == std::process::id() {
            return;
        }
        unsafe {
            let Ok(handle) = OpenProcess(PROCESS_SYNCHRONIZE, false, pid) else {
                // Previous process has already exited or cannot be opened.
                return;
            };
            let ms = timeout.as_millis().min(u32::MAX as u128) as u32;
            let _ = WaitForSingleObject(handle, ms);
            let _ = CloseHandle(handle);
        }
    }

    pub(super) fn spawn_elevated_self(current_pid: u32) -> Result<(), String> {
        let exe = std::env::current_exe().map_err(|e| format!("无法获取程序路径: {e}"))?;
        let verb_w = to_wide_null("runas");
        let file_w = to_wide_null(&exe.to_string_lossy());
        let params_w = to_wide_null(&format!("--wait-pid {current_pid}"));
        let dir_w = exe
            .parent()
            .map(|p| to_wide_null(&p.to_string_lossy()));

        let hr = unsafe {
            CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE)
        };
        let _com = ComGuard(hr.is_ok());

        let mut info = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOASYNC,
            lpVerb: PCWSTR(verb_w.as_ptr()),
            lpFile: PCWSTR(file_w.as_ptr()),
            lpParameters: PCWSTR(params_w.as_ptr()),
            lpDirectory: dir_w
                .as_ref()
                .map(|w| PCWSTR(w.as_ptr()))
                .unwrap_or_else(PCWSTR::null),
            nShow: SW_SHOWNORMAL.0,
            ..Default::default()
        };

        let result = unsafe { ShellExecuteExW(&mut info) };
        match result {
            Ok(()) => Ok(()),
            Err(e) if e.code() == ERROR_CANCELLED.to_hresult() => {
                Err("已取消管理员权限提升。".into())
            }
            Err(e) => Err(format!("请求管理员权限重启失败: {e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_wait_pid_handles_valid_and_invalid_inputs() {
        assert_eq!(parse_wait_pid(["--wait-pid", "1234"]), Some(1234));
        assert_eq!(
            parse_wait_pid(["--minimized", "--wait-pid", "42", "--extra"]),
            Some(42)
        );
        assert_eq!(parse_wait_pid(["--wait-pid", " 99 "]), Some(99));
        assert_eq!(parse_wait_pid(["--wait-pid"]), None);
        assert_eq!(parse_wait_pid(["--wait-pid", "0"]), None);
        assert_eq!(parse_wait_pid(["--wait-pid", "-5"]), None);
        assert_eq!(parse_wait_pid(["--wait-pid", "abc"]), None);
        assert_eq!(parse_wait_pid(["--other", "1234"]), None);
        assert_eq!(parse_wait_pid::<[&str; 0], &str>([]), None);
    }
}
