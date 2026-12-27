#[cfg(unix)]
use std::ffi::CString;
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::os::unix::io::FromRawFd;
#[cfg(unix)]
use std::path::Path;

#[cfg(unix)]
pub struct UnixPty {
    pub master_read: File,
    pub master_write: File,
    pub child_pid: i32,
}

#[cfg(unix)]
pub fn spawn_unix_pty(
    shell: &str,
    command: &str,
    cwd: &Path,
    cols: u16,
    rows: u16,
    extra_env: &[(String, String)],
) -> Result<UnixPty, String> {
    unsafe {
        let master = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        if master < 0 {
            return Err("posix_openpt failed".into());
        }
        if libc::grantpt(master) != 0 || libc::unlockpt(master) != 0 {
            libc::close(master);
            return Err("grantpt/unlockpt failed".into());
        }
        let slave_ptr = libc::ptsname(master);
        if slave_ptr.is_null() {
            libc::close(master);
            return Err("ptsname failed".into());
        }
        let slave_name = std::ffi::CStr::from_ptr(slave_ptr).to_owned();

        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let _ = libc::ioctl(master, libc::TIOCSWINSZ, &ws);

        let c_shell = CString::new(shell).map_err(|e| e.to_string())?;
        let c_flag = CString::new("-c").unwrap();
        let c_cmd = CString::new(command).map_err(|e| e.to_string())?;
        let c_cwd = CString::new(cwd.to_string_lossy().as_ref()).map_err(|e| e.to_string())?;

        let env_pairs: Vec<(CString, CString)> = extra_env
            .iter()
            .filter_map(|(k, v)| Some((CString::new(k.as_str()).ok()?, CString::new(v.as_str()).ok()?)))
            .collect();

        let pid = libc::fork();
        if pid < 0 {
            libc::close(master);
            return Err("fork failed".into());
        }
        if pid == 0 {
            libc::setsid();
            let slave = libc::open(slave_name.as_ptr(), libc::O_RDWR);
            if slave < 0 {
                libc::_exit(126);
            }
            let _ = libc::ioctl(slave, libc::TIOCSCTTY as _, 0);
            let _ = libc::ioctl(slave, libc::TIOCSWINSZ, &ws);
            libc::dup2(slave, 0);
            libc::dup2(slave, 1);
            libc::dup2(slave, 2);
            if slave > 2 {
                libc::close(slave);
            }
            libc::close(master);
            let _ = libc::chdir(c_cwd.as_ptr());
            let term_k = CString::new("TERM").unwrap();
            let term_v = CString::new("xterm-256color").unwrap();
            libc::setenv(term_k.as_ptr(), term_v.as_ptr(), 1);
            for (k, v) in &env_pairs {
                libc::setenv(k.as_ptr(), v.as_ptr(), 1);
            }
            let argv = [c_shell.as_ptr(), c_flag.as_ptr(), c_cmd.as_ptr(), std::ptr::null()];
            libc::execvp(c_shell.as_ptr(), argv.as_ptr());
            libc::_exit(127);
        }

        let dup_fd = libc::dup(master);
        if dup_fd < 0 {
            libc::close(master);
            return Err("dup master fd failed".into());
        }
        Ok(UnixPty {
            master_read: File::from_raw_fd(master),
            master_write: File::from_raw_fd(dup_fd),
            child_pid: pid,
        })
    }
}

#[cfg(windows)]
pub struct WinConPty {
    pub master_read: std::fs::File,
    pub master_write: std::fs::File,
    pub child_pid: u32,
    pub hpc: windows_sys::Win32::System::Console::HPCON,
    pub process_handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
unsafe impl Send for WinConPty {}

#[cfg(windows)]
pub fn spawn_windows_conpty(
    shell: &str,
    command: &str,
    cwd: &std::path::Path,
    cols: u16,
    rows: u16,
) -> Result<WinConPty, String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawFd;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Console::{CreatePseudoConsole, COORD, HPCON};
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, DeleteProcThreadAttributeList, InitializeProcThreadAttributeList,
        UpdateProcThreadAttribute, EXTENDED_STARTUPINFO_PRESENT, PROCESS_INFORMATION,
        PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, STARTUPINFOEXW,
    };

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    unsafe {
        let mut in_read: HANDLE = INVALID_HANDLE_VALUE;
        let mut in_write: HANDLE = INVALID_HANDLE_VALUE;
        let mut out_read: HANDLE = INVALID_HANDLE_VALUE;
        let mut out_write: HANDLE = INVALID_HANDLE_VALUE;

        if CreatePipe(&mut in_read, &mut in_write, null(), 0) == 0
            || CreatePipe(&mut out_read, &mut out_write, null(), 0) == 0
        {
            return Err("CreatePipe failed for ConPTY".into());
        }

        let mut hpc: HPCON = 0;
        let size = COORD { X: cols as i16, Y: rows as i16 };
        let hr = CreatePseudoConsole(size, in_read, out_write, 0, &mut hpc);
        CloseHandle(in_read);
        CloseHandle(out_write);
        if hr != 0 {
            CloseHandle(in_write);
            CloseHandle(out_read);
            return Err(format!("CreatePseudoConsole failed: HRESULT 0x{:08x}", hr));
        }

        let mut attr_size: usize = 0;
        InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut attr_size);
        let mut attr_buf = vec![0u8; attr_size];
        let attr_list = attr_buf.as_mut_ptr() as *mut _;
        if InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) == 0 {
            return Err("InitializeProcThreadAttributeList failed".into());
        }
        if UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
            hpc as *const std::ffi::c_void,
            std::mem::size_of::<HPCON>(),
            null_mut(),
            null_mut(),
        ) == 0
        {
            DeleteProcThreadAttributeList(attr_list);
            return Err("UpdateProcThreadAttribute failed".into());
        }

        let mut si: STARTUPINFOEXW = std::mem::zeroed();
        si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        si.lpAttributeList = attr_list;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();

        let full_cmd = format!("{} /C {}", shell, command);
        let mut cmd_w = to_wide(&full_cmd);
        let cwd_w = to_wide(&cwd.to_string_lossy());

        let ok = CreateProcessW(
            null(),
            cmd_w.as_mut_ptr(),
            null(),
            null(),
            0,
            EXTENDED_STARTUPINFO_PRESENT,
            null(),
            cwd_w.as_ptr(),
            &si.StartupInfo,
            &mut pi,
        );
        DeleteProcThreadAttributeList(attr_list);
        if ok == 0 {
            CloseHandle(in_write);
            CloseHandle(out_read);
            return Err("CreateProcessW under ConPTY failed".into());
        }
        CloseHandle(pi.hThread);

        use std::os::windows::io::FromRawHandle;
        Ok(WinConPty {
            master_read: std::fs::File::from_raw_handle(out_read as *mut _),
            master_write: std::fs::File::from_raw_handle(in_write as *mut _),
            child_pid: pi.dwProcessId,
            hpc,
            process_handle: pi.hProcess,
        })
    }
}
