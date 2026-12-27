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
