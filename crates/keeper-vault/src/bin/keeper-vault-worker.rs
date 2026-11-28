//! Isolated per-vault KDBX worker subprocess (`keeper-vault-worker.exe`).
//!
//! Disables crash dumps / Windows Error Reporting before handling any secrets, watches
//! for parent process termination on Windows, and serves newline-delimited JSON frames
//! over stdin/stdout pipes.

fn harden_worker_process() {
    #[cfg(target_os = "linux")]
    {
        const PR_SET_DUMPABLE: i32 = 4;
        extern "C" {
            fn prctl(option: i32, arg2: usize, arg3: usize, arg4: usize, arg5: usize) -> i32;
        }
        let rc = unsafe { prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if rc != 0 {
            std::process::exit(1);
        }
    }

    #[cfg(windows)]
    {
        const SEM_FAILCRITICALERRORS: u32 = 1;
        const SEM_NOGPFAULTERRORBOX: u32 = 2;
        const SEM_NOOPENFILEERRORBOX: u32 = 0x8000;

        const WER_FAULT_REPORTING_FLAG_NOHEAP: u32 = 1;
        const WER_FAULT_REPORTING_NO_UI: u32 = 32;
        const WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH: u32 = 128;
        const WER_FAULT_REPORTING_DISABLE_SNAPSHOT_HANG: u32 = 256;

        #[link(name = "kernel32")]
        extern "system" {
            fn SetErrorMode(u_mode: u32) -> u32;
            fn WerSetFlags(dw_flags: u32) -> i32;
        }

        unsafe {
            SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
            let _ = WerSetFlags(
                WER_FAULT_REPORTING_FLAG_NOHEAP
                    | WER_FAULT_REPORTING_NO_UI
                    | WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH
                    | WER_FAULT_REPORTING_DISABLE_SNAPSHOT_HANG,
            );
        }
    }
}

fn spawn_parent_watchdog(parent_pid: u32) {
    #[cfg(windows)]
    {
        const SYNCHRONIZE: u32 = 0x0010_0000;
        const INFINITE: u32 = 0xFFFF_FFFF;

        #[link(name = "kernel32")]
        extern "system" {
            fn OpenProcess(
                dw_desired_access: u32,
                b_inherit_handle: i32,
                dw_process_id: u32,
            ) -> *mut core::ffi::c_void;
            fn WaitForSingleObject(h_handle: *mut core::ffi::c_void, dw_milliseconds: u32) -> u32;
            fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
        }

        let handle = unsafe { OpenProcess(SYNCHRONIZE, 0, parent_pid) };
        if handle.is_null() {
            std::process::exit(0);
        }
        let raw = handle as usize;
        std::thread::spawn(move || {
            let h = raw as *mut core::ffi::c_void;
            unsafe {
                WaitForSingleObject(h, INFINITE);
                CloseHandle(h);
            }
            std::process::exit(0);
        });
    }

    #[cfg(not(windows))]
    {
        let _ = parent_pid;
    }
}

fn parse_parent_pid() -> Option<u32> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--parent-pid" {
            if let Some(pid_str) = args.next() {
                if let Ok(pid) = pid_str.parse::<u32>() {
                    return Some(pid);
                }
            }
        }
    }
    None
}

fn main() {
    harden_worker_process();
    if let Some(parent_pid) = parse_parent_pid() {
        spawn_parent_watchdog(parent_pid);
    }
    if keeper_vault::worker::run_worker_stdio().is_err() {
        std::process::exit(1);
    }
}
