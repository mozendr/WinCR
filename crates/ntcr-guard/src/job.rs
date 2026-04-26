use anyhow::{Context, Result};
use std::ffi::c_void;
use std::mem::size_of_val;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE, STILL_ACTIVE};
use windows::Win32::System::JobObjects::{
    CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};

pub struct SupervisedProcess {
    pub pid: u32,
    pub process_handle: HANDLE,
    pub job_handle: HANDLE,
}

impl SupervisedProcess {
    fn apply_job_limits(job: HANDLE, active_limit: Option<u32>) -> Result<()> {
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        let mut flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if let Some(limit) = active_limit {
            flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            info.BasicLimitInformation.ActiveProcessLimit = limit;
        }
        info.BasicLimitInformation.LimitFlags = flags;
        unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const c_void,
                size_of_val(&info) as u32,
            )
        }
        .context("SetInformationJobObject")
    }

    pub fn create_job(allow_child_processes: bool) -> Result<HANDLE> {
        let job = unsafe { CreateJobObjectW(None, PCWSTR::null()) }.context("CreateJobObjectW")?;
        let limit = if allow_child_processes { None } else { Some(1) };
        if let Err(e) = Self::apply_job_limits(job, limit) {
            unsafe {
                let _ = CloseHandle(job);
            }
            return Err(e);
        }
        Ok(job)
    }

    pub fn enter_va_clone_window(&self, allow_child_processes: bool) -> Result<VaCloneJobGuard> {
        if !allow_child_processes {
            Self::apply_job_limits(self.job_handle, None)?;
        }
        Ok(VaCloneJobGuard {
            job_handle: self.job_handle,
            restore_single_process_limit: !allow_child_processes,
        })
    }

    pub fn from_assigned(pid: u32, process_handle: HANDLE, job_handle: HANDLE) -> Self {
        Self {
            pid,
            process_handle,
            job_handle,
        }
    }

    pub fn try_exit_code(&self) -> Option<u32> {
        let mut code = 0u32;
        if unsafe { GetExitCodeProcess(self.process_handle, &mut code) }.is_ok() {
            if code == STILL_ACTIVE.0 as u32 {
                None
            } else {
                Some(code)
            }
        } else {
            Some(1)
        }
    }

    pub fn terminate_tree(&self) {
        unsafe {
            let _ = TerminateJobObject(self.job_handle, 137);
            let _ = WaitForSingleObject(self.process_handle, 5_000);
        }
    }
}

impl Drop for SupervisedProcess {
    fn drop(&mut self) {
        unsafe {
            if !self.process_handle.is_invalid() && !self.process_handle.0.is_null() {
                let _ = CloseHandle(self.process_handle);
            }
            if !self.job_handle.is_invalid() && !self.job_handle.0.is_null() {
                let _ = CloseHandle(self.job_handle);
            }
        }
    }
}

pub struct VaCloneJobGuard {
    job_handle: HANDLE,
    restore_single_process_limit: bool,
}

impl VaCloneJobGuard {
    pub fn close_checked(&mut self) -> Result<()> {
        if self.restore_single_process_limit {
            self.restore_single_process_limit = false;
            SupervisedProcess::apply_job_limits(self.job_handle, Some(1))?;
        }
        Ok(())
    }
}

impl Drop for VaCloneJobGuard {
    fn drop(&mut self) {
        if self.restore_single_process_limit {
            let _ = SupervisedProcess::apply_job_limits(self.job_handle, Some(1));
        }
    }
}
