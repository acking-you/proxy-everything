use std::ffi::{CStr, CString, c_char};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

unsafe extern "C" {
    fn cipherrelay_capture_proxy(service: *const c_char, result: *mut *mut c_char) -> i32;
    fn cipherrelay_write_proxy(service: *const c_char, settings: *const c_char, port: u16) -> i32;
}

#[derive(Deserialize, Serialize)]
pub(super) struct Snapshot {
    service: String,
    values: serde_json::Map<String, serde_json::Value>,
}
impl Snapshot {
    pub(super) fn capture() -> Result<Self> {
        let name = CString::new(sysproxy::Sysproxy::network_service()?)?;
        let mut data = std::ptr::null_mut();
        // On success the bridge returns a NUL-terminated strdup allocation.
        let status = unsafe { cipherrelay_capture_proxy(name.as_ptr(), &mut data) };
        ensure!(
            status == 0 && !data.is_null(),
            "reading network service proxy settings failed ({status})"
        );
        let snapshot = unsafe { serde_json::from_slice(CStr::from_ptr(data).to_bytes()) };
        unsafe { libc::free(data.cast()) };
        Ok(snapshot?)
    }

    fn write(&self, port: u16) -> Result<()> {
        let service = CString::new(self.service.as_bytes())?;
        let settings = CString::new(serde_json::to_vec(&self.values)?)?;
        // Both strings remain valid for this synchronous preferences transaction.
        let status = unsafe { cipherrelay_write_proxy(service.as_ptr(), settings.as_ptr(), port) };
        ensure!(
            status == 0,
            "updating network service proxy settings failed ({status})"
        );
        Ok(())
    }

    pub(super) fn enable(&self, port: u16) -> Result<()> {
        self.write(port)
    }

    pub(super) fn restore(&self) -> Result<()> {
        self.write(0)
    }
}
