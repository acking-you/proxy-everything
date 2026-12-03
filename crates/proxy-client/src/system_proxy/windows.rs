//! WinINet stores the LAN connection's manual endpoints as one string, which
//! can contain distinct hostnames per scheme. Query its user-selected flags
//! (including autodiscovery) and leave the bypass list and PAC URL untouched.
use std::{io, ptr};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::GlobalFree;
use windows_sys::Win32::Networking::WinInet::*;

#[derive(Deserialize, Serialize)]
pub(super) struct Snapshot {
    flags: u32,
    server: Option<Vec<u16>>,
}
fn list(options: &mut [INTERNET_PER_CONN_OPTIONW]) -> INTERNET_PER_CONN_OPTION_LISTW {
    INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        dwOptionCount: options.len() as u32,
        pOptions: options.as_mut_ptr(),
        ..Default::default()
    }
}
impl Snapshot {
    pub(super) fn capture() -> Result<Self> {
        let mut options =
            [INTERNET_PER_CONN_FLAGS_UI, INTERNET_PER_CONN_PROXY_SERVER].map(|option| {
                INTERNET_PER_CONN_OPTIONW {
                    dwOption: option,
                    ..Default::default()
                }
            });
        let mut list = list(&mut options);
        let mut size = list.dwSize;
        // WinINet allocates each returned string with GlobalAlloc.
        unsafe {
            if InternetQueryOptionW(
                ptr::null(),
                INTERNET_OPTION_PER_CONNECTION_OPTION,
                (&raw mut list).cast(),
                &mut size,
            ) == 0
            {
                return Err(io::Error::last_os_error().into());
            }
            let value = options[1].Value.pszValue;
            let server = if value.is_null() {
                None
            } else {
                let words = windows::core::PWSTR(value).as_wide().to_owned();
                GlobalFree(value.cast());
                Some(words)
            };
            Ok(Self {
                flags: options[0].Value.dwValue,
                server,
            })
        }
    }

    fn write(flags: u32, server: Option<&[u16]>) -> Result<()> {
        let mut server = server.map(|s| s.iter().copied().chain([0]).collect::<Vec<_>>());
        let mut options = [
            INTERNET_PER_CONN_OPTIONW {
                dwOption: INTERNET_PER_CONN_FLAGS,
                Value: INTERNET_PER_CONN_OPTIONW_0 { dwValue: flags },
            },
            INTERNET_PER_CONN_OPTIONW {
                dwOption: INTERNET_PER_CONN_PROXY_SERVER,
                Value: INTERNET_PER_CONN_OPTIONW_0 {
                    pszValue: server.as_mut().map_or(ptr::null_mut(), Vec::as_mut_ptr),
                },
            },
        ];
        let list = list(&mut options);
        // All option/string buffers live through these synchronous calls.
        for (option, data, size) in [
            (
                INTERNET_OPTION_PER_CONNECTION_OPTION,
                (&raw const list).cast(),
                list.dwSize,
            ),
            (INTERNET_OPTION_PROXY_SETTINGS_CHANGED, ptr::null(), 0),
            (INTERNET_OPTION_REFRESH, ptr::null(), 0),
        ] {
            if unsafe { InternetSetOptionW(ptr::null(), option, data, size) } == 0 {
                return Err(io::Error::last_os_error().into());
            }
        }
        Ok(())
    }

    pub(super) fn enable(&self, port: u16) -> Result<()> {
        Self::write(
            PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY,
            Some(
                &format!("127.0.0.1:{port}")
                    .encode_utf16()
                    .collect::<Vec<_>>(),
            ),
        )
    }

    pub(super) fn restore(&self) -> Result<()> {
        Self::write(self.flags, self.server.as_deref())
    }
}
