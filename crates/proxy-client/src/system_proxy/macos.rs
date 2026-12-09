use std::ffi::{CStr, CString, c_char};
use std::process::{Command, Output};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

const SERVICE_NOT_FOUND: i32 = -1;

unsafe extern "C" {
    fn cipherrelay_capture_proxy(service: *const c_char, result: *mut *mut c_char) -> i32;
    fn cipherrelay_resolve_service_name(
        service_id_or_name: *const c_char,
        result: *mut *mut c_char,
    ) -> i32;
}

trait NetworksetupRunner {
    fn run(&mut self, args: &[&str]) -> anyhow::Result<()>;
}

struct SystemNetworksetup;

impl NetworksetupRunner for SystemNetworksetup {
    fn run(&mut self, args: &[&str]) -> anyhow::Result<()> {
        for arg in args {
            ensure!(
                !arg.chars().any(char::is_control),
                "networksetup argument contains control characters"
            );
        }
        let Output {
            status,
            stdout,
            stderr,
        } = Command::new("/usr/sbin/networksetup")
            .args(args)
            .env("LC_ALL", "C")
            .output()
            .context("failed to execute /usr/sbin/networksetup")?;
        if !status.success() {
            let detail = if stderr.is_empty() {
                String::from_utf8_lossy(&stdout)
            } else {
                String::from_utf8_lossy(&stderr)
            };
            bail!(
                "networksetup {} failed ({status}): {}",
                args.first().copied().unwrap_or(""),
                detail.trim()
            );
        }
        Ok(())
    }
}

enum ResolvedService {
    Active(String),
    Removed,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(super) struct Snapshot {
    service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    service_name: Option<String>,
    values: Map<String, Value>,
}

impl Snapshot {
    pub(super) fn capture() -> Result<Self> {
        let name = CString::new(sysproxy::Sysproxy::network_service()?)?;
        let mut data = std::ptr::null_mut();
        // Read-only SCPreferences snapshot; never acquires an AuthorizationRef.
        let status = unsafe { cipherrelay_capture_proxy(name.as_ptr(), &mut data) };
        ensure!(
            status == 0 && !data.is_null(),
            "reading network service proxy settings failed ({status})"
        );
        let snapshot = unsafe { serde_json::from_slice(CStr::from_ptr(data).to_bytes()) };
        unsafe { libc::free(data.cast()) };
        Ok(snapshot?)
    }

    pub(super) fn enable(&self, port: u16) -> Result<()> {
        ensure!(port > 0, "system proxy port must be non-zero");
        let service = match self.resolve_active_service()? {
            ResolvedService::Active(name) => name,
            ResolvedService::Removed => {
                bail!(
                    "network service `{}` is no longer active",
                    self.display_service()
                )
            }
        };
        let mut runner = SystemNetworksetup;
        apply_enable(&mut runner, &service, port)
    }

    pub(super) fn restore(&self) -> Result<()> {
        let service = match self.resolve_active_service()? {
            ResolvedService::Active(name) => name,
            ResolvedService::Removed => {
                // Hardware service (for example a USB Ethernet adapter) was
                // deleted or disabled in Network Settings while disconnected;
                // do not wedge journal recovery on a removed service.
                tracing::info!(
                    service = %self.display_service(),
                    "skipping system proxy restore for removed or disabled macOS network service"
                );
                return Ok(());
            }
        };
        let mut runner = SystemNetworksetup;
        apply_restore(&mut runner, &service, &self.values)
    }

    fn display_service(&self) -> &str {
        self.service_name.as_deref().unwrap_or(&self.service)
    }

    fn resolve_active_service(&self) -> Result<ResolvedService> {
        for candidate in [Some(self.service.as_str()), self.service_name.as_deref()]
            .into_iter()
            .flatten()
        {
            if candidate.trim().is_empty() {
                continue;
            }
            let query = CString::new(candidate)?;
            let mut resolved = std::ptr::null_mut();
            let status = unsafe { cipherrelay_resolve_service_name(query.as_ptr(), &mut resolved) };
            if status == 0 && !resolved.is_null() {
                let name = unsafe { CStr::from_ptr(resolved).to_string_lossy().into_owned() };
                unsafe { libc::free(resolved.cast()) };
                return Ok(ResolvedService::Active(name));
            }
            if !resolved.is_null() {
                unsafe { libc::free(resolved.cast()) };
            }
            if status != SERVICE_NOT_FOUND {
                bail!("resolving macOS network service `{candidate}` failed ({status})");
            }
        }
        Ok(ResolvedService::Removed)
    }
}

fn apply_enable<R: NetworksetupRunner>(runner: &mut R, service: &str, port: u16) -> Result<()> {
    let port_str = port.to_string();
    // `/usr/sbin/networksetup` carries Apple's `system.services.systemconfiguration.network`
    // entitlement, so setting proxy endpoints and switches never prompts an
    // interactive user for a password and never fails with `-60008`.
    // Bypass domains (`ExceptionsList`) and any saved PAC URL are intentionally
    // left untouched so concurrent user changes survive our lease.
    runner.run(&["-setwebproxy", service, "127.0.0.1", &port_str])?;
    runner.run(&["-setsecurewebproxy", service, "127.0.0.1", &port_str])?;
    runner.run(&["-setsocksfirewallproxy", service, "127.0.0.1", &port_str])?;
    runner.run(&["-setautoproxystate", service, "off"])?;
    runner.run(&["-setproxyautodiscovery", service, "off"])?;
    Ok(())
}

fn apply_restore<R: NetworksetupRunner>(
    runner: &mut R,
    service: &str,
    values: &Map<String, Value>,
) -> Result<()> {
    for (target, enable_key, host_key, port_key) in [
        ("webproxy", "HTTPEnable", "HTTPProxy", "HTTPPort"),
        ("securewebproxy", "HTTPSEnable", "HTTPSProxy", "HTTPSPort"),
        (
            "socksfirewallproxy",
            "SOCKSEnable",
            "SOCKSProxy",
            "SOCKSPort",
        ),
    ] {
        let enabled = json_bool(values, enable_key);
        let host = json_host(values, host_key);
        let port = json_port(values, port_key);
        let set_endpoint = format!("-set{target}");
        let set_state = format!("-set{target}state");

        if let (Some(host), Some(port)) = (host, port) {
            runner.run(&[&set_endpoint, service, host, &port.to_string()])?;
            if !enabled {
                runner.run(&[&set_state, service, "off"])?;
            }
        } else {
            // When no valid host/port was previously configured, turning the
            // protocol switch off restores the unproxied state without passing
            // an empty endpoint that `networksetup` would reject.
            runner.run(&[&set_state, service, "off"])?;
        }
    }

    let auto_config = if json_bool(values, "ProxyAutoConfigEnable") {
        "on"
    } else {
        "off"
    };
    runner.run(&["-setautoproxystate", service, auto_config])?;

    let auto_discovery = if json_bool(values, "ProxyAutoDiscoveryEnable") {
        "on"
    } else {
        "off"
    };
    runner.run(&["-setproxyautodiscovery", service, auto_discovery])?;
    Ok(())
}

fn json_bool(values: &Map<String, Value>, key: &str) -> bool {
    match values.get(key) {
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_i64().unwrap_or(0) != 0,
        _ => false,
    }
}

fn json_host<'a>(values: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    values
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|host| !host.is_empty() && !host.chars().any(char::is_control))
}

fn json_port(values: &Map<String, Value>, key: &str) -> Option<u16> {
    values
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|port| u16::try_from(port).ok())
        .filter(|&port| port > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct RecordingRunner {
        calls: Vec<Vec<String>>,
        fail_on: Option<String>,
    }

    impl NetworksetupRunner for RecordingRunner {
        fn run(&mut self, args: &[&str]) -> anyhow::Result<()> {
            if let Some(prefix) = &self.fail_on
                && args.first().copied() == Some(prefix.as_str())
            {
                bail!("simulated failure on {prefix}");
            }
            self.calls
                .push(args.iter().map(|s| (*s).to_owned()).collect());
            Ok(())
        }
    }

    #[test]
    fn enable_configures_manual_protocols_and_disables_pac_switches_without_touching_bypass() {
        let mut runner = RecordingRunner::default();
        apply_enable(&mut runner, "Wi-Fi", 10801).unwrap();
        assert_eq!(
            runner.calls,
            vec![
                vec!["-setwebproxy", "Wi-Fi", "127.0.0.1", "10801"],
                vec!["-setsecurewebproxy", "Wi-Fi", "127.0.0.1", "10801"],
                vec!["-setsocksfirewallproxy", "Wi-Fi", "127.0.0.1", "10801"],
                vec!["-setautoproxystate", "Wi-Fi", "off"],
                vec!["-setproxyautodiscovery", "Wi-Fi", "off"],
            ]
        );
    }

    #[test]
    fn restore_replays_uuid_only_v0_6_20_journal_and_preserves_independent_protocol_states() {
        let snapshot: Snapshot = serde_json::from_str(
            r#"{
                "service": "05D41905-4DD3-4D3F-9BD6-C4CD8A58BF30",
                "values": {
                    "HTTPEnable": 0,
                    "HTTPPort": 8080,
                    "HTTPProxy": "corp.example",
                    "HTTPSEnable": 1,
                    "HTTPSPort": 8443,
                    "HTTPSProxy": "secure.example",
                    "SOCKSEnable": 0,
                    "ProxyAutoConfigEnable": 1,
                    "ProxyAutoDiscoveryEnable": 0
                }
            }"#,
        )
        .unwrap();
        assert_eq!(snapshot.service_name, None);

        let mut runner = RecordingRunner::default();
        apply_restore(&mut runner, "Wi-Fi", &snapshot.values).unwrap();
        assert_eq!(
            runner.calls,
            vec![
                vec!["-setwebproxy", "Wi-Fi", "corp.example", "8080"],
                vec!["-setwebproxystate", "Wi-Fi", "off"],
                vec!["-setsecurewebproxy", "Wi-Fi", "secure.example", "8443"],
                vec!["-setsocksfirewallproxystate", "Wi-Fi", "off"],
                vec!["-setautoproxystate", "Wi-Fi", "on"],
                vec!["-setproxyautodiscovery", "Wi-Fi", "off"],
            ]
        );
    }

    #[test]
    fn restore_propagates_networksetup_errors_so_journal_is_retained() {
        let mut runner = RecordingRunner {
            calls: Vec::new(),
            fail_on: Some("-setsecurewebproxy".into()),
        };
        let values: Map<String, Value> = serde_json::from_str(
            r#"{"HTTPEnable": 0, "HTTPSEnable": 1, "HTTPSProxy": "127.0.0.1", "HTTPSPort": 10801}"#,
        )
        .unwrap();
        assert!(apply_restore(&mut runner, "Wi-Fi", &values).is_err());
    }

    #[test]
    fn capture_and_service_resolution_work_unprivileged_on_live_macos() {
        let Ok(primary) = sysproxy::Sysproxy::network_service() else {
            return;
        };
        let snapshot = Snapshot::capture().unwrap();
        assert_eq!(snapshot.service_name.as_deref(), Some(primary.as_str()));
        match snapshot.resolve_active_service().unwrap() {
            ResolvedService::Active(name) => assert_eq!(name, primary),
            ResolvedService::Removed => panic!("active primary service reported as removed"),
        }
        let missing = Snapshot {
            service: "00000000-0000-0000-0000-000000000000".into(),
            service_name: Some("Nonexistent-CipherRelay-Test-Service".into()),
            values: Map::new(),
        };
        assert!(matches!(
            missing.resolve_active_service().unwrap(),
            ResolvedService::Removed
        ));
    }
}
