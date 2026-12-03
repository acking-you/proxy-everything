//! Reads journals written before platform-specific snapshots.
use serde::{Deserialize, Serialize};
use sysproxy::Sysproxy;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(super) struct LegacyRestorePoint {
    enable: bool,
    host: String,
    port: u16,
    bypass: String,
    #[cfg(target_os = "macos")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    macos: Option<MacosProxyRestorePoint>,
}

#[cfg(target_os = "macos")]
#[derive(Debug, Clone, Deserialize, Serialize)]
struct MacosProxySetting {
    enable: bool,
    host: String,
    port: u16,
}

#[cfg(target_os = "macos")]
impl MacosProxySetting {
    fn proxy(&self) -> Sysproxy {
        Sysproxy {
            enable: self.enable,
            host: self.host.clone(),
            port: self.port,
            bypass: String::new(),
        }
    }
}

#[cfg(target_os = "macos")]
#[derive(Debug, Clone, Deserialize, Serialize)]
struct MacosProxyRestorePoint {
    service: String,
    http: MacosProxySetting,
    https: MacosProxySetting,
    socks: MacosProxySetting,
}

#[cfg(target_os = "macos")]
impl MacosProxyRestorePoint {
    fn apply(&self, bypass: &str) -> Result<(), sysproxy::Error> {
        // Each protocol has independent state. Restore the recorded service,
        // even if TUN changed the route or the primary interface meanwhile.
        let results = [
            self.http.proxy().set_http(&self.service),
            self.https.proxy().set_https(&self.service),
            self.socks.proxy().set_socks(&self.service),
            Sysproxy {
                bypass: bypass.to_owned(),
                ..Sysproxy::default()
            }
            .set_bypass(&self.service),
        ];
        results.into_iter().collect()
    }
}

impl LegacyRestorePoint {
    pub(super) fn apply(&self) -> Result<(), sysproxy::Error> {
        #[cfg(target_os = "macos")]
        if let Some(macos) = &self.macos {
            return macos.apply(&self.bypass);
        }
        Sysproxy {
            enable: self.enable,
            host: self.host.clone(),
            port: self.port,
            bypass: self.bypass.clone(),
        }
        .set_system_proxy()
    }
}
#[cfg(all(test, target_os = "macos"))]
mod system_proxy_restore_tests {
    use super::*;

    #[test]
    fn legacy_restore_point_remains_readable() {
        let point: LegacyRestorePoint = serde_json::from_str(
            r#"{"enable":false,"host":"127.0.0.1","port":1080,"bypass":"localhost"}"#,
        )
        .unwrap();
        assert!(point.macos.is_none());
        assert!(!point.enable);
    }

    #[test]
    fn persisted_restore_keeps_independent_protocols_and_service() {
        let encoded = r#"{"enable":true,"host":"127.0.0.1","port":8080,"bypass":"localhost","macos":{"service":"Wi-Fi","http":{"enable":true,"host":"127.0.0.1","port":8080},"https":{"enable":false,"host":"127.0.0.2","port":8443},"socks":{"enable":true,"host":"127.0.0.3","port":1080}}}"#;
        let point: LegacyRestorePoint = serde_json::from_str(encoded).unwrap();
        let saved = serde_json::to_string(&point).unwrap();
        let restored: LegacyRestorePoint = serde_json::from_str(&saved).unwrap();
        let macos = restored.macos.unwrap();
        assert_eq!(macos.service, "Wi-Fi");
        assert!(macos.http.proxy().enable);
        assert_eq!(macos.http.proxy().port, 8080);
        assert!(!macos.https.proxy().enable);
        assert_eq!(macos.https.proxy().host, "127.0.0.2");
        assert_eq!(macos.socks.proxy().port, 1080);
    }
}
