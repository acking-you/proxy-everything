//! Preserve GNOME user overrides (including an inherited default) and KDE's
//! separate proxy values. Leave bypass lists, credentials and PAC URLs alone.
use std::ffi::{CStr, CString, c_char, c_void};
use std::process::Command;

use anyhow::{Context, Result, ensure};
use libloading::Library;
use serde::{Deserialize, Serialize};

const ROOT: &str = "org.gnome.system.proxy";
const ENDPOINTS: [&str; 3] = ["http", "https", "socks"];
const KDE_KEYS: [&str; 4] = ["httpProxy", "httpsProxy", "socksProxy", "ProxyType"];

#[derive(Deserialize, Serialize)]
pub(super) struct Snapshot {
    gnome: Vec<Option<String>>,
    kde: Option<[Option<String>; 4]>,
    #[serde(default)]
    kde6: bool,
}

fn run(tool: &str, args: &[&str]) -> Result<String> {
    let mut command = Command::new(tool);
    if std::env::var_os("APPIMAGE").is_some() {
        command.env_remove("LD_LIBRARY_PATH");
    }
    let out = command
        .args(args)
        .output()
        .with_context(|| format!("launch {tool}"))?;
    ensure!(out.status.success(), "{tool} failed ({})", out.status);
    Ok(String::from_utf8(out.stdout)?
        .trim_end_matches('\n')
        .to_owned())
}

fn gnome_keys() -> impl Iterator<Item = (String, &'static str)> {
    ENDPOINTS
        .into_iter()
        .flat_map(|protocol| ["host", "port"].map(|key| (format!("{ROOT}.{protocol}"), key)))
        .chain([(ROOT.to_owned(), "mode")])
}

// GSettings' CLI only returns the effective value. Its underlying GIO library
// distinguishes an explicit value from an inherited one. Load it on demand so
// headless clients can use the local listener without installing GNOME.
fn user_value(gio: &Library, schema: &str, key: &str) -> Result<Option<String>> {
    let schema = CString::new(schema)?;
    let key = CString::new(key)?;
    // Signatures from gio/gsettings.h and glib/gvariant.h. Resolve every
    // destructor before acquiring an object, and release each transfer-full result.
    unsafe {
        let new =
            gio.get::<unsafe extern "C" fn(*const c_char) -> *mut c_void>(b"g_settings_new\0")?;
        let get = gio.get::<unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void>(
            b"g_settings_get_user_value\0",
        )?;
        let print =
            gio.get::<unsafe extern "C" fn(*mut c_void, i32) -> *mut c_char>(b"g_variant_print\0")?;
        let unref = gio.get::<unsafe extern "C" fn(*mut c_void)>(b"g_object_unref\0")?;
        let drop_variant = gio.get::<unsafe extern "C" fn(*mut c_void)>(b"g_variant_unref\0")?;
        let free = gio.get::<unsafe extern "C" fn(*mut c_void)>(b"g_free\0")?;
        let settings = new(schema.as_ptr());
        let value = get(settings, key.as_ptr());
        unref(settings);
        if value.is_null() {
            return Ok(None);
        }
        let string = print(value, 1);
        let result = CStr::from_ptr(string).to_str().map(str::to_owned);
        free(string.cast());
        drop_variant(value);
        Ok(Some(result?))
    }
}
fn kde_tool(write: bool, kde6: bool) -> &'static str {
    match (write, kde6) {
        (true, true) => "kwriteconfig6",
        (true, false) => "kwriteconfig5",
        (false, true) => "kreadconfig6",
        (false, false) => "kreadconfig5",
    }
}
impl Snapshot {
    pub(super) fn capture() -> Result<Self> {
        let is_kde = std::env::var("XDG_CURRENT_DESKTOP")
            .unwrap_or_default()
            .split(':')
            .any(|d| d == "KDE");
        // Plasma can run without the optional GNOME schemas. Configure GTK
        // applications too when their settings backend is installed.
        let has_gnome = if is_kde {
            match run("gsettings", &["list-schemas"]) {
                Ok(schemas) => schemas.lines().any(|schema| schema == ROOT),
                Err(error)
                    if error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
                {
                    false
                }
                Err(error) => return Err(error),
            }
        } else {
            true
        };
        let mut gnome = Vec::new();
        if has_gnome {
            let gio = unsafe { Library::new("libgio-2.0.so.0") }?;
            for (schema, key) in gnome_keys() {
                ensure!(
                    run("gsettings", &["writable", &schema, key])? == "true",
                    "system proxy key is read-only"
                );
                gnome.push(user_value(&gio, &schema, key)?);
            }
        }
        let kde6 = std::env::var("KDE_SESSION_VERSION").as_deref() == Ok("6");
        let mut kde = None;
        if is_kde {
            let mut values = [const { None }; 4];
            for (slot, key) in values.iter_mut().zip(KDE_KEYS) {
                let read = |default| {
                    run(
                        kde_tool(false, kde6),
                        &[
                            "--file",
                            "kioslaverc",
                            "--group",
                            "Proxy Settings",
                            "--key",
                            key,
                            "--default",
                            default,
                        ],
                    )
                };
                let value = read("")?;
                if !value.is_empty() || read("missing")? != "missing" {
                    *slot = Some(value);
                }
            }
            kde = Some(values);
        }
        Ok(Self { gnome, kde, kde6 })
    }

    fn apply(&self, port: Option<u16>) -> Result<()> {
        ensure!(
            self.gnome.len() == gnome_keys().count()
                || (self.gnome.is_empty() && self.kde.is_some()),
            "invalid GNOME proxy snapshot"
        );
        for ((schema, key), old) in gnome_keys().zip(&self.gnome) {
            let value = match (port, key) {
                (Some(_), "mode") => Some("'manual'".into()),
                (Some(_), "host") => Some("'127.0.0.1'".into()),
                (Some(port), _) => Some(port.to_string()),
                (None, _) => old.clone(),
            };
            match value {
                Some(v) => run("gsettings", &["set", &schema, key, &v])?,
                None => run("gsettings", &["reset", &schema, key])?,
            };
        }
        if let Some(values) = &self.kde {
            for (key, old) in KDE_KEYS.into_iter().zip(values) {
                let value = match (port, key) {
                    (Some(_), "ProxyType") => Some("1".into()),
                    (Some(p), "socksProxy") => Some(format!("socks://127.0.0.1 {p}")),
                    (Some(p), _) => Some(format!("http://127.0.0.1 {p}")),
                    (None, _) => old.clone(),
                };
                let mut args = vec![
                    "--file",
                    "kioslaverc",
                    "--group",
                    "Proxy Settings",
                    "--key",
                    key,
                ];
                if let Some(ref v) = value {
                    args.extend(["--", v]);
                } else {
                    args.push("--delete");
                }
                run(kde_tool(true, self.kde6), &args)?;
            }
        }
        Ok(())
    }

    pub(super) fn enable(&self, port: u16) -> Result<()> {
        self.apply(Some(port))
    }

    pub(super) fn restore(&self) -> Result<()> {
        self.apply(None)
    }
}
