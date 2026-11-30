use super::{
    decrypt_str_or_original, encrypt_str_or_original, store_path, try_load_path, Config, Config2,
    CONFIG2, ENCRYPT_MAX_LEN, PASSWORD_ENC_VERSION,
};
use crate::{
    anyhow::{anyhow, ensure},
    password_security::decrypt_str_with_public_key,
    ResultType,
};
use serde_derive::{Deserialize, Serialize};
use std::{
    fs,
    io::ErrorKind,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

mod legacy;
#[cfg(any(target_os = "linux", test))]
mod linux;
#[cfg(target_os = "linux")]
use linux::load_or_migrate;

#[derive(Default, Deserialize, Serialize)]
pub struct RootPin {
    unlock_pin: String,
}

impl RootPin {
    pub fn configured(&self) -> bool {
        !self.unlock_pin.is_empty()
    }

    fn from_pin(pin: &str) -> ResultType<Self> {
        if pin.is_empty() {
            return Ok(Self::default());
        }
        let encrypted = encrypt_str_or_original(pin, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
        let (plain, decoded, _) = decrypt_str_or_original(&encrypted, PASSWORD_ENC_VERSION);
        ensure!(
            decoded && plain == pin,
            "Could not encode the root unlock PIN"
        );
        Ok(Self {
            unlock_pin: encrypted,
        })
    }

    pub fn matches(&self, candidate: &str) -> ResultType<bool> {
        if !self.configured() {
            return Ok(false);
        }
        let (pin, decoded, _) = decrypt_str_or_original(&self.unlock_pin, PASSWORD_ENC_VERSION);
        ensure!(decoded, "Could not decode the root unlock PIN");
        Ok(sodiumoxide::utils::memcmp(
            pin.as_bytes(),
            candidate.as_bytes(),
        ))
    }

    pub fn load() -> ResultType<Self> {
        Self::load_for_config_import(None)
    }

    pub fn load_for_config_import(primary: Option<&Config>) -> ResultType<Self> {
        let (file, legacy) = root_paths()?;
        let mut current = CONFIG2.write().unwrap();
        let pin = load_or_migrate(&file, &legacy, primary)?;
        current.unlock_pin.clear();
        Ok(pin)
    }

    fn check_replacement_key(&self, current: &[u8], incoming: &[u8]) -> ResultType<()> {
        ensure!(
            current == incoming || decrypt_str_with_public_key(&self.unlock_pin, current).is_none(),
            "The root unlock PIN uses the current device key. Retry when the machine ID is available. If the error persists, set the PIN again before importing."
        );
        Ok(())
    }

    fn for_import(self, primary: Option<&Config>) -> ResultType<Self> {
        if let Some(primary) = primary.filter(|_| self.configured()) {
            if let Some((_, current)) = Config::get_existing_key_pair() {
                self.check_replacement_key(&current, &primary.key_pair.1)?;
            }
        }
        Ok(self)
    }

    pub fn set(pin: &str) -> ResultType<()> {
        let (file, _legacy) = root_paths()?;
        store_path(file, Self::from_pin(pin)?)?;
        #[cfg(target_os = "linux")]
        linux::discard_snapshot(&_legacy);
        Ok(())
    }
}

fn root_paths() -> ResultType<(PathBuf, PathBuf)> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "The root service must own the unlock PIN"
    );
    let legacy = Config2::file();
    let dir = legacy
        .parent()
        .ok_or_else(|| anyhow!("Missing root config directory"))?;
    ensure!(dir.is_absolute(), "Missing absolute root config directory");
    // The system service may be started with HOME or XDG_CONFIG_HOME from its caller.
    // Refuse a user-controlled directory before creating or reading either PIN file.
    for ancestor in dir.ancestors() {
        match fs::metadata(ancestor) {
            Ok(meta) => ensure!(
                meta.uid() == 0 && meta.mode() & 0o022 == 0 && meta.is_dir(),
                "Unsafe root configuration directory: {}",
                ancestor.display()
            ),
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        }
    }
    let file = Config::file_("_unlock_pin");
    for path in [&file, &legacy] {
        match fs::symlink_metadata(path) {
            Ok(meta) => ensure!(
                meta.is_file() && meta.uid() == 0 && meta.mode() & 0o022 == 0,
                "Unsafe root PIN configuration file: {}",
                path.display()
            ),
            Err(err) if err.kind() == ErrorKind::NotFound => (),
            Err(err) => return Err(err.into()),
        }
    }
    Ok((file, legacy))
}

fn read_legacy(path: &Path) -> ResultType<Config2> {
    try_load_path(path.to_path_buf())
}

fn decode_legacy_pin(stored: &str) -> ResultType<String> {
    let (pin, decoded, legacy_plain) = decrypt_str_or_original(stored, PASSWORD_ENC_VERSION);
    ensure!(
        stored.is_empty() || decoded || legacy_plain,
        "Could not migrate the legacy root unlock PIN"
    );
    Ok(pin)
}

#[cfg(not(target_os = "linux"))]
fn load_or_migrate(file: &Path, legacy: &Path, primary: Option<&Config>) -> ResultType<RootPin> {
    if file.try_exists()? {
        return try_load_path::<RootPin>(file.to_owned())?.for_import(primary);
    }
    let stored = read_legacy(legacy)?;
    let value = RootPin::from_pin(&decode_legacy_pin(&stored.unlock_pin)?)?.for_import(primary)?;
    // An empty authority file also marks migration complete after removal or a fresh install.
    store_path(file.to_path_buf(), &value)?;
    legacy::clear(legacy, stored)?;
    Ok(value)
}

pub fn discard_user_copy() -> ResultType<()> {
    ensure!(
        unsafe { libc::geteuid() } != 0,
        "Cannot discard the root PIN as a user copy"
    );
    let mut current = CONFIG2.write().unwrap();
    let path = Config2::file();
    legacy::clear(&path, read_legacy(&path)?)?;
    current.unlock_pin.clear();
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn install_daemon_config(read_settings: impl FnOnce() -> ResultType<String>) -> ResultType<()> {
    let (file, legacy) = root_paths()?;
    install_config(&file, &legacy, read_settings)
}

#[cfg(any(target_os = "macos", test))]
fn install_config(
    file: &Path,
    legacy: &Path,
    read_settings: impl FnOnce() -> ResultType<String>,
) -> ResultType<()> {
    load_or_migrate(file, legacy, None)?;
    let settings = read_settings()?;
    if settings.is_empty() {
        return Ok(());
    }
    let mut settings: toml::Table =
        toml::from_str(&settings).map_err(|_| anyhow!("Invalid user configuration"))?;
    settings.remove("unlock_pin");
    store_path(legacy.to_path_buf(), toml::Value::Table(settings))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clearing_a_legacy_pin_preserves_a_newer_device_revocation() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("rd-pin-cleanup-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("Config2.toml");
        let old = Config2 {
            unlock_pin: "old-pin".into(),
            trusted_devices_v2: Some("device-grant".into()),
            ..Default::default()
        };
        store_path(path.clone(), &old).unwrap();
        let snapshot = read_legacy(&path).unwrap();
        let updated = Config2 {
            trusted_devices_v2: None,
            options: [("unlock_pin".into(), "option-value".into())].into(),
            ..old
        };
        store_path(path.clone(), &updated).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        let permissions = fs::metadata(&path).unwrap().permissions();
        legacy::clear(&path, snapshot).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().permissions(), permissions);
        assert_eq!(read_legacy(&path).unwrap(), updated.without_unlock_pin());
        assert!(!fs::read_to_string(&path).unwrap().contains("old-pin"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn daemon_install_keeps_the_root_pin_and_imports_user_settings() {
        let dir = std::env::temp_dir().join(format!("rd-pin-install-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let authority = dir.join("root-pin.toml");
        let legacy = dir.join("root-config.toml");
        let import = |settings: &str| install_config(&authority, &legacy, || Ok(settings.into()));
        import("unlock_pin = 'user-pin'\nserial = 7\n[options]\nserver = 'custom'\n").unwrap();
        assert!(!load_or_migrate(&authority, &legacy, None)
            .unwrap()
            .configured());
        let imported = read_legacy(&legacy).unwrap();
        assert!(imported.unlock_pin.is_empty());
        assert_eq!(imported.serial, 7);
        assert_eq!(imported.options["server"], "custom");

        fs::remove_file(&authority).unwrap();
        fs::write(&legacy, "unlock_pin = 'old-root'\n").unwrap();
        import("serial = 8\n").unwrap();
        assert!(load_or_migrate(&authority, &legacy, None)
            .unwrap()
            .matches("old-root")
            .unwrap());
        import("").unwrap();
        assert!(import("[").is_err());
        assert!(install_config(&authority, &legacy, || Err(anyhow!("read failed"))).is_err());
        assert_eq!(read_legacy(&legacy).unwrap().serial, 8);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn only_the_root_profile_supplies_the_initial_pin() {
        let dir = std::env::temp_dir().join(format!("rd-root-pin-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let authority = dir.join("root-pin.toml");
        let legacy = dir.join("root-config.toml");
        let user = dir.join("user-config.toml");
        let fixture = Config2 {
            unlock_pin: "user-only".into(),
            ..Default::default()
        };
        store_path(user, fixture).unwrap();
        assert!(load_or_migrate(&authority, &legacy, None)
            .unwrap()
            .unlock_pin
            .is_empty());
        std::fs::remove_file(&authority).unwrap();
        store_path(
            legacy.clone(),
            Config2 {
                unlock_pin: "old-root".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(load_or_migrate(&authority, &legacy, None)
            .unwrap()
            .matches("old-root")
            .unwrap());
        assert!(read_legacy(&legacy).unwrap().unlock_pin.is_empty());
        let mut stale = read_legacy(&legacy).unwrap();
        stale.unlock_pin = "stale".into();
        store_path(legacy.clone(), stale).unwrap();
        assert!(load_or_migrate(&authority, &legacy, None)
            .unwrap()
            .matches("old-root")
            .unwrap());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
