use super::{legacy, load_or_migrate, read_legacy};
use crate::{anyhow::ensure, ResultType};
use std::{fs, io::ErrorKind, os::unix::fs::MetadataExt, path::Path};

#[cfg(target_os = "linux")]
pub fn prepare_linux_service_config() -> ResultType<()> {
    use super::{root_paths, Config2, CONFIG2};

    let (file, legacy) = root_paths()?;
    if file.try_exists()? && !legacy.with_extension("toml.pending").try_exists()? {
        return Ok(());
    }
    let mut current = CONFIG2.write().unwrap();
    apply_service_settings(&file, &legacy)?;
    // Startup may already have read stop-service and the other options.
    *current = Config2::load().without_unlock_pin();
    Ok(())
}

fn apply_service_settings(file: &Path, legacy_path: &Path) -> ResultType<()> {
    load_or_migrate(file, legacy_path)?;
    let pending = legacy_path.with_extension("toml.pending");
    let meta = match pending.symlink_metadata() {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    };
    ensure!(
        meta.is_file() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o022 == 0,
        "Unsafe pending service settings: {}",
        pending.display()
    );
    read_legacy(&pending)?;
    match fs::rename(&pending, legacy_path) {
        Ok(()) => {}
        // The switch can also install the settings once the PIN file exists.
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    legacy::clear(legacy_path, read_legacy(legacy_path)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{store_path, unix_unlock_pin::RootPin, Config2};

    #[test]
    fn first_start_preserves_the_root_pin_and_applies_the_requested_settings() {
        let dir = std::env::temp_dir().join(format!("rd-linux-pin-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let file = dir.join("Client_unlock_pin.toml");
        let legacy = dir.join("Client2.toml");
        let pending = legacy.with_extension("toml.pending");
        let old = Config2 {
            unlock_pin: RootPin::from_pin("old-root-pin").unwrap().unlock_pin,
            options: [("stop-service".into(), "Y".into())].into(),
            ..Default::default()
        };
        store_path(legacy.clone(), &old).unwrap();
        let incoming = Config2 {
            unlock_pin: "user-pin".into(),
            serial: 9,
            ..Default::default()
        };
        store_path(pending.clone(), incoming).unwrap();

        assert!(apply_service_settings(&legacy.join("pin"), &legacy).is_err());
        assert_eq!(read_legacy(&legacy).unwrap(), old);
        assert!(pending.is_file());
        apply_service_settings(&file, &legacy).unwrap();

        assert!(load_or_migrate(&file, &legacy)
            .unwrap()
            .matches("old-root-pin")
            .unwrap());
        let settings = read_legacy(&legacy).unwrap();
        assert_eq!(settings.serial, 9);
        assert!(!settings.options.contains_key("stop-service"));
        assert!(settings.unlock_pin.is_empty());
        assert!(!pending.exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
