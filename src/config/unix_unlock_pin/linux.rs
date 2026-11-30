use super::{decode_legacy_pin, read_legacy, store_path, try_load_path, Config, RootPin};
use crate::{
    anyhow::ensure, config::CONFIG_STORE_LOG_INTERVAL,
    password_security::decrypt_str_with_public_key, ResultType,
};
use std::{
    fs,
    io::ErrorKind,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub(super) fn snapshot_dir(legacy: &Path) -> ResultType<Option<PathBuf>> {
    let dir = legacy.with_extension("toml.pin-migration");
    let meta = match dir.symlink_metadata() {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    ensure!(
        meta.is_dir() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0,
        "Unsafe PIN migration directory: {}",
        dir.display()
    );
    Ok(Some(dir))
}

fn saved_file(dir: &Path, name: &str) -> ResultType<PathBuf> {
    let path = dir.join(name);
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.is_file() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o022 == 0,
        "Unsafe PIN migration file: {}",
        path.display()
    );
    Ok(path)
}

fn migration_pin(legacy: &Path, live_pin: &str) -> ResultType<String> {
    // The switch publishes its snapshot before touching the live file read by the caller.
    let Some(dir) = snapshot_dir(legacy)? else {
        return decode_legacy_pin(live_pin);
    };
    let saved = read_legacy(&saved_file(&dir, "settings.toml")?)?.unlock_pin;
    decode_legacy_pin(&saved).or_else(|error| {
        let identity: Config = try_load_path(saved_file(&dir, "identity.toml")?)?;
        decrypt_str_with_public_key(&saved, &identity.key_pair.1).ok_or(error)
    })
}

fn read_pin(file: &Path, primary: Option<&Config>) -> ResultType<RootPin> {
    try_load_path::<RootPin>(file.to_owned())?.for_import(primary)
}

fn migrate_pin(
    file: &Path,
    pin: ResultType<String>,
    primary: Option<&Config>,
) -> ResultType<RootPin> {
    // A root import or PIN reset may have completed and removed the snapshot during the read.
    if file.try_exists()? {
        return read_pin(file, primary);
    }
    let pin = RootPin::from_pin(&pin?)?.for_import(primary)?;
    let temp = file.with_extension(uuid::Uuid::new_v4().to_string());
    store_path(temp.clone(), &pin)?;
    // Publish the complete file only if an administrator has not set a PIN in the meantime.
    let published = fs::hard_link(&temp, file);
    fs::remove_file(temp)?;
    match published {
        Ok(()) => Ok(pin),
        Err(err) if err.kind() == ErrorKind::AlreadyExists => read_pin(file, primary),
        Err(err) => Err(err.into()),
    }
}

pub(super) fn load_or_migrate(
    file: &Path,
    legacy: &Path,
    primary: Option<&Config>,
) -> ResultType<RootPin> {
    let pin = if file.try_exists()? {
        read_pin(file, primary)?
    } else {
        let stored = read_legacy(legacy)?;
        let pin = migrate_pin(file, migration_pin(legacy, &stored.unlock_pin), primary)?;
        super::legacy::clear(legacy, stored)?;
        pin
    };
    discard_snapshot(legacy);
    Ok(pin)
}

fn remove_snapshot(legacy: &Path) -> ResultType<()> {
    let Some(dir) = snapshot_dir(legacy)? else {
        return Ok(());
    };
    for result in [
        fs::remove_file(dir.join("identity.toml")),
        fs::remove_file(dir.join("settings.toml")),
        fs::remove_dir(&dir),
    ] {
        if let Err(err) = result {
            if err.kind() != ErrorKind::NotFound {
                return Err(err.into());
            }
        }
    }
    Ok(())
}

pub(super) fn discard_snapshot(legacy: &Path) {
    if let Err(err) = remove_snapshot(legacy) {
        crate::throttled_log!(
            CONFIG_STORE_LOG_INTERVAL,
            warn,
            "Could not remove the PIN migration snapshot: {err}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config2;
    use sodiumoxide::{base64, crypto::secretbox};
    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn config_import_must_keep_the_key_that_opens_the_pin() {
        let old = secretbox::gen_key();
        let new = secretbox::gen_key();
        let encrypted = secretbox::seal(
            b"test-pin",
            &secretbox::Nonce([0; secretbox::NONCEBYTES]),
            &old,
        );
        let pin = RootPin {
            unlock_pin: format!(
                "00{}",
                base64::encode(&encrypted, base64::Variant::Original)
            ),
        };
        assert!(pin.check_replacement_key(&old.0, &new.0).is_err());
        assert!(pin.check_replacement_key(&old.0, &old.0).is_ok());
        assert!(pin.check_replacement_key(&new.0, &old.0).is_ok());
    }

    #[test]
    fn migration_preserves_the_original_pin_and_a_later_admin_import() {
        let dir = std::env::temp_dir().join(format!("rd-linux-pin-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let file = dir.join("Client_unlock_pin.toml");
        let legacy = dir.join("Client2.toml");
        let snapshot = legacy.with_extension("toml.pin-migration");
        fs::DirBuilder::new().mode(0o700).create(&snapshot).unwrap();
        let key = secretbox::gen_key();
        let sealed = secretbox::seal(
            b"original-pin",
            &secretbox::Nonce([0; secretbox::NONCEBYTES]),
            &key,
        );
        let identity = Config {
            key_pair: (vec![1; 64], key.0.to_vec()),
            ..Default::default()
        };
        store_path(snapshot.join("identity.toml"), identity).unwrap();
        let old = Config2 {
            unlock_pin: format!("00{}", base64::encode(&sealed, base64::Variant::Original)),
            ..Default::default()
        };
        store_path(snapshot.join("settings.toml"), old).unwrap();
        let user = Config2 {
            unlock_pin: "user-pin".into(),
            options: [("stop-service".into(), "Y".into())].into(),
            ..Default::default()
        };
        store_path(legacy.clone(), user).unwrap();
        let pin = load_or_migrate(&file, &legacy, None).unwrap();
        assert!(pin.matches("original-pin").unwrap());
        assert!(!pin.matches("user-pin").unwrap());
        assert!(!snapshot.exists());
        let imported = Config2 {
            rendezvous_server: "new.example".into(),
            ..Default::default()
        };
        store_path(legacy.clone(), &imported).unwrap();
        assert!(load_or_migrate(&file, &legacy, None)
            .unwrap()
            .matches("original-pin")
            .unwrap());
        assert_eq!(read_legacy(&legacy).unwrap(), imported);
        fs::remove_dir_all(dir).unwrap();
    }
}
