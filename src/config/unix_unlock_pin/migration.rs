use super::{
    decrypt_str_or_original, read_legacy, store_path, try_load_path, RootPin, PASSWORD_ENC_VERSION,
};
use crate::ResultType;
use std::{fs, io::ErrorKind, path::Path};

fn migrate_pin(file: &Path, legacy_pin: &str) -> ResultType<RootPin> {
    if file.try_exists()? {
        return try_load_path(file.to_owned());
    }
    let (value, decoded, legacy_plain) = decrypt_str_or_original(legacy_pin, PASSWORD_ENC_VERSION);
    let pin = if decoded || legacy_plain {
        RootPin::from_pin(&value)?
    } else {
        // Keep an unreadable PIN locked while allowing ordinary settings imports.
        RootPin { unlock_pin: value }
    };
    let temp = file.with_extension(uuid::Uuid::new_v4().to_string());
    store_path(temp.clone(), &pin)?;
    // Publish the complete file only if an administrator has not set a PIN in the meantime.
    let published = fs::hard_link(&temp, file);
    fs::remove_file(temp)?;
    match published {
        Ok(()) => Ok(pin),
        Err(err) if err.kind() == ErrorKind::AlreadyExists => try_load_path(file.to_owned()),
        Err(err) => Err(err.into()),
    }
}

pub(super) fn load_or_migrate(file: &Path, legacy: &Path) -> ResultType<RootPin> {
    if file.try_exists()? {
        return try_load_path(file.to_owned());
    }
    let stored = read_legacy(legacy)?;
    let pin = migrate_pin(file, &stored.unlock_pin)?;
    super::legacy::clear(legacy, stored)?;
    Ok(pin)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{unix_unlock_pin::install_config, Config2};
    use sodiumoxide::{base64, crypto::secretbox};

    #[test]
    fn settings_import_keeps_an_unreadable_legacy_pin_locked() -> ResultType<()> {
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        fs::create_dir(&dir)?;
        let file = dir.join("root-pin.toml");
        let legacy = dir.join("settings.toml");
        let encrypted = secretbox::seal(
            b"test-pin",
            &secretbox::Nonce([0; secretbox::NONCEBYTES]),
            &secretbox::gen_key(),
        );
        let stored = format!(
            "00{}",
            base64::encode(&encrypted, base64::Variant::Original)
        );
        fs::write(&legacy, format!("unlock_pin = '{stored}'"))?;

        install_config(&file, &legacy, || Ok("serial = 7".into()))?;
        assert_eq!(read_legacy(&legacy)?.serial, 7);
        let pin = load_or_migrate(&file, &legacy)?;
        assert_eq!(pin.unlock_pin, stored);
        assert!(pin.configured());
        assert!(pin.matches("test-pin").is_err());
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn migration_preserves_the_original_pin_and_a_later_admin_import() {
        let dir = std::env::temp_dir().join(format!("rd-unix-pin-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let file = dir.join("Client_unlock_pin.toml");
        let legacy = dir.join("Client2.toml");
        let original = Config2 {
            unlock_pin: RootPin::from_pin("original-pin").unwrap().unlock_pin,
            ..Default::default()
        };
        store_path(legacy.clone(), original).unwrap();
        let pin = load_or_migrate(&file, &legacy).unwrap();
        assert!(pin.matches("original-pin").unwrap());
        assert!(read_legacy(&legacy).unwrap().unlock_pin.is_empty());
        let imported = Config2 {
            rendezvous_server: "new.example".into(),
            unlock_pin: "stale-pin".into(),
            ..Default::default()
        };
        store_path(legacy.clone(), &imported).unwrap();
        assert!(load_or_migrate(&file, &legacy)
            .unwrap()
            .matches("original-pin")
            .unwrap());
        assert_eq!(read_legacy(&legacy).unwrap(), imported);
        fs::remove_dir_all(dir).unwrap();
    }
}
