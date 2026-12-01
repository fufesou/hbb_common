use super::{decode_legacy_pin, read_legacy, store_path, try_load_path, RootPin};
use crate::ResultType;
use std::{fs, io::ErrorKind, path::Path};

fn migrate_pin(file: &Path, legacy_pin: &str) -> ResultType<RootPin> {
    if file.try_exists()? {
        return try_load_path(file.to_owned());
    }
    let pin = RootPin::from_pin(&decode_legacy_pin(legacy_pin)?)?;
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
    use crate::config::Config2;
    use sodiumoxide::{base64, crypto::secretbox};

    #[test]
    fn pin_encrypted_with_a_replaced_key_stays_locked() {
        let encrypted = secretbox::seal(
            b"test-pin",
            &secretbox::Nonce([0; secretbox::NONCEBYTES]),
            &secretbox::gen_key(),
        );
        let pin = RootPin {
            unlock_pin: format!(
                "00{}",
                base64::encode(&encrypted, base64::Variant::Original)
            ),
        };
        assert!(pin.configured());
        assert!(pin.matches("test-pin").is_err());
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
        let imported = Config2 {
            rendezvous_server: "new.example".into(),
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
