use super::{decode_legacy_pin, read_legacy, store_path, try_load_path, Config, RootPin};
use crate::ResultType;
use std::{fs, io::ErrorKind, path::Path};

fn read_pin(file: &Path, primary: Option<&Config>) -> ResultType<RootPin> {
    try_load_path::<RootPin>(file.to_owned())?.for_import(primary)
}

fn migrate_pin(file: &Path, legacy_pin: &str, primary: Option<&Config>) -> ResultType<RootPin> {
    if file.try_exists()? {
        return read_pin(file, primary);
    }
    let pin = RootPin::from_pin(&decode_legacy_pin(legacy_pin)?)?.for_import(primary)?;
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
    if file.try_exists()? {
        return read_pin(file, primary);
    }
    let stored = read_legacy(legacy)?;
    let pin = migrate_pin(file, &stored.unlock_pin, primary)?;
    super::legacy::clear(legacy, stored)?;
    Ok(pin)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config2;
    use sodiumoxide::{base64, crypto::secretbox};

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
        let original = Config2 {
            unlock_pin: RootPin::from_pin("original-pin").unwrap().unlock_pin,
            ..Default::default()
        };
        store_path(legacy.clone(), original).unwrap();
        let pin = load_or_migrate(&file, &legacy, None).unwrap();
        assert!(pin.matches("original-pin").unwrap());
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
