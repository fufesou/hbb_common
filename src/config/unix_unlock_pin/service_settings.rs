use super::{
    decrypt_str_or_original, load_or_migrate, store_path, try_load_path, PASSWORD_ENC_VERSION,
};
use crate::{anyhow::anyhow, ResultType};
use std::path::Path;

pub(super) fn install_config(
    file: &Path,
    legacy: &Path,
    read_settings: impl FnOnce() -> ResultType<String>,
) -> ResultType<()> {
    #[cfg(target_os = "linux")]
    let backed_up = super::linux::snapshot_dir(legacy)?.is_some();
    #[cfg(not(target_os = "linux"))]
    let backed_up = false;
    // A Linux service switch saves the original PIN before attempting the identity import.
    if !backed_up {
        load_or_migrate(file, legacy, None)?;
    }
    let settings = read_settings()?;
    if settings.is_empty() {
        return Ok(());
    }
    let mut settings: toml::Table =
        toml::from_str(&settings).map_err(|_| anyhow!("Invalid user configuration"))?;
    settings.remove("unlock_pin");
    let unreadable_proxy_password = settings
        .get("socks")
        .and_then(|socks| socks.get("password")?.as_str())
        .is_some_and(|password| {
            let (_, decoded, plain) = decrypt_str_or_original(password, PASSWORD_ENC_VERSION);
            !password.is_empty() && !decoded && !plain
        });
    if unreadable_proxy_password {
        let mut existing: toml::Table = try_load_path(legacy.to_owned())?;
        settings.remove("socks");
        if let Some(proxy) = existing.remove("socks") {
            settings.insert("socks".into(), proxy);
        }
        eprintln!(
            "Skipped incoming proxy settings because the service could not decrypt the password"
        );
    }
    store_path(legacy.to_path_buf(), toml::Value::Table(settings))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::unix_unlock_pin::read_legacy;
    use std::fs;

    #[test]
    fn daemon_import_preserves_the_working_proxy_when_the_incoming_password_cannot_be_decrypted() {
        use sodiumoxide::{base64, crypto::secretbox};

        let dir = std::env::temp_dir().join(format!("rd-service-proxy-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let authority = dir.join("root-pin.toml");
        let legacy = dir.join("root-config.toml");
        let import = |settings: &str| install_config(&authority, &legacy, || Ok(settings.into()));
        import("[socks]\nproxy='old.example:1080'\nusername='old-user'\npassword='old-pass'")
            .unwrap();
        let original = read_legacy(&legacy).unwrap().socks.unwrap();
        let sealed = secretbox::seal(
            b"incoming-pass",
            &secretbox::Nonce([0; secretbox::NONCEBYTES]),
            &secretbox::gen_key(),
        );
        let password = base64::encode(sealed, base64::Variant::Original);
        import(&format!(
            "serial=9\n[socks]\nproxy='new.example:1080'\nusername='new-user'\npassword='00{password}'"
        ))
        .unwrap();
        let saved = read_legacy(&legacy).unwrap();
        assert_eq!(saved.serial, 9);
        assert!(saved.socks == Some(original));
        fs::remove_dir_all(dir).unwrap();
    }
}
