//! 持久 RSA-2048 身份（与 anDrop/Python 的 ~/.config/hwpc-share/huawei-identity.pem 互通）

use hmac::{Hmac, Mac};
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::RsaPrivateKey;
use sha2::Sha256;
use std::fs;
use std::path::{Path, PathBuf};

type HmacSha256 = Hmac<Sha256>;

pub fn default_key_path() -> PathBuf {
    #[cfg(target_os = "android")]
    {
        // Android 应用私有目录可写；HOME 不可用，不能落到 /.config
        let base = std::env::var("HPC_SHARE_CONFIG")
            .unwrap_or_else(|_| "/data/user/0/dev.hwshare.app/files/hwpc-share".to_string());
        return Path::new(&base).join("huawei-identity.pem");
    }
    #[cfg(not(target_os = "android"))]
    {
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .unwrap_or_else(|_| ".".into());
        let base = std::env::var("HPC_SHARE_CONFIG")
            .unwrap_or_else(|_| format!("{home}/.config/hwpc-share"));
        Path::new(&base).join("huawei-identity.pem")
    }
}

pub fn load_or_create(path: &Path) -> Result<RsaPrivateKey, String> {
    if path.exists() {
        let pem = fs::read_to_string(path).map_err(|e| e.to_string())?;
        return RsaPrivateKey::from_pkcs8_pem(&pem).map_err(|e| e.to_string());
    }
    let mut rng = rand::thread_rng();
    let key = RsaPrivateKey::new(&mut rng, 2048).map_err(|e| e.to_string())?;
    let pem = key.to_pkcs8_pem(LineEnding::LF).map_err(|e| e.to_string())?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(path, pem.as_bytes()).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(key)
}

pub fn public_der(key: &RsaPrivateKey) -> Result<Vec<u8>, String> {
    let pubkey = key.to_public_key();
    Ok(pubkey.to_public_key_der().map_err(|e| e.to_string())?.as_bytes().to_vec())
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac key");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// 与 anDrop key_hash 一致：HMAC-SHA256(key=spki_der[..16], msg=spki_der)
pub fn key_hash(public_der: &[u8]) -> [u8; 32] {
    hmac_sha256(&public_der[..16], public_der)
}

pub fn protocol_v2_identity(public_der: &[u8]) -> String {
    hex::encode_upper(&key_hash(public_der)[..6])
}

pub fn meta_node_id(public_der: &[u8]) -> String {
    let mut msg = b"anDrop META_NODE_ID\0".to_vec();
    msg.extend_from_slice(public_der);
    hex::encode_upper(hmac_sha256(&public_der[..16], &msg))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn identity_matches_python_file_if_present() {
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .unwrap_or_else(|_| ".".into());
        let p = Path::new(&home).join(".config/hwpc-share/huawei-identity.pem");
        if !p.exists() { return; }
        let key = load_or_create(&p).unwrap();
        let der = public_der(&key).unwrap();
        // 这个文件由 Python 侧生成，Rust 读同一把钥匙派生的 12-hex 身份应一致
        let id = protocol_v2_identity(&der);
        assert_eq!(id, "D9150B9C5F80");
        assert_eq!(meta_node_id(&der).len(), 64);
    }
}
