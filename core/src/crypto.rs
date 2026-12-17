//! 加密原语：AES-256-GCM (12/16 字节 nonce)、AES-128-GCM (DFile)、RSA-2048 OAEP
use aes_gcm::aead::consts::U16;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm, Nonce};
use anyhow::{anyhow, bail, Result};
use rand::RngCore;
use rsa::pkcs8::{DecodePublicKey, EncodePublicKey};
use rsa::traits::PublicKeyParts;
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};

pub type Aes256Gcm16 = AesGcm<aes_gcm::aes::Aes256, U16>;

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut v);
    v
}

pub fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    b
}

/// AES-256-GCM，12 字节 nonce
pub fn encrypt256_12(key: &[u8], nonce: &[u8; 12], plain: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let c = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow!("bad aes256 key"))?;
    c.encrypt(Nonce::from_slice(nonce), Payload { msg: plain, aad })
        .map_err(|_| anyhow!("aes256 encrypt failed"))
}

pub fn decrypt256_12(key: &[u8], nonce: &[u8], ct: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if nonce.len() != 12 { bail!("nonce must be 12 bytes"); }
    let c = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow!("bad aes256 key"))?;
    c.decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .map_err(|_| anyhow!("aes256 decrypt failed"))
}

/// AES-256-GCM，16 字节 nonce（iShare 控制通道用）
pub fn encrypt256_16(key: &[u8], nonce: &[u8; 16], plain: &[u8]) -> Result<Vec<u8>> {
    let c = Aes256Gcm16::new_from_slice(key).map_err(|_| anyhow!("bad aes256 key"))?;
    let n = aes_gcm::aead::generic_array::GenericArray::from_slice(nonce);
    c.encrypt(n, plain).map_err(|_| anyhow!("aes256-16 encrypt failed"))
}

pub fn decrypt256_16(key: &[u8], nonce: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    if nonce.len() != 16 { bail!("nonce must be 16 bytes"); }
    let c = Aes256Gcm16::new_from_slice(key).map_err(|_| anyhow!("bad aes256 key"))?;
    let n = aes_gcm::aead::generic_array::GenericArray::from_slice(nonce);
    c.decrypt(n, ct).map_err(|_| anyhow!("aes256-16 decrypt failed"))
}

/// AES-128-GCM（DFile 控制/数据帧），12 字节 nonce + AAD
pub fn encrypt128_12(key: &[u8], nonce: &[u8; 12], plain: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let k = if key.len() >= 16 { &key[..16] } else { key };
    let c = Aes128Gcm::new_from_slice(k).map_err(|_| anyhow!("bad aes128 key"))?;
    c.encrypt(Nonce::from_slice(nonce), Payload { msg: plain, aad })
        .map_err(|_| anyhow!("aes128 encrypt failed"))
}

pub fn decrypt128_12(key: &[u8], nonce: &[u8], ct: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if nonce.len() != 12 { bail!("nonce must be 12 bytes"); }
    let k = if key.len() >= 16 { &key[..16] } else { key };
    let c = Aes128Gcm::new_from_slice(k).map_err(|_| anyhow!("bad aes128 key"))?;
    c.decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .map_err(|_| anyhow!("aes128 decrypt failed"))
}

/// OAEP 填充：secure_version=1 时 MGF1-SHA1（摘要仍 SHA-256）；0 时 MGF1-SHA256
fn oaep(secure_version: bool) -> Oaep {
    if secure_version {
        Oaep::new_with_mgf_hash::<sha2::Sha256, sha1::Sha1>()
    } else {
        Oaep::new::<sha2::Sha256>()
    }
}

pub fn rsa_encrypt(pubkey: &RsaPublicKey, plain: &[u8], secure_version: bool) -> Result<Vec<u8>> {
    pubkey.encrypt(&mut rand::thread_rng(), oaep(secure_version), plain).map_err(|e| anyhow!("rsa encrypt: {e}"))
}

pub fn rsa_decrypt(privkey: &RsaPrivateKey, ct: &[u8], secure_version: bool) -> Result<Vec<u8>> {
    privkey.decrypt(oaep(secure_version), ct).map_err(|e| anyhow!("rsa decrypt: {e}"))
}

pub fn public_der_of(key: &RsaPrivateKey) -> Result<Vec<u8>> {
    Ok(key.to_public_key().to_public_key_der()?.as_bytes().to_vec())
}

pub fn parse_public_der(der: &[u8]) -> Result<RsaPublicKey> {
    let k = RsaPublicKey::from_public_key_der(der).map_err(|e| anyhow!("bad public key: {e}"))?;
    if k.size() != 256 { bail!("public key is not RSA-2048"); }
    Ok(k)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aes_roundtrip() {
        let key = random32();
        let n12 = [1u8; 12];
        let ct = encrypt256_12(&key, &n12, b"hello", b"A").unwrap();
        assert_eq!(decrypt256_12(&key, &n12, &ct, b"A").unwrap(), b"hello");
        let n16 = [2u8; 16];
        let ct = encrypt256_16(&key, &n16, b"hello16").unwrap();
        assert_eq!(decrypt256_16(&key, &n16, &ct).unwrap(), b"hello16");
        let ct = encrypt128_12(&key, &n12, b"dfile", &[b'A'; 64]).unwrap();
        assert_eq!(decrypt128_12(&key, &n12, &ct, &[b'A'; 64]).unwrap(), b"dfile");
    }
    #[test]
    fn rsa_oaep_roundtrip() {
        use rsa::RsaPrivateKey;
        let mut rng = rand::thread_rng();
        let key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let pubk = key.to_public_key();
        for sv in [false, true] {
            let ct = rsa_encrypt(&pubk, b"secret", sv).unwrap();
            assert_eq!(rsa_decrypt(&key, &ct, sv).unwrap(), b"secret");
        }
    }
}
