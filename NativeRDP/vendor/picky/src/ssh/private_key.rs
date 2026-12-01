use crate::key::{EcCurve, EdAlgorithm, KeyError, PrivateKey, PrivateKeyKind, PublicKey};
use crate::pem::{Pem, PemError, parse_pem};
use crate::ssh::decode::{SshComplexTypeDecode, SshReadExt};
use crate::ssh::encode::SshComplexTypeEncode;
use crate::ssh::public_key::{SshBasePublicKey, SshPublicKey, SshPublicKeyError};

use aes::cipher::block_padding::NoPadding;
use aes::cipher::{KeyIvInit, StreamCipher};
use byteorder::{BigEndian, ReadBytesExt};
use cbc::cipher::BlockModeDecrypt;
use rand::RngExt;
use std::io::{Cursor, Read};
use std::string;
use thiserror::Error;

pub type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;
pub type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
pub type Aes128Ctr = ctr::Ctr32BE<aes::Aes128>;
pub type Aes256Ctr = ctr::Ctr32BE<aes::Aes256>;

const SSH_PRIVATE_KEY_LABEL: &str = "OPENSSH PRIVATE KEY";
pub(crate) const AUTH_MAGIC: &str = "openssh-key-v1";

const AES128_CTR: &str = "aes128-ctr";
pub(crate) const AES256_CTR: &str = "aes256-ctr";

const AES128_CBC: &str = "aes128-cbc";
const AES256_CBC: &str = "aes256-cbc";

pub(crate) const BCRYPT: &str = "bcrypt";
pub(crate) const NONE: &str = "none";

#[derive(Debug, Error)]
pub enum SshPrivateKeyError {
    #[error(transparent)]
    FromUtf8Error(#[from] string::FromUtf8Error),
    #[error(transparent)]
    Base64DecodeError(#[from] base64::DecodeError),
    #[error(transparent)]
    IoError(#[from] std::io::Error),
    #[error("Unsupported key type: {0}")]
    UnsupportedKeyType(String),
    #[error("Unsupported cipher: {0}")]
    UnsupportedCipher(String),
    #[error("Unsupported kdf: {0}")]
    UnsupportedKdf(String),
    #[error("Invalid auth magic header")]
    InvalidAuthMagicHeader,
    #[error("Invalid keys amount. Expected 1 but got {0}")]
    InvalidKeysAmount(u32),
    #[error("Check numbers are not equal: {0} {1}. Wrong passphrase or key is corrupted")]
    InvalidCheckNumbers(u32, u32),
    #[error("Invalid public key: {0:?}")]
    InvalidPublicKey(#[from] SshPublicKeyError),
    #[error("Invalid key format")]
    InvalidKeyFormat,
    #[error("Can not decrypt private key: {0}")]
    DecryptionError(String),
    #[error("Can not hash the passphrase: {0:?}")]
    HashingError(#[from] bcrypt_pbkdf::Error),
    #[error("Passphrase required for encrypted private key")]
    MissingPassphrase,
    #[error(transparent)]
    KeyError(#[from] KeyError),
    #[error(transparent)]
    PemError(#[from] PemError),
    #[error("RSA prime is zero")]
    RsaPrimeIsZero,
    #[error("RSA second prime invert mod first prime failed")]
    RsaSecondPrimeInvertModFirstPrimeFailed,
}

#[derive(Debug, Eq, PartialEq, Clone, Default)]
pub struct KdfOption {
    pub salt: Vec<u8>,
    pub rounds: u32,
}

#[derive(Debug, Eq, PartialEq, Clone)]
pub struct Kdf {
    pub name: String,
    pub option: KdfOption,
}

impl Default for Kdf {
    fn default() -> Self {
        Self {
            name: NONE.to_owned(),
            option: Default::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshBasePrivateKey {
    Rsa(PrivateKey),
    Ec(PrivateKey),
    Ed(PrivateKey),
    /// U2F ecdsa SSH key. Note that this key does not contain the private key data, only handle
    /// is stored which could be used to sign data via hardware U2F key.
    SkEcdsaSha2NistP256 {
        public_key: PublicKey,
        application: String,
        flags: u8,
        handle: Vec<u8>,
    },
    /// U2F ed25519 SSH key. Note that this key does not contain the private key data, only handle
    /// is stored which could be used to sign data via hardware U2F key.
    SkEd25519 {
        public_key: PublicKey,
        application: String,
        flags: u8,
        handle: Vec<u8>,
    },
}

impl SshBasePrivateKey {
    pub fn base_public_key(&self) -> Result<SshBasePublicKey, SshPrivateKeyError> {
        let key = match self {
            SshBasePrivateKey::Rsa(rsa) => SshBasePublicKey::Rsa(rsa.to_public_key()?),
            SshBasePrivateKey::Ec(ec) => SshBasePublicKey::Ec(ec.to_public_key()?),
            SshBasePrivateKey::Ed(ed) => SshBasePublicKey::Ed(ed.to_public_key()?),
            SshBasePrivateKey::SkEcdsaSha2NistP256 {
                public_key,
                application,
                ..
            } => SshBasePublicKey::SkEcdsaSha2NistP256 {
                base_key: public_key.clone(),
                application: application.clone(),
            },
            SshBasePrivateKey::SkEd25519 {
                public_key,
                application,
                ..
            } => SshBasePublicKey::SkEd25519 {
                base_key: public_key.clone(),
                application: application.clone(),
            },
        };

        Ok(key)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshPrivateKey {
    pub cipher_name: String,
    pub kdf: Kdf,
    pub base_key: SshBasePrivateKey,
    pub public_key: SshPublicKey,
    pub check: u32,
    pub comment: String,
    pub passphrase: Option<String>,
}

impl SshPrivateKey {
    pub fn generate_rsa(
        bits: usize,
        passphrase: Option<String>,
        comment: Option<String>,
    ) -> Result<Self, SshPrivateKeyError> {
        SshPrivateKey::h_picky_private_key_to_ssh_private_key(PrivateKey::generate_rsa(bits)?, passphrase, comment)
    }

    pub fn generate_ec(
        curve: EcCurve,
        passphrase: Option<String>,
        comment: Option<String>,
    ) -> Result<Self, SshPrivateKeyError> {
        SshPrivateKey::h_picky_private_key_to_ssh_private_key(PrivateKey::generate_ec(curve)?, passphrase, comment)
    }

    pub fn generate_ed25519(passphrase: Option<String>, comment: Option<String>) -> Result<Self, SshPrivateKeyError> {
        SshPrivateKey::h_picky_private_key_to_ssh_private_key(
            PrivateKey::generate_ed(EdAlgorithm::Ed25519, true)?,
            passphrase,
            comment,
        )
    }

    pub fn from_pem(pem: &Pem, passphrase: Option<String>) -> Result<Self, SshPrivateKeyError> {
        SshPrivateKey::decode(&mut pem.data(), passphrase)
    }

    pub fn from_pem_str(pem: &str, passphrase: Option<String>) -> Result<Self, SshPrivateKeyError> {
        let pem = parse_pem(pem)?;
        SshPrivateKey::decode(&mut pem.data(), passphrase)
    }

    pub fn to_pem(&self) -> Result<Pem<'static>, SshPrivateKeyError> {
        let mut buffer = Vec::with_capacity(2048);
        self.encode(&mut buffer)?;
        Ok(Pem::new(SSH_PRIVATE_KEY_LABEL, buffer))
    }

    pub fn to_string(&self) -> Result<String, SshPrivateKeyError> {
        let mut buffer = Vec::with_capacity(2048);
        self.encode(&mut buffer)?;
        let mut result = Pem::new(SSH_PRIVATE_KEY_LABEL, buffer).to_string();
        // ssh private key must contain \x0A (\n) character at the end
        result.push('\x0A');
        Ok(result)
    }

    pub fn public_key(&self) -> &SshPublicKey {
        &self.public_key
    }

    pub fn base_key(&self) -> &SshBasePrivateKey {
        &self.base_key
    }

    pub fn inner_key(&self) -> Option<&PrivateKey> {
        match self.base_key() {
            SshBasePrivateKey::Rsa(key) => Some(key),
            SshBasePrivateKey::Ec(key) => Some(key),
            SshBasePrivateKey::Ed(key) => Some(key),
            SshBasePrivateKey::SkEcdsaSha2NistP256 { .. } | SshBasePrivateKey::SkEd25519 { .. } => None,
        }
    }

    pub(crate) fn h_picky_private_key_to_ssh_private_key(
        private_key: PrivateKey,
        passphrase: Option<String>,
        comment: Option<String>,
    ) -> Result<SshPrivateKey, SshPrivateKeyError> {
        let (kdf, cipher_name) = match &passphrase {
            Some(_) => {
                let mut salt: Vec<u8> = Vec::new();
                let rounds = 16;
                let mut rnd = rand::rng();
                for _ in 0..rounds {
                    salt.push(rnd.random::<u8>());
                }

                let kdf = Kdf {
                    name: BCRYPT.to_owned(),
                    option: KdfOption { salt, rounds },
                };

                (kdf, String::new())
            }
            None => (Kdf::default(), NONE.to_owned()),
        };

        let public_key = private_key.to_public_key()?;

        let (public, private) = match private_key.as_kind() {
            PrivateKeyKind::Rsa => {
                let private = SshBasePrivateKey::Rsa(private_key);
                let public = SshBasePublicKey::Rsa(public_key);
                (public, private)
            }
            PrivateKeyKind::Ec { .. } => {
                let private = SshBasePrivateKey::Ec(private_key);
                let public = SshBasePublicKey::Ec(public_key);
                (public, private)
            }
            PrivateKeyKind::Ed { .. } => {
                let private = SshBasePrivateKey::Ed(private_key);
                let public = SshBasePublicKey::Ed(public_key);
                (public, private)
            }
        };

        let public_key = SshPublicKey {
            inner_key: public,
            comment: String::new(),
        };

        Ok(SshPrivateKey {
            cipher_name,
            kdf,
            base_key: private,
            public_key,
            check: 0,
            comment: comment.unwrap_or_default(),
            passphrase,
        })
    }

    fn decode(mut stream: impl Read, passphrase: Option<String>) -> Result<Self, SshPrivateKeyError>
    where
        Self: Sized,
    {
        let mut auth_magic = [0; AUTH_MAGIC.len()];
        stream.read_exact(&mut auth_magic)?;
        if auth_magic != AUTH_MAGIC.as_bytes() {
            return Err(SshPrivateKeyError::InvalidAuthMagicHeader);
        }
        stream.read_u8()?; // skip 1 byte (null-byte)

        let cipher_name = stream.read_ssh_string()?;
        let kdf_name = stream.read_ssh_string()?;
        let kdf_option: KdfOption = SshComplexTypeDecode::decode(&mut stream)?;
        let keys_amount = stream.read_u32::<BigEndian>()?;

        if keys_amount != 1 {
            return Err(SshPrivateKeyError::InvalidKeysAmount(keys_amount));
        }

        // read public key
        let _ = stream.read_ssh_bytes()?;

        // read private key
        let private_key = stream.read_ssh_bytes()?;

        let data = decrypt(&cipher_name, &kdf_name, &kdf_option, passphrase.as_deref(), private_key)?;

        let mut cursor = Cursor::new(data);

        let check0 = cursor.read_u32::<BigEndian>()?;
        let check1 = cursor.read_u32::<BigEndian>()?;
        if check0 != check1 {
            return Err(SshPrivateKeyError::InvalidCheckNumbers(check0, check1));
        }

        let base_key: SshBasePrivateKey = SshComplexTypeDecode::decode(&mut cursor)?;
        let base_public_key = base_key.base_public_key()?;

        let comment = cursor.read_ssh_string()?.trim_end().to_owned();

        Ok(SshPrivateKey {
            base_key,
            public_key: SshPublicKey {
                inner_key: base_public_key,
                comment: String::new(),
            },
            passphrase,
            kdf: Kdf {
                name: kdf_name,
                option: kdf_option,
            },
            cipher_name,
            check: check0,
            comment,
        })
    }
}

impl TryFrom<PrivateKey> for SshPrivateKey {
    type Error = SshPrivateKeyError;

    fn try_from(private_key: PrivateKey) -> Result<Self, Self::Error> {
        SshPrivateKey::h_picky_private_key_to_ssh_private_key(private_key, None, None)
    }
}

pub(crate) fn decrypt(
    cipher_name: &str,
    kdf_name: &str,
    kdf_options: &KdfOption,
    passphrase: Option<&str>,
    mut data: Vec<u8>,
) -> Result<Vec<u8>, SshPrivateKeyError> {
    if kdf_name == NONE {
        Ok(data)
    } else {
        let n = match cipher_name {
            AES128_CBC | AES128_CTR => 32,
            AES256_CBC | AES256_CTR => 48,
            name => return Err(SshPrivateKeyError::UnsupportedCipher(name.to_owned())),
        };

        let mut key = [0; 48];
        match kdf_name {
            BCRYPT => {
                let salt = &kdf_options.salt;
                let rounds = kdf_options.rounds;
                let passphrase = passphrase.ok_or(SshPrivateKeyError::MissingPassphrase)?;

                bcrypt_pbkdf::bcrypt_pbkdf(passphrase, salt, rounds, &mut key[..n])?;
            }
            name => return Err(SshPrivateKeyError::UnsupportedKdf(name.to_owned())),
        };

        let (key, iv) = key.split_at(n - 16);

        let start_len = data.len();
        data.resize(data.len() + 32, 0u8);
        match cipher_name {
            AES128_CBC => {
                let cipher = Aes128CbcDec::new_from_slices(key, iv).unwrap();
                let n = cipher
                    .decrypt_padded_inout::<NoPadding>(data.as_mut_slice().into())
                    .map_err(|e| SshPrivateKeyError::DecryptionError(e.to_string()))?
                    .len();
                data.truncate(n);
                Ok(data)
            }
            AES256_CBC => {
                let cipher = Aes256CbcDec::new_from_slices(key, iv).unwrap();
                let n = cipher
                    .decrypt_padded_inout::<NoPadding>(data.as_mut_slice().into())
                    .map_err(|e| SshPrivateKeyError::DecryptionError(e.to_string()))?
                    .len();
                data.truncate(n);
                Ok(data)
            }
            AES128_CTR => {
                let mut cipher = Aes128Ctr::new_from_slices(key, iv).unwrap();
                cipher.apply_keystream(&mut data);
                data.truncate(start_len);
                Ok(data)
            }
            AES256_CTR => {
                let mut cipher = Aes256Ctr::new_from_slices(key, iv).unwrap();
                cipher.apply_keystream(&mut data);
                data.truncate(start_len);
                Ok(data)
            }
            name => Err(SshPrivateKeyError::UnsupportedCipher(name.to_owned())),
        }
    }
}
