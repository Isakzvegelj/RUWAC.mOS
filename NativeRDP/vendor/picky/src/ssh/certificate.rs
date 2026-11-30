use crate::hash::HashAlgorithm;
use crate::key::KeyError;
use crate::key::ec::EcdsaPublicKey;
use crate::key::ed::EdPublicKey;
use crate::signature::{SignatureAlgorithm, SignatureError};
use crate::ssh::EcCurveSshExt as _;
use crate::ssh::decode::SshComplexTypeDecode;
use crate::ssh::encode::{SshComplexTypeEncode, SshWriteExt};
use crate::ssh::private_key::{SshBasePrivateKey, SshPrivateKey, SshPrivateKeyError};
use crate::ssh::public_key::{SshBasePublicKey, SshPublicKey, SshPublicKeyError};

use byteorder::{BigEndian, WriteBytesExt};
use rand::RngExt;
use rsa::PublicKey as RsaPublicKey;
use rsa::traits::PublicKeyParts as _;
use serde::Deserialize;
use std::cell::RefCell;
use std::convert::TryFrom;
use std::io;
use std::ops::DerefMut;
use std::str::FromStr;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SshCertificateError {
    #[error("Can not process the certificate: {0:?}")]
    CertificateProcessingError(#[from] std::io::Error),
    #[error("Unsupported certificate type: {0}")]
    UnsupportedCertificateType(String),
    #[error(transparent)]
    SshCriticalOptionError(#[from] SshCriticalOptionError),
    #[error(transparent)]
    SshExtensionError(#[from] SshExtensionError),
    #[error("invalid UTF-8")]
    InvalidUtf8,
    #[error("Invalid base64 string: {0:?}")]
    Base64DecodeError(#[from] base64::DecodeError),
    #[error(transparent)]
    InvalidCertificateType(#[from] SshCertTypeError),
    #[error("Invalid certificate key type: {0}")]
    InvalidCertificateKeyType(String),
    #[error("Certificate had invalid public key: {0:?}")]
    InvalidPublicKey(#[from] SshPublicKeyError),
    #[error(transparent)]
    RsaError(#[from] rsa::errors::Error),
    #[error(transparent)]
    KeyError(#[from] KeyError),
    #[error(transparent)]
    SshSignatureError(#[from] SshSignatureError),
}

impl From<core::str::Utf8Error> for SshCertificateError {
    fn from(_: core::str::Utf8Error) -> Self {
        Self::InvalidUtf8
    }
}

impl From<std::string::FromUtf8Error> for SshCertificateError {
    fn from(_: std::string::FromUtf8Error) -> Self {
        Self::InvalidUtf8
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Deserialize)]
pub enum SshCertType {
    Client,
    Host,
}

#[derive(Error, Debug)]
pub enum SshCertTypeError {
    #[error("Invalid certificate type. Expected 1(Client) or 2(Host) but got: {0}")]
    InvalidCertificateType(u32),
    #[error(transparent)]
    IoError(#[from] io::Error),
}

impl TryFrom<u32> for SshCertType {
    type Error = SshCertTypeError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(SshCertType::Client),
            2 => Ok(SshCertType::Host),
            x => Err(SshCertTypeError::InvalidCertificateType(x)),
        }
    }
}

impl From<SshCertType> for u32 {
    fn from(val: SshCertType) -> u32 {
        match val {
            SshCertType::Client => 1,
            SshCertType::Host => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum SshCertKeyType {
    SshRsaV01,
    SshDssV01,
    RsaSha2_256V01,
    RsaSha2_512v01,
    EcdsaSha2Nistp256V01,
    EcdsaSha2Nistp384V01,
    EcdsaSha2Nistp521V01,
    SshEd25519V01,
    SkSshSha2Nistp256V01,
    SkSshEd25519V01,
}

impl SshCertKeyType {
    pub fn as_str(&self) -> &str {
        match self {
            SshCertKeyType::SshRsaV01 => "ssh-rsa-cert-v01@openssh.com",
            SshCertKeyType::SshDssV01 => "ssh-dss-cert-v01@openssh.com",
            SshCertKeyType::RsaSha2_256V01 => "rsa-sha2-256-cert-v01@openssh.com",
            SshCertKeyType::RsaSha2_512v01 => "rsa-sha2-512-cert-v01@openssh.com",
            SshCertKeyType::EcdsaSha2Nistp256V01 => "ecdsa-sha2-nistp256-cert-v01@openssh.com",
            SshCertKeyType::EcdsaSha2Nistp384V01 => "ecdsa-sha2-nistp384-cert-v01@openssh.com",
            SshCertKeyType::EcdsaSha2Nistp521V01 => "ecdsa-sha2-nistp521-cert-v01@openssh.com",
            SshCertKeyType::SshEd25519V01 => "ssh-ed25519-cert-v01@openssh.com",
            SshCertKeyType::SkSshSha2Nistp256V01 => "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
            SshCertKeyType::SkSshEd25519V01 => "sk-ssh-ed25519-cert-v01@openssh.com",
        }
    }
}

impl TryFrom<String> for SshCertKeyType {
    type Error = SshCertificateError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "ssh-rsa-cert-v01@openssh.com" => Ok(SshCertKeyType::SshRsaV01),
            "ssh-dss-cert-v01@openssh.com" => Ok(SshCertKeyType::SshDssV01),
            "rsa-sha2-256-cert-v01@openssh.com" => Ok(SshCertKeyType::RsaSha2_256V01),
            "rsa-sha2-512-cert-v01@openssh.com" => Ok(SshCertKeyType::RsaSha2_512v01),
            "ecdsa-sha2-nistp256-cert-v01@openssh.com" => Ok(SshCertKeyType::EcdsaSha2Nistp256V01),
            "ecdsa-sha2-nistp384-cert-v01@openssh.com" => Ok(SshCertKeyType::EcdsaSha2Nistp384V01),
            "ecdsa-sha2-nistp521-cert-v01@openssh.com" => Ok(SshCertKeyType::EcdsaSha2Nistp521V01),
            "ssh-ed25519-cert-v01@openssh.com" => Ok(SshCertKeyType::SshEd25519V01),
            "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com" => Ok(SshCertKeyType::SkSshSha2Nistp256V01),
            "sk-ssh-ed25519-cert-v01@openssh.com" => Ok(SshCertKeyType::SkSshEd25519V01),
            _ => Err(SshCertificateError::InvalidCertificateKeyType(value)),
        }
    }
}

#[derive(Error, Debug)]
pub enum SshCriticalOptionError {
    #[error("Unsupported critical option type: {0}")]
    UnsupportedCriticalOptionType(String),
    #[error(transparent)]
    IoError(#[from] io::Error),
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub enum SshCriticalOptionType {
    ForceCommand,
    SourceAddress,
    VerifyRequired,
}

impl SshCriticalOptionType {
    pub fn as_str(&self) -> &str {
        match self {
            SshCriticalOptionType::ForceCommand => "force-command",
            SshCriticalOptionType::SourceAddress => "source-address",
            SshCriticalOptionType::VerifyRequired => "verify-required",
        }
    }
}

impl TryFrom<String> for SshCriticalOptionType {
    type Error = SshCriticalOptionError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "force-command" => Ok(SshCriticalOptionType::ForceCommand),
            "source-address" => Ok(SshCriticalOptionType::SourceAddress),
            "verify-required" => Ok(SshCriticalOptionType::VerifyRequired),
            _ => Err(SshCriticalOptionError::UnsupportedCriticalOptionType(value)),
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct SshCriticalOption {
    pub option_type: SshCriticalOptionType,
    pub data: String,
}

#[derive(Error, Debug)]
pub enum SshExtensionError {
    #[error("Unsupported extension type: {0}")]
    UnsupportedExtensionType(String),
    #[error(transparent)]
    IoError(#[from] io::Error),
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum SshExtensionType {
    NoTouchRequired,
    PermitX11Forwarding,
    PermitAgentForwarding,
    PermitPortForwarding,
    PermitPty,
    PermitUserPc,
}

impl SshExtensionType {
    pub fn as_str(&self) -> &str {
        match self {
            SshExtensionType::NoTouchRequired => "no-touch-required",
            SshExtensionType::PermitUserPc => "permit-user-rc",
            SshExtensionType::PermitPty => "permit-pty",
            SshExtensionType::PermitAgentForwarding => "permit-agent-forwarding",
            SshExtensionType::PermitPortForwarding => "permit-port-forwarding",
            SshExtensionType::PermitX11Forwarding => "permit-X11-forwarding",
        }
    }
}

impl TryFrom<String> for SshExtensionType {
    type Error = SshExtensionError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "no-touch-required" => Ok(SshExtensionType::NoTouchRequired),
            "permit-X11-forwarding" => Ok(SshExtensionType::PermitX11Forwarding),
            "permit-agent-forwarding" => Ok(SshExtensionType::PermitAgentForwarding),
            "permit-port-forwarding" => Ok(SshExtensionType::PermitPortForwarding),
            "permit-pty" => Ok(SshExtensionType::PermitPty),
            "permit-user-rc" => Ok(SshExtensionType::PermitUserPc),
            _ => Err(SshExtensionError::UnsupportedExtensionType(value)),
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct SshExtension {
    pub extension_type: SshExtensionType,
    pub data: String,
}

impl SshExtension {
    pub fn new(extension_type: SshExtensionType, data: String) -> Self {
        Self { extension_type, data }
    }
}

#[derive(Error, Debug)]
pub enum SshSignatureError {
    #[error("unsupported signature format {0}")]
    UnsupportedSignatureFormat(String),
    #[error(transparent)]
    IoError(#[from] io::Error),
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum SshSignatureFormat {
    SshRsa,
    RsaSha256,
    RsaSha512,
    EcdsaSha2Nistp256,
    EcdsaSha2Nistp384,
    EcdsaSha2Nistp521,
    SshEd25519,
    SkEcdsaSha2NistP256,
    SkEd25519,
}

impl SshSignatureFormat {
    pub fn new<T: AsRef<str>>(format: T) -> Result<SshSignatureFormat, SshSignatureError> {
        match format.as_ref() {
            "ssh-rsa" => Ok(SshSignatureFormat::SshRsa),
            "rsa-sha2-256" => Ok(SshSignatureFormat::RsaSha256),
            "rsa-sha2-512" => Ok(SshSignatureFormat::RsaSha512),
            "ecdsa-sha2-nistp256" => Ok(SshSignatureFormat::EcdsaSha2Nistp256),
            "ecdsa-sha2-nistp384" => Ok(SshSignatureFormat::EcdsaSha2Nistp384),
            "ecdsa-sha2-nistp521" => Ok(SshSignatureFormat::EcdsaSha2Nistp521),
            "ssh-ed25519" => Ok(SshSignatureFormat::SshEd25519),
            "sk-ecdsa-sha2-nistp256@openssh.com" => Ok(SshSignatureFormat::SkEcdsaSha2NistP256),
            "sk-ssh-ed25519@openssh.com" => Ok(SshSignatureFormat::SkEd25519),
            _ => Err(SshSignatureError::UnsupportedSignatureFormat(
                format.as_ref().to_owned(),
            )),
        }
    }

    pub fn as_str(&self) -> &str {
        match &self {
            SshSignatureFormat::SshRsa => "ssh-rsa",
            SshSignatureFormat::RsaSha256 => "rsa-sha2-256",
            SshSignatureFormat::RsaSha512 => "rsa-sha2-512",
            SshSignatureFormat::EcdsaSha2Nistp256 => "ecdsa-sha2-nistp256",
            SshSignatureFormat::EcdsaSha2Nistp384 => "ecdsa-sha2-nistp384",
            SshSignatureFormat::EcdsaSha2Nistp521 => "ecdsa-sha2-nistp521",
            SshSignatureFormat::SshEd25519 => "ssh-ed25519",
            SshSignatureFormat::SkEcdsaSha2NistP256 => "sk-ecdsa-sha2-nistp256@openssh.com",
            SshSignatureFormat::SkEd25519 => "sk-ssh-ed25519@openssh.com",
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
enum EcCurveIdentifier {
    #[serde(rename = "nistp256")]
    Nistp256,
    #[serde(rename = "nistp384")]
    Nistp384,
    #[serde(rename = "nistp521")]
    Nistp521,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum SshSignatureBlob {
    Standard(Vec<u8>),
    Sk { data: Vec<u8>, flags: u8, counter: u32 },
}

impl SshSignatureBlob {
    pub fn size(&self) -> usize {
        match self {
            SshSignatureBlob::Standard(data) => data.len(),
            SshSignatureBlob::Sk { data, .. } => data.len() + 5,
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct SshSignature {
    pub format: SshSignatureFormat,
    pub blob: SshSignatureBlob,
}

/// Elapsed seconds since UNIX epoch
#[derive(Debug, Clone, Copy, Eq, PartialEq, PartialOrd, Ord)]
pub struct Timestamp(pub u64);

impl Timestamp {
    pub fn secs(self) -> u64 {
        self.0
    }
}

impl From<u64> for Timestamp {
    fn from(v: u64) -> Self {
        Self(v)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshCertificate {
    pub cert_key_type: SshCertKeyType,
    pub public_key: SshPublicKey,
    pub nonce: Vec<u8>,
    pub serial: u64,
    pub cert_type: SshCertType,
    pub key_id: String,
    pub valid_principals: Vec<String>,
    pub valid_after: Timestamp,
    pub valid_before: Timestamp,
    pub critical_options: Vec<SshCriticalOption>,
    pub extensions: Vec<SshExtension>,
    pub signature_key: SshPublicKey,
    pub signature: SshSignature,
    pub comment: String,
}

impl SshCertificate {
    pub fn to_string(&self) -> Result<String, SshCertificateError> {
        let mut buffer = Vec::with_capacity(2048);
        self.encode(&mut buffer)?;
        Ok(String::from_utf8(buffer)?)
    }

    pub fn builder(&self) -> SshCertificateBuilder {
        SshCertificateBuilder::init()
    }
}

impl FromStr for SshCertificate {
    type Err = SshCertificateError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        SshComplexTypeDecode::decode(s.as_bytes())
    }
}

#[derive(Debug, Error)]
pub enum SshCertificateGenerationError {
    #[error("Unsupported certificate key type: {0}")]
    UnsupportedCertificateKeyType(String),
    #[error("{0}")]
    IncorrectSignatureAlgorithm(String),
    #[error("Missing Public key")]
    MissingPublicKey,
    #[error("Missing certificate type")]
    MissingCertificateType,
    #[error("Invalid time")]
    InvalidTime,
    #[error("Missing signature key")]
    MissingSignatureKey,
    #[error("No extensions are defined for host certificates at present")]
    HostCertificateExtensions,
    #[error("No critical options are defined for host certificates at present")]
    HostCertificateCriticalOptions,
    #[error("Key type is required, but it's missing")]
    NoKeyType,
    #[error(transparent)]
    IoError(#[from] io::Error),
    #[error(transparent)]
    SshPublicKeyError(#[from] SshPublicKeyError),
    #[error(transparent)]
    SshPrivateKeyError(#[from] SshPrivateKeyError),
    #[error(transparent)]
    InvalidCertificateKeyType(#[from] SshCertTypeError),
    #[error(transparent)]
    SshCriticalOptionError(#[from] SshCriticalOptionError),
    #[error(transparent)]
    SshExtensionError(#[from] SshExtensionError),
    #[error(transparent)]
    SignatureError(#[from] SignatureError),
}

#[derive(Debug, Clone, PartialEq, Default)]
struct SshCertificateBuilderInner {
    cert_key_type: Option<SshCertKeyType>,
    public_key: Option<SshPublicKey>,
    serial: Option<u64>,
    cert_type: Option<SshCertType>,
    key_id: Option<String>,
    valid_principals: Option<Vec<String>>,
    valid_after: Option<Timestamp>,
    valid_before: Option<Timestamp>,
    critical_options: Option<Vec<SshCriticalOption>>,
    extensions: Option<Vec<SshExtension>>,
    signature_algo: Option<SignatureAlgorithm>,
    signature_key: Option<SshPrivateKey>,
    comment: Option<String>,
}

pub struct SshCertificateBuilder {
    inner: RefCell<SshCertificateBuilderInner>,
}

impl SshCertificateBuilder {
    pub fn init() -> Self {
        Self {
            inner: RefCell::new(SshCertificateBuilderInner::default()),
        }
    }

    /// Required
    pub fn cert_key_type(&self, key_type: SshCertKeyType) -> &Self {
        self.inner.borrow_mut().cert_key_type = Some(key_type);
        self
    }

    /// Required
    pub fn key(&self, key: SshPublicKey) -> &Self {
        self.inner.borrow_mut().public_key = Some(key);
        self
    }

    /// Optional (set to 0 by default)
    pub fn serial(&self, serial: u64) -> &Self {
        self.inner.borrow_mut().serial = Some(serial);
        self
    }

    /// Required
    pub fn cert_type(&self, cert_type: SshCertType) -> &Self {
        self.inner.borrow_mut().cert_type = Some(cert_type);
        self
    }

    /// Optional
    pub fn key_id(&self, key_id: String) -> &Self {
        self.inner.borrow_mut().key_id = Some(key_id);
        self
    }

    /// Optional. Zero by default means the certificate is valid for any principal of the specified type.
    pub fn principals(&self, principals: Vec<String>) -> &Self {
        self.inner.borrow_mut().valid_principals = Some(principals);
        self
    }

    /// Required
    pub fn valid_before(&self, valid_before: impl Into<Timestamp>) -> &Self {
        self.inner.borrow_mut().valid_before = Some(valid_before.into());
        self
    }

    /// Required
    pub fn valid_after(&self, valid_after: impl Into<Timestamp>) -> &Self {
        self.inner.borrow_mut().valid_after = Some(valid_after.into());
        self
    }

    /// Optional
    pub fn critical_options(&self, critical_options: Vec<SshCriticalOption>) -> &Self {
        self.inner.borrow_mut().critical_options = Some(critical_options);
        self
    }

    /// Optional
    pub fn extensions(&self, extensions: Vec<SshExtension>) -> &Self {
        self.inner.borrow_mut().extensions = Some(extensions);
        self
    }

    /// Required
    pub fn signature_key(&self, signature_key: SshPrivateKey) -> &Self {
        self.inner.borrow_mut().signature_key = Some(signature_key);
        self
    }

    /// Optional. RsaPkcs1v15 with SHA256 is used by default.
    pub fn signature_algo(&self, signature_algo: SignatureAlgorithm) -> &Self {
        self.inner.borrow_mut().signature_algo = Some(signature_algo);
        self
    }

    /// Optional
    pub fn comment(&self, comment: String) -> &Self {
        self.inner.borrow_mut().comment = Some(comment);
        self
    }

    pub fn build(&self) -> Result<SshCertificate, SshCertificateGenerationError> {
        let mut inner = self.inner.borrow_mut();

        let SshCertificateBuilderInner {
            cert_key_type,
            public_key,
            serial,
            cert_type,
            key_id,
            valid_principals,
            valid_after,
            valid_before,
            critical_options,
            extensions,
            signature_algo,
            signature_key,
            comment,
        } = inner.deref_mut();

        let cert_key_type = cert_key_type.ok_or(SshCertificateGenerationError::NoKeyType)?;
        match cert_key_type {
            SshCertKeyType::SshRsaV01
            | SshCertKeyType::RsaSha2_256V01
            | SshCertKeyType::RsaSha2_512v01
            | SshCertKeyType::EcdsaSha2Nistp256V01
            | SshCertKeyType::EcdsaSha2Nistp384V01
            | SshCertKeyType::SshEd25519V01
            | SshCertKeyType::SkSshSha2Nistp256V01
            | SshCertKeyType::SkSshEd25519V01 => {}

            SshCertKeyType::SshDssV01 | SshCertKeyType::EcdsaSha2Nistp521V01 => {
                return Err(SshCertificateGenerationError::UnsupportedCertificateKeyType(
                    cert_key_type.as_str().to_owned(),
                ));
            }
        }

        let public_key = public_key
            .take()
            .ok_or(SshCertificateGenerationError::MissingPublicKey)?;
        let serial = serial.take().unwrap_or(0);
        let cert_type = cert_type
            .take()
            .ok_or(SshCertificateGenerationError::MissingCertificateType)?;
        let key_id = key_id.take().unwrap_or_default();

        let mut nonce = Vec::new();
        let mut rnd = rand::rng();
        for _ in 0..32 {
            nonce.push(rnd.random::<u8>());
        }

        let valid_after = valid_after.take().ok_or(SshCertificateGenerationError::InvalidTime)?;
        let valid_before = valid_before.take().ok_or(SshCertificateGenerationError::InvalidTime)?;

        if valid_after.secs() > valid_before.secs() {
            return Err(SshCertificateGenerationError::InvalidTime);
        }

        let valid_principals = valid_principals.take().unwrap_or_default();

        let mut critical_options = critical_options.take().unwrap_or_default();
        let mut extensions = extensions.take().unwrap_or_default();

        if cert_type == SshCertType::Host {
            if !extensions.is_empty() {
                return Err(SshCertificateGenerationError::HostCertificateExtensions);
            }
            if !critical_options.is_empty() {
                return Err(SshCertificateGenerationError::HostCertificateCriticalOptions);
            }
        }

        if cert_type == SshCertType::Client && extensions.is_empty() {
            // set default extensions for user certificate as ssh-keygen does
            extensions.extend_from_slice(&[
                SshExtension {
                    extension_type: SshExtensionType::PermitX11Forwarding,
                    data: String::new(),
                },
                SshExtension {
                    extension_type: SshExtensionType::PermitAgentForwarding,
                    data: String::new(),
                },
                SshExtension {
                    extension_type: SshExtensionType::PermitPortForwarding,
                    data: String::new(),
                },
                SshExtension {
                    extension_type: SshExtensionType::PermitPty,
                    data: String::new(),
                },
                SshExtension {
                    extension_type: SshExtensionType::PermitUserPc,
                    data: String::new(),
                },
            ])
        }

        // Options and extensions must be lexically ordered by "name" if they appear in the sequence
        critical_options
            .sort_by(|lhs, rhs| lexical_sort::lexical_cmp(lhs.option_type.as_str(), rhs.option_type.as_str()));
        extensions
            .sort_by(|lhs, rhs| lexical_sort::lexical_cmp(lhs.extension_type.as_str(), rhs.extension_type.as_str()));

        let signature_algo = signature_algo.take().unwrap_or(match cert_key_type {
            SshCertKeyType::EcdsaSha2Nistp256V01 => SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256),
            SshCertKeyType::EcdsaSha2Nistp384V01 => SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_384),
            SshCertKeyType::EcdsaSha2Nistp521V01 => SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_512),
            SshCertKeyType::SshEd25519V01 => SignatureAlgorithm::Ed25519,
            SshCertKeyType::SkSshEd25519V01 => SignatureAlgorithm::Ed25519,
            SshCertKeyType::SkSshSha2Nistp256V01 => SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256),
            // Fallback default algorithm
            _ => SignatureAlgorithm::RsaPkcs1v15(HashAlgorithm::SHA2_256),
        });

        let signature_key = signature_key
            .take()
            .ok_or(SshCertificateGenerationError::MissingSignatureKey)?;
        let comment = comment.take().unwrap_or_default();

        let raw_signature = {
            let mut buff = Vec::with_capacity(1024);

            buff.write_ssh_string(cert_key_type.as_str())
                .map_err(SshCertificateGenerationError::IoError)?;

            buff.write_ssh_bytes(&nonce)
                .map_err(SshCertificateGenerationError::IoError)?;

            match &public_key.inner_key {
                SshBasePublicKey::Rsa(rsa) => {
                    let rsa = RsaPublicKey::try_from(rsa)
                        .map_err(|err| SshCertificateGenerationError::SshPublicKeyError(err.into()))?;
                    buff.write_ssh_mpint(rsa.e())?;
                    buff.write_ssh_mpint(rsa.n())?;
                }
                SshBasePublicKey::Ec(ec) => {
                    let ec = EcdsaPublicKey::try_from(ec)
                        .map_err(|err| SshCertificateGenerationError::SshPublicKeyError(err.into()))?;
                    let curve_identifier = ec
                        .curve()
                        .to_ecdsa_ssh_key_identifier()
                        .map_err(|err| SshCertificateGenerationError::SshPublicKeyError(err.into()))?;
                    buff.write_ssh_string(curve_identifier)?;
                    buff.write_ssh_bytes(ec.encoded_point())?;
                }
                SshBasePublicKey::Ed(ed) => {
                    let ed = EdPublicKey::try_from(ed)
                        .map_err(|err| SshCertificateGenerationError::SshPublicKeyError(err.into()))?;
                    buff.write_ssh_bytes(ed.data())?;
                }
                SshBasePublicKey::SkEcdsaSha2NistP256 { base_key, application } => {
                    let ec = EcdsaPublicKey::try_from(base_key)
                        .map_err(|err| SshCertificateGenerationError::SshPublicKeyError(err.into()))?;
                    let curve_identifier = ec
                        .curve()
                        .to_ecdsa_ssh_key_identifier()
                        .map_err(|err| SshCertificateGenerationError::SshPublicKeyError(err.into()))?;
                    buff.write_ssh_string(curve_identifier)?;
                    buff.write_ssh_bytes(ec.encoded_point())?;
                    buff.write_ssh_string(application)?;
                }
                SshBasePublicKey::SkEd25519 { base_key, application } => {
                    let ed = EdPublicKey::try_from(base_key)
                        .map_err(|err| SshCertificateGenerationError::SshPublicKeyError(err.into()))?;
                    buff.write_ssh_bytes(ed.data())?;
                    buff.write_ssh_string(application)?;
                }
            };

            buff.write_u64::<BigEndian>(serial)
                .map_err(SshCertificateGenerationError::IoError)?;

            cert_type.encode(&mut buff)?;

            buff.write_ssh_string(&key_id)?;
            valid_principals.encode(&mut buff)?;

            valid_after.encode(&mut buff)?;
            valid_before.encode(&mut buff)?;

            critical_options.encode(&mut buff)?;

            extensions.encode(&mut buff)?;

            buff.write_ssh_bytes(&[])?; // reserved

            let mut buff2 = Vec::new();
            signature_key.public_key().inner_key.encode(&mut buff2)?;
            buff.write_ssh_bytes(&buff2)?;

            buff
        };

        let (signature_blob, signature_format) = match signature_key.base_key() {
            SshBasePrivateKey::Rsa(rsa) => {
                let signature_format = match signature_algo {
                    SignatureAlgorithm::RsaPkcs1v15(hash_algo) => match hash_algo {
                        HashAlgorithm::SHA1 => SshSignatureFormat::SshRsa,
                        HashAlgorithm::SHA2_256 => SshSignatureFormat::RsaSha256,
                        HashAlgorithm::SHA2_512 => SshSignatureFormat::RsaSha512,
                        _ => {
                            return Err(SshCertificateGenerationError::IncorrectSignatureAlgorithm(format!(
                                "Invalid signature format hash algorithm. Only sha1, sha2-256 and ssh2-521 are in use in OpenSSH for RSA keys, but got {hash_algo:?} hash"
                            )));
                        }
                    },
                    SignatureAlgorithm::Ecdsa(_) => {
                        return Err(SshCertificateGenerationError::IncorrectSignatureAlgorithm(
                            "ECDSA signature algorithm can't be used with RSA keys".to_owned(),
                        ));
                    }
                    SignatureAlgorithm::Ed25519 => {
                        return Err(SshCertificateGenerationError::IncorrectSignatureAlgorithm(
                            "Ed25519 signature algorithm can't be used with RSA keys".to_owned(),
                        ));
                    }
                };

                let signature = signature_algo.sign(&raw_signature, rsa)?;
                (SshSignatureBlob::Standard(signature), signature_format)
            }
            SshBasePrivateKey::Ec(ec) => {
                let signature_format = match signature_algo {
                    SignatureAlgorithm::Ecdsa(hash_algo) => match hash_algo {
                        HashAlgorithm::SHA2_256 => SshSignatureFormat::EcdsaSha2Nistp256,
                        HashAlgorithm::SHA2_384 => SshSignatureFormat::EcdsaSha2Nistp384,
                        HashAlgorithm::SHA2_512 => SshSignatureFormat::EcdsaSha2Nistp521,
                        _ => {
                            return Err(SshCertificateGenerationError::IncorrectSignatureAlgorithm(format!(
                                "Invalid signature format hash algorithm. Only sha2-256, sha2-384 and ssh2-521 are in use in OpenSSH for ECDSA keys, but got {hash_algo:?} hash"
                            )));
                        }
                    },
                    SignatureAlgorithm::RsaPkcs1v15(_) => {
                        return Err(SshCertificateGenerationError::IncorrectSignatureAlgorithm(
                            "RSA signature algorithm can't be used with ECDSA keys".to_owned(),
                        ));
                    }
                    SignatureAlgorithm::Ed25519 => {
                        return Err(SshCertificateGenerationError::IncorrectSignatureAlgorithm(
                            "Ed25519 signature algorithm can't be used with ECDSA keys".to_owned(),
                        ));
                    }
                };

                let signature = signature_algo.sign(&raw_signature, ec)?;
                (SshSignatureBlob::Standard(signature), signature_format)
            }
            SshBasePrivateKey::Ed(ed) => {
                let signature_format = SshSignatureFormat::SshEd25519;

                let signature = signature_algo.sign(&raw_signature, ed)?;
                (SshSignatureBlob::Standard(signature), signature_format)
            }
            SshBasePrivateKey::SkEd25519 { .. } => {
                return Err(SshCertificateGenerationError::IncorrectSignatureAlgorithm(
                    "Signing with sk-ed25519 keys is not supported".to_owned(),
                ));
            }
            SshBasePrivateKey::SkEcdsaSha2NistP256 { .. } => {
                return Err(SshCertificateGenerationError::IncorrectSignatureAlgorithm(
                    "Signing with sk-ecdsa keys is not supported".to_owned(),
                ));
            }
        };

        let signature = SshSignature {
            format: signature_format,
            blob: signature_blob,
        };

        Ok(SshCertificate {
            cert_key_type,
            public_key,
            nonce,
            serial,
            cert_type,
            key_id,
            valid_principals,
            valid_after,
            valid_before,
            critical_options,
            extensions,
            signature_key: signature_key.public_key,
            signature,
            comment,
        })
    }
}
