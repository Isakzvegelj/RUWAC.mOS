mod cert_utils;
mod config;
mod extractors;
mod generators;
#[macro_use]
pub mod macros;
mod server;
mod validate;

use std::io::Write;
use std::str::FromStr;
use std::sync::LazyLock;

pub use cert_utils::validation::validate_server_p2p_certificate;
pub use config::{Pku2uConfig, Pku2uCredential, Pku2uPrivateKey};
pub use extractors::{extract_pa_pk_as_rep, extract_server_nonce, extract_session_key_from_as_rep};
pub use generators::{generate_authenticator, generate_authenticator_extension, generate_client_dh_parameters};
use picky_asn1_x509::Certificate;
use picky_asn1_x509::signed_data::SignedData;
use picky_krb::constants::gss_api::{AP_REQ_TOKEN_ID, AS_REQ_TOKEN_ID, AUTHENTICATOR_CHECKSUM_TYPE};
use picky_krb::constants::key_usages::{ACCEPTOR_SIGN, INITIATOR_SIGN};
use picky_krb::crypto::aes::{AesSize, checksum_sha_aes};
use picky_krb::crypto::diffie_hellman::{DhNonce, generate_key};
use picky_krb::crypto::{ChecksumSuite, CipherSuite, DecryptWithoutChecksum, EncryptWithoutChecksum};
use picky_krb::gss_api::{NegTokenTarg1, WrapToken};
use picky_krb::messages::{ApRep, AsRep};
use picky_krb::negoex::data_types::MessageType;
use picky_krb::negoex::messages::{Exchange, Nego, Verify};
use picky_krb::negoex::{NegoexMessage, RANDOM_ARRAY_SIZE};
use picky_krb::pkinit::{PaPkAsRep, Pku2uNegoRep, Pku2uNegoReqMetadata};
use rand::rngs::{StdRng, SysRng};
use rand_core::{Rng as _, SeedableRng as _};
use uuid::Uuid;
pub use validate::validate_signed_data;

use self::generators::{
    WELLKNOWN_REALM, generate_neg, generate_neg_token_init, generate_neg_token_targ, generate_pku2u_nego_req,
    generate_server_dh_parameters,
};
use crate::builders::{ChangePassword, FilledAcceptSecurityContext};
use crate::channel_bindings::ChannelBindings;
use crate::generator::{GeneratorAcceptSecurityContext, GeneratorInitSecurityContext, YieldPointLocal};
use crate::kerberos::client::extractors::{
    decrypt_ap_rep, extract_seq_number_from_ap_rep, extract_sub_session_key_from_ap_rep,
};
use crate::kerberos::client::generators::{
    ChecksumOptions, ChecksumValues, EncKey, GenerateAsReqOptions, GenerateAuthenticatorOptions, generate_ap_req,
    generate_as_req, generate_as_req_kdc_body,
};
use crate::kerberos::{DEFAULT_ENCRYPTION_TYPE, EncryptionParams, RRC};
use crate::pk_init::{
    DhParameters, GenerateAsPaDataOptions, extract_server_dh_public_key, generate_pa_datas_for_as_req,
};
use crate::pku2u::cert_utils::validation::{extract_signing_certificate, validate_peer_p2p_certificate};
use crate::pku2u::extractors::{extract_krb_rep, extract_krb_result, extract_session_key_and_nonce_from_as_rep};
use crate::pku2u::generators::generate_as_req_username_from_certificate;
use crate::utils::{generate_random_symmetric_key, get_encryption_key, save_decrypted_data};
use crate::{
    AcceptSecurityContextResult, AcquireCredentialsHandleResult, AuthIdentity, AuthIdentityBuffers, BufferType,
    CertContext, CertEncodingType, CertTrustErrorStatus, CertTrustInfoStatus, CertTrustStatus, ClientResponseFlags,
    ContextNames, ContextSizes, CredentialUse, DecryptionFlags, EncryptionFlags, Error, ErrorKind,
    InitializeSecurityContextResult, PackageCapabilities, PackageInfo, Result, Secret, SecurityBuffer,
    SecurityBufferRef, SecurityPackageType, SecurityStatus, Sspi, SspiEx, SspiImpl,
};

pub const PKG_NAME: &str = "pku2u";

pub const AZURE_AD_DOMAIN: &str = "AzureAD";

/// Default NEGOEX authentication scheme
pub const DEFAULT_NEGOEX_AUTH_SCHEME: &str = "0d53335c-f9ea-4d0d-b2ec-4ae3786ec308";

const WRAP_SENT_BY_ACCEPTOR: u8 = 0x01;
const WRAP_SEALED: u8 = 0x02;
const WRAP_ACCEPTOR_SUBKEY: u8 = 0x04;
const ENCRYPTED_WRAP_EC: u16 = 16;
const INTEGRITY_ONLY_RRC: u16 = 12;
const PKU2U_SECURITY_TRAILER: usize = 76;
const NEGOEX_HEADER_LEN: usize = 40;
const NEGOEX_NEGO_HEADER_LEN: usize = 96;
const NEGOEX_EXCHANGE_HEADER_LEN: usize = 64;
const NEGOEX_VERIFY_HEADER_LEN: usize = 80;

pub static PACKAGE_INFO: LazyLock<PackageInfo> = LazyLock::new(|| PackageInfo {
    capabilities: PackageCapabilities::INTEGRITY
        | PackageCapabilities::PRIVACY
        | PackageCapabilities::CONNECTION
        | PackageCapabilities::IMPERSONATION
        | PackageCapabilities::GSS_COMPATIBLE
        | PackageCapabilities::MUTUAL_AUTH
        | PackageCapabilities::NEGOTIABLE2
        | PackageCapabilities::APP_CONTAINER_CHECKS,
    rpc_id: 31,
    max_token_len: 12_000,
    name: SecurityPackageType::Pku2u,
    comment: String::from("PKU2U Security Package"),
});

#[derive(Debug, Clone)]
pub enum Pku2uState {
    Negotiate,
    Preauthentication,
    AsExchange,
    ApExchange,
    PubKeyAuth,
    Credentials,
    Final,
}

#[derive(Debug, Clone)]
enum Pku2uMode {
    Client,
    Server,
}

#[derive(Debug, Clone)]
pub struct Pku2u {
    mode: Pku2uMode,
    config: Pku2uConfig,
    state: Pku2uState,
    encryption_params: EncryptionParams,
    auth_identity: Option<AuthIdentityBuffers>,
    conversation_id: Uuid,
    auth_scheme: Option<Uuid>,
    seq_number: u32,
    gss_seq_number: u32,
    remote_gss_seq_number: u32,
    request_nonce: Option<u32>,
    channel_bindings: Option<ChannelBindings>,
    peer_certificate: Option<Certificate>,
    peer_certificate_trusted: bool,
    peer_name: Option<crate::Username>,
    #[cfg(test)]
    certificate_validation_time: Option<time::OffsetDateTime>,
    dh_parameters: DhParameters,
    // all sent and received NEGOEX messages concatenated in one vector
    // we need it for the further checksum calculation
    // https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-negoex/9de2cde2-bd98-40a4-9efa-0f5a1d6cc88e
    // The checksum is performed on all previous NEGOEX messages in the context negotiation.
    negoex_messages: Vec<u8>,
    // two last GSS-API messages concatenated in one vector
    // we need it for the further authenticator checksum calculation
    // https://datatracker.ietf.org/doc/html/draft-zhu-pku2u-04#section-6
    // The checksum is performed on all previous NEGOEX messages in the context negotiation.
    gss_api_messages: Vec<u8>,
    negoex_random: [u8; RANDOM_ARRAY_SIZE],
    // Acceptor-only: the symmetric key used to encrypt the self-issued Kerberos Ticket embedded in
    // the AS-REP. Generated fresh when the acceptor builds the AS-REP and kept only so the acceptor
    // can later decrypt that same Ticket out of the initiator's AP-REQ. Never set for the client role
    // and never shared with the initiator (the Ticket is opaque to it).
    ticket_encryption_key: Option<Secret<Vec<u8>>>,
}

impl Pku2u {
    pub fn new_server_from_config(config: Pku2uConfig) -> Result<Self> {
        let mut rng = StdRng::try_from_rng(&mut SysRng)?;
        let mut negoex_random = [0; RANDOM_ARRAY_SIZE];
        rng.fill_bytes(&mut negoex_random);

        Ok(Self {
            mode: Pku2uMode::Server,
            config,
            state: Pku2uState::Preauthentication,
            encryption_params: EncryptionParams::default_for_server(),
            auth_identity: None,
            conversation_id: Uuid::default(),
            auth_scheme: Some(Uuid::from_str(DEFAULT_NEGOEX_AUTH_SCHEME).unwrap()),
            seq_number: 2,
            gss_seq_number: 0,
            remote_gss_seq_number: 0,
            request_nonce: None,
            channel_bindings: None,
            peer_certificate: None,
            peer_certificate_trusted: false,
            peer_name: None,
            #[cfg(test)]
            certificate_validation_time: None,
            // https://www.rfc-editor.org/rfc/rfc4556.html#section-3.2.3
            // Contains the nonce in the pkAuthenticator field in the request if the DH keys are NOT reused,
            // 0 otherwise.
            // generate dh parameters at the start in order to not waste time during authorization
            dh_parameters: generate_server_dh_parameters(&mut rng)?,
            negoex_messages: Vec::new(),
            gss_api_messages: Vec::new(),
            negoex_random,
            ticket_encryption_key: None,
        })
    }

    pub fn new_client_from_config(config: Pku2uConfig) -> Result<Self> {
        let mut rand = StdRng::try_from_rng(&mut SysRng)?;
        let mut negoex_random = [0; RANDOM_ARRAY_SIZE];
        rand.fill_bytes(&mut negoex_random);

        Ok(Self {
            mode: Pku2uMode::Client,
            config,
            state: Pku2uState::Negotiate,
            encryption_params: EncryptionParams::default_for_client(),
            auth_identity: None,
            conversation_id: Uuid::new_v4(),
            auth_scheme: None,
            seq_number: 0,
            gss_seq_number: 0,
            remote_gss_seq_number: 0,
            request_nonce: None,
            channel_bindings: None,
            peer_certificate: None,
            peer_certificate_trusted: false,
            peer_name: None,
            #[cfg(test)]
            certificate_validation_time: None,
            // https://www.rfc-editor.org/rfc/rfc4556.html#section-3.2.3
            // Contains the nonce in the pkAuthenticator field in the request if the DH keys are NOT reused,
            // 0 otherwise.
            // generate dh parameters at the start in order to not waste time during authorization
            dh_parameters: generate_client_dh_parameters(&mut rand),
            negoex_messages: Vec::new(),
            gss_api_messages: Vec::new(),
            negoex_random,
            ticket_encryption_key: None,
        })
    }

    pub fn config(&self) -> &Pku2uConfig {
        &self.config
    }

    fn certificate_validation_time(&self) -> time::OffsetDateTime {
        #[cfg(test)]
        if let Some(validation_time) = self.certificate_validation_time {
            return validation_time;
        }

        time::OffsetDateTime::now_utc()
    }

    pub fn next_seq_number(&mut self) -> u32 {
        let seq_num = self.seq_number;
        self.seq_number += 1;

        seq_num
    }

    fn next_gss_seq_number(&mut self) -> u32 {
        let seq_num = self.gss_seq_number;
        self.gss_seq_number += 1;

        seq_num
    }

    fn is_client(&self) -> bool {
        matches!(self.mode, Pku2uMode::Client)
    }

    fn read_channel_bindings(&mut self, input: Option<&[SecurityBuffer]>) -> Result<()> {
        if let Some(input) = input
            && let Ok(buffer) = SecurityBuffer::find_buffer(input, BufferType::ChannelBindings)
        {
            self.channel_bindings = Some(ChannelBindings::from_bytes(&buffer.buffer)?);
        }

        Ok(())
    }

    /// Selects, among this side's configured credentials (the primary [`Pku2uConfig::p2p_certificate`]
    /// followed by [`Pku2uConfig::additional_credentials`]), the first one whose own issuer appears in
    /// `trusted_issuers`. The initiator calls this with the acceptor's `AcceptorMetaData` so a
    /// multi-identity client picks a credential issued by an authority the acceptor trusts. The acceptor
    /// validates the initiator certificate separately against `trusted_client_certificates`.
    /// A `trusted_issuers` is empty when the peer advertises no metadata, in which case the
    /// currently-configured credential is kept as-is.
    fn select_credential_for_metadata(&mut self, trusted_issuers: &[Pku2uNegoReqMetadata]) -> Result<()> {
        if trusted_issuers.is_empty() {
            return Ok(());
        }

        let accepts = |certificate: &Certificate| -> Result<bool> {
            let issuer = picky_asn1_der::to_vec(&certificate.tbs_certificate.issuer)?;
            Ok(trusted_issuers.iter().any(|trusted| trusted.inner.0.0 == issuer))
        };

        if accepts(&self.config.p2p_certificate)? {
            return Ok(());
        }

        let selected = self
            .config
            .additional_credentials
            .iter()
            .find_map(|credential| match accepts(&credential.certificate) {
                Ok(true) => Some(Ok(credential.clone())),
                Ok(false) => None,
                Err(error) => Some(Err(error)),
            })
            .transpose()?
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::Pku2uCertFailure,
                    "none of the configured PKU2U certificates is trusted by the peer",
                )
            })?;
        self.config.p2p_certificate = selected.certificate;
        self.config.private_key = selected.private_key;

        Ok(())
    }

    fn generate_mic(&self, sequence_number: u64, data: &[u8]) -> Result<Vec<u8>> {
        let key = get_encryption_key(&self.encryption_params)?;
        let aes_size = self.encryption_params.aes_size().unwrap_or(AesSize::Aes256);

        crate::kerberos::utils::generate_mic_token(self.is_client(), sequence_number, data.to_vec(), key, &aes_size)
    }

    fn verify_mic(&self, sequence_number: u64, token: &[u8], data: &[u8]) -> Result<()> {
        crate::kerberos::utils::validate_mic_token(
            self.is_client(),
            sequence_number,
            token,
            &self.encryption_params,
            data,
        )
    }

    fn ensure_message_protection_ready(&self) -> Result<()> {
        match self.state {
            Pku2uState::PubKeyAuth | Pku2uState::Credentials | Pku2uState::Final => Ok(()),
            _ => Err(Error::new(
                ErrorKind::OutOfSequence,
                format!("Pku2u context is not established: current state: {:?}", self.state),
            )),
        }
    }

    fn wrap_flags(&self, sealed: bool) -> u8 {
        let mut flags = if sealed { WRAP_SEALED } else { 0 };
        if !self.is_client() {
            flags |= WRAP_SENT_BY_ACCEPTOR;
        }
        if self.encryption_params.sub_session_key.is_some() {
            flags |= WRAP_ACCEPTOR_SUBKEY;
        }
        flags
    }

    fn validate_wrap_flags(&self, flags: u8) -> Result<()> {
        let expected_sender = u8::from(self.is_client());
        if flags & WRAP_SENT_BY_ACCEPTOR != expected_sender {
            return Err(Error::new(
                ErrorKind::InvalidToken,
                "invalid PKU2U Wrap token SentByAcceptor flag",
            ));
        }

        let expected_subkey = if self.encryption_params.sub_session_key.is_some() {
            WRAP_ACCEPTOR_SUBKEY
        } else {
            0
        };
        if flags & WRAP_ACCEPTOR_SUBKEY != expected_subkey {
            return Err(Error::new(
                ErrorKind::InvalidToken,
                "invalid PKU2U Wrap token AcceptorSubkey flag",
            ));
        }

        Ok(())
    }
}

fn collect_writable_data(message: &[SecurityBufferRef<'_>]) -> Vec<u8> {
    SecurityBufferRef::buffers_of_type_and_flags(message, BufferType::Data, crate::SecurityBufferFlags::NONE).fold(
        Vec::new(),
        |mut data, buffer| {
            data.extend_from_slice(buffer.data());
            data
        },
    )
}

fn collect_wrap_input(message: &[SecurityBufferRef<'_>]) -> Result<Vec<u8>> {
    let mut input = SecurityBufferRef::buf_data(message, BufferType::Token)
        .unwrap_or_default()
        .to_vec();
    if let Ok(stream) = SecurityBufferRef::buf_data(message, BufferType::Stream) {
        input.extend_from_slice(stream);
    } else {
        input.extend_from_slice(&collect_writable_data(message));
    }
    Ok(input)
}

fn write_writable_data(data: &[u8], message: &mut [SecurityBufferRef<'_>]) -> Result<()> {
    if SecurityBufferRef::buf_data(message, BufferType::Stream).is_ok() {
        return save_decrypted_data(data, message);
    }

    let expected_len: usize =
        SecurityBufferRef::buffers_of_type_and_flags(message, BufferType::Data, crate::SecurityBufferFlags::NONE)
            .map(SecurityBufferRef::buf_len)
            .sum();
    if expected_len != data.len() {
        return Err(Error::new(
            ErrorKind::InvalidToken,
            format!(
                "PKU2U message data length does not match writable buffers: expected {expected_len}, got {}",
                data.len()
            ),
        ));
    }

    let mut remaining = data;
    for buffer in
        SecurityBufferRef::buffers_of_type_and_flags_mut(message, BufferType::Data, crate::SecurityBufferFlags::NONE)
    {
        let (current, rest) = remaining.split_at(buffer.buf_len());
        buffer.write_data(current)?;
        remaining = rest;
    }

    Ok(())
}

fn validate_inner_wrap_header(wrap_token: &WrapToken, inner_header: &[u8]) -> Result<()> {
    let mut expected = wrap_token.header();
    expected[6..8].fill(0);
    if inner_header != expected {
        return Err(Error::new(
            ErrorKind::MessageAltered,
            "PKU2U Wrap token encrypted header does not match its outer header",
        ));
    }
    Ok(())
}

fn read_negoex_u32(buffer: &[u8], offset: usize) -> Result<u32> {
    let bytes = buffer
        .get(offset..offset + 4)
        .ok_or_else(|| Error::new(ErrorKind::InvalidToken, "NEGOEX message is truncated"))?;
    Ok(u32::from_le_bytes(
        bytes.try_into().expect("slice has exactly four bytes"),
    ))
}

fn validate_negoex_vector(
    message: &[u8],
    descriptor_offset: usize,
    element_size: usize,
    payload_start: usize,
) -> Result<(usize, usize)> {
    let offset = usize::try_from(read_negoex_u32(message, descriptor_offset)?)
        .map_err(|_| Error::new(ErrorKind::InvalidToken, "NEGOEX vector offset does not fit into usize"))?;
    let count = usize::try_from(read_negoex_u32(message, descriptor_offset + 4)?)
        .map_err(|_| Error::new(ErrorKind::InvalidToken, "NEGOEX vector count does not fit into usize"))?;
    if count == 0 {
        if offset > message.len() {
            return Err(Error::new(
                ErrorKind::InvalidToken,
                "empty NEGOEX vector points outside its message",
            ));
        }
        return Ok((offset, count));
    }

    let byte_len = count
        .checked_mul(element_size)
        .ok_or_else(|| Error::new(ErrorKind::InvalidToken, "NEGOEX vector length overflows"))?;
    let end = offset
        .checked_add(byte_len)
        .ok_or_else(|| Error::new(ErrorKind::InvalidToken, "NEGOEX vector range overflows"))?;
    if offset < payload_start || end > message.len() {
        return Err(Error::new(
            ErrorKind::InvalidToken,
            "NEGOEX vector points outside its message",
        ));
    }

    Ok((offset, count))
}

fn validate_negoex_message(
    buffer: &[u8],
    expected_type: MessageType,
    expected_header_len: usize,
) -> Result<(&[u8], &[u8])> {
    if buffer.len() < NEGOEX_HEADER_LEN {
        return Err(Error::new(
            ErrorKind::InvalidToken,
            "NEGOEX message header is truncated",
        ));
    }

    let actual_type = read_negoex_u32(buffer, 8)?;
    if actual_type != u32::from(&expected_type) {
        return Err(Error::new(
            ErrorKind::InvalidToken,
            format!("unexpected NEGOEX message type {actual_type}"),
        ));
    }

    let header_len = usize::try_from(read_negoex_u32(buffer, 16)?)
        .map_err(|_| Error::new(ErrorKind::InvalidToken, "NEGOEX header length does not fit into usize"))?;
    let message_len = usize::try_from(read_negoex_u32(buffer, 20)?)
        .map_err(|_| Error::new(ErrorKind::InvalidToken, "NEGOEX message length does not fit into usize"))?;
    if header_len != expected_header_len || message_len < header_len || message_len > buffer.len() {
        return Err(Error::new(ErrorKind::InvalidToken, "invalid NEGOEX message length"));
    }

    Ok((&buffer[..message_len], &buffer[message_len..]))
}

fn decode_nego_message(buffer: &[u8], expected_type: MessageType) -> Result<(Nego, &[u8])> {
    let (message, tail) = validate_negoex_message(buffer, expected_type, NEGOEX_NEGO_HEADER_LEN)?;
    validate_negoex_vector(message, 80, 16, NEGOEX_NEGO_HEADER_LEN)?;
    let (extensions_offset, extensions_count) = validate_negoex_vector(message, 88, 12, NEGOEX_NEGO_HEADER_LEN)?;
    for index in 0..extensions_count {
        let extension_offset = extensions_offset + index * 12;
        validate_negoex_vector(message, extension_offset + 4, 1, NEGOEX_NEGO_HEADER_LEN)?;
    }

    Ok((Nego::decode(message)?, tail))
}

fn decode_exchange_message(buffer: &[u8], expected_type: MessageType) -> Result<(Exchange, &[u8])> {
    let (message, tail) = validate_negoex_message(buffer, expected_type, NEGOEX_EXCHANGE_HEADER_LEN)?;
    validate_negoex_vector(message, 56, 1, NEGOEX_EXCHANGE_HEADER_LEN)?;
    Ok((Exchange::decode(message)?, tail))
}

fn decode_verify_message(buffer: &[u8]) -> Result<(Verify, &[u8])> {
    let (message, tail) = validate_negoex_message(buffer, MessageType::Verify, NEGOEX_VERIFY_HEADER_LEN)?;
    if read_negoex_u32(message, 56)? != 20 {
        return Err(Error::new(
            ErrorKind::InvalidToken,
            "invalid NEGOEX checksum header length",
        ));
    }
    validate_negoex_vector(message, 68, 1, NEGOEX_VERIFY_HEADER_LEN)?;
    Ok((Verify::decode(message)?, tail))
}

fn ensure_no_negoex_tail(tail: &[u8]) -> Result<()> {
    if tail.is_empty() {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::InvalidToken,
            "unexpected trailing NEGOEX message",
        ))
    }
}

fn decrypt_sealed_wrap(
    wrap_token: &WrapToken,
    key: &[u8],
    key_usage: i32,
    message: &mut [SecurityBufferRef<'_>],
    cipher: &dyn picky_krb::crypto::Cipher,
) -> Result<DecryptionFlags> {
    let mut encrypted = wrap_token.checksum.clone();
    if encrypted.is_empty() {
        return Err(Error::new(ErrorKind::DecryptFailure, "empty PKU2U sealed Wrap token"));
    }
    let encrypted_len = encrypted.len();
    encrypted.rotate_left((usize::from(wrap_token.rrc) + usize::from(wrap_token.ec)) % encrypted_len);

    let DecryptWithoutChecksum {
        plaintext: decrypted,
        confounder,
        checksum,
        ki: _,
    } = cipher.decrypt_no_checksum(key, key_usage, &encrypted)?;
    let suffix_len = usize::from(wrap_token.ec) + WrapToken::header_len();
    if decrypted.len() < suffix_len {
        return Err(Error::new(
            ErrorKind::DecryptFailure,
            "PKU2U sealed Wrap token is shorter than its EC and header",
        ));
    }

    let plaintext_len = decrypted.len() - suffix_len;
    let (plaintext, filler_and_header) = decrypted.split_at(plaintext_len);
    let (filler, inner_header) = filler_and_header.split_at(usize::from(wrap_token.ec));

    let has_stream = SecurityBufferRef::buf_data(message, BufferType::Stream).is_ok();
    let mut plaintext_offset = 0;
    let mut to_sign = if has_stream {
        let mut data = confounder;
        data.extend_from_slice(plaintext);
        plaintext_offset = plaintext.len();
        data
    } else {
        SecurityBufferRef::buffers_of_type(message, BufferType::Data).fold(confounder, |mut data, buffer| {
            if buffer.buffer_flags().intersects(
                crate::SecurityBufferFlags::SECBUFFER_READONLY
                    | crate::SecurityBufferFlags::SECBUFFER_READONLY_WITH_CHECKSUM,
            ) {
                data.extend_from_slice(buffer.data());
            } else {
                let end = plaintext_offset + buffer.buf_len();
                if let Some(plaintext) = plaintext.get(plaintext_offset..end) {
                    data.extend_from_slice(plaintext);
                    plaintext_offset = end;
                }
            }
            data
        })
    };
    let buffer_lengths_match = plaintext_offset == plaintext.len();
    to_sign.extend_from_slice(filler_and_header);

    if cipher.encryption_checksum(key, key_usage, &to_sign)? != checksum {
        return Err(Error::new(
            ErrorKind::MessageAltered,
            "invalid PKU2U sealed Wrap token checksum",
        ));
    }
    if !buffer_lengths_match {
        return Err(Error::new(ErrorKind::MessageAltered, "invalid PKU2U sealed Wrap token"));
    }
    if filler.iter().any(|byte| *byte != 0) {
        return Err(Error::new(ErrorKind::MessageAltered, "invalid PKU2U sealed Wrap token"));
    }
    validate_inner_wrap_header(wrap_token, inner_header)?;

    write_writable_data(plaintext, message)?;
    Ok(DecryptionFlags::empty())
}

fn decrypt_integrity_only_wrap(
    wrap_token: &WrapToken,
    key: &[u8],
    aes_size: &AesSize,
    key_usage: i32,
    message: &mut [SecurityBufferRef<'_>],
) -> Result<DecryptionFlags> {
    let mut payload = wrap_token.checksum.clone();
    if payload.is_empty() {
        return Err(Error::new(
            ErrorKind::DecryptFailure,
            "empty PKU2U integrity-only Wrap token",
        ));
    }
    let payload_len = payload.len();
    payload.rotate_left(usize::from(wrap_token.rrc) % payload_len);

    let checksum_len = usize::from(wrap_token.ec);
    if payload.len() < checksum_len {
        return Err(Error::new(
            ErrorKind::DecryptFailure,
            "PKU2U integrity-only Wrap token is shorter than its checksum",
        ));
    }
    let plaintext_len = payload.len() - checksum_len;
    let (plaintext, received_checksum) = payload.split_at(plaintext_len);

    let mut header = wrap_token.header();
    header[4..8].fill(0);
    let has_stream = SecurityBufferRef::buf_data(message, BufferType::Stream).is_ok();
    let mut plaintext_offset = 0;
    let mut to_sign = if has_stream {
        plaintext_offset = plaintext.len();
        plaintext.to_vec()
    } else {
        SecurityBufferRef::buffers_of_type(message, BufferType::Data).fold(Vec::new(), |mut data, buffer| {
            if buffer.buffer_flags().intersects(
                crate::SecurityBufferFlags::SECBUFFER_READONLY
                    | crate::SecurityBufferFlags::SECBUFFER_READONLY_WITH_CHECKSUM,
            ) {
                data.extend_from_slice(buffer.data());
            } else {
                let end = plaintext_offset + buffer.buf_len();
                if let Some(plaintext) = plaintext.get(plaintext_offset..end) {
                    data.extend_from_slice(plaintext);
                    plaintext_offset = end;
                }
            }
            data
        })
    };
    if plaintext_offset != plaintext.len() {
        return Err(Error::new(
            ErrorKind::InvalidToken,
            "PKU2U integrity-only data does not match writable buffer lengths",
        ));
    }
    to_sign.extend_from_slice(&header);

    let calculated_checksum = checksum_sha_aes(key, key_usage, &to_sign, aes_size)?;
    if calculated_checksum.len() != checksum_len {
        return Err(Error::new(
            ErrorKind::InvalidToken,
            format!(
                "invalid PKU2U integrity-only checksum length: expected {}, got {checksum_len}",
                calculated_checksum.len()
            ),
        ));
    }
    if calculated_checksum.as_slice() != received_checksum {
        return Err(Error::new(
            ErrorKind::MessageAltered,
            "invalid PKU2U integrity-only Wrap token checksum",
        ));
    }

    write_writable_data(plaintext, message)?;
    Ok(DecryptionFlags::WRAP_NO_ENCRYPT)
}

impl Sspi for Pku2u {
    #[instrument(level = "debug", ret, fields(state = ?self.state), skip_all)]
    fn complete_auth_token(&mut self, _token: &mut [SecurityBuffer]) -> Result<SecurityStatus> {
        Ok(SecurityStatus::Ok)
    }

    #[instrument(level = "debug", ret, fields(state = ?self.state), skip(self, flags))]
    fn encrypt_message(
        &mut self,
        flags: EncryptionFlags,
        message: &mut [SecurityBufferRef<'_>],
    ) -> Result<SecurityStatus> {
        self.ensure_message_protection_ready()?;
        trace!(encryption_params = ?self.encryption_params);

        SecurityBufferRef::find_buffer(message, BufferType::Token)?;
        let plaintext = collect_writable_data(message);
        let cipher = self
            .encryption_params
            .encryption_type
            .as_ref()
            .unwrap_or(&DEFAULT_ENCRYPTION_TYPE)
            .cipher();
        let sequence_number = self.next_gss_seq_number();
        let key = get_encryption_key(&self.encryption_params)?;
        let key_usage = self.encryption_params.sspi_encrypt_key_usage;

        let mut wrap_token = WrapToken::with_seq_number(u64::from(sequence_number));
        let integrity_only = flags.contains(EncryptionFlags::WRAP_NO_ENCRYPT);
        wrap_token.flags = self.wrap_flags(!integrity_only);

        let raw_wrap_token = if integrity_only {
            let aes_size = self.encryption_params.aes_size().ok_or_else(|| {
                Error::new(
                    ErrorKind::UnsupportedFunction,
                    "PKU2U integrity-only Wrap tokens require an AES session key",
                )
            })?;
            let mut to_sign =
                SecurityBufferRef::buffers_of_type(message, BufferType::Data).fold(Vec::new(), |mut data, buffer| {
                    data.extend_from_slice(buffer.data());
                    data
                });
            to_sign.extend_from_slice(&wrap_token.header());

            let checksum = checksum_sha_aes(key.as_ref(), key_usage, &to_sign, &aes_size)?;
            let checksum_len = u16::try_from(checksum.len())?;
            let mut payload = plaintext;
            payload.extend_from_slice(&checksum);
            payload.rotate_right(usize::from(INTEGRITY_ONLY_RRC));

            wrap_token.ec = checksum_len;
            wrap_token.rrc = INTEGRITY_ONLY_RRC;
            wrap_token.set_checksum(payload);

            let mut encoded = Vec::with_capacity(WrapToken::header_len() + wrap_token.checksum.len());
            wrap_token.encode(&mut encoded)?;
            encoded
        } else {
            wrap_token.ec = ENCRYPTED_WRAP_EC;

            let mut payload = plaintext;
            payload.resize(payload.len() + usize::from(wrap_token.ec), 0);
            payload.extend_from_slice(&wrap_token.header());

            let EncryptWithoutChecksum {
                mut encrypted,
                confounder,
                ki: _,
            } = cipher.encrypt_no_checksum(key.as_ref(), key_usage, &payload)?;

            let mut to_sign =
                SecurityBufferRef::buffers_of_type(message, BufferType::Data).fold(confounder, |mut data, buffer| {
                    data.extend_from_slice(buffer.data());
                    data
                });
            to_sign.resize(to_sign.len() + usize::from(wrap_token.ec), 0);
            to_sign.extend_from_slice(&wrap_token.header());

            encrypted.extend_from_slice(&cipher.encryption_checksum(key.as_ref(), key_usage, &to_sign)?);
            encrypted.rotate_right(usize::from(RRC + wrap_token.ec));
            wrap_token.rrc = RRC;
            wrap_token.set_checksum(encrypted);

            let mut encoded = Vec::with_capacity(WrapToken::header_len() + wrap_token.checksum.len());
            wrap_token.encode(&mut encoded)?;
            encoded
        };

        let token_len = if integrity_only {
            WrapToken::header_len() + usize::from(wrap_token.ec)
        } else {
            PKU2U_SECURITY_TRAILER
        };
        if raw_wrap_token.len() < token_len {
            return Err(Error::new(ErrorKind::EncryptFailure, "PKU2U Wrap token is too short"));
        }
        let (token, data) = raw_wrap_token.split_at(token_len);
        SecurityBufferRef::find_buffer_mut(message, BufferType::Token)?.write_data(token)?;
        write_writable_data(data, message)?;

        Ok(SecurityStatus::Ok)
    }

    #[instrument(level = "debug", ret, fields(state = ?self.state), skip(self))]
    fn decrypt_message(&mut self, message: &mut [SecurityBufferRef<'_>]) -> Result<DecryptionFlags> {
        self.ensure_message_protection_ready()?;
        trace!(encryption_params = ?self.encryption_params);

        let encrypted = collect_wrap_input(message)?;
        let cipher = self
            .encryption_params
            .encryption_type
            .as_ref()
            .unwrap_or(&DEFAULT_ENCRYPTION_TYPE)
            .cipher();

        let key = get_encryption_key(&self.encryption_params)?;
        let key_usage = self.encryption_params.sspi_decrypt_key_usage;

        let wrap_token = WrapToken::decode(encrypted.as_slice())?;
        self.validate_wrap_flags(wrap_token.flags)?;
        if wrap_token.seq_num != u64::from(self.remote_gss_seq_number) {
            return Err(Error::new(
                ErrorKind::OutOfSequence,
                format!(
                    "invalid PKU2U Wrap token sequence number: expected {}, got {}",
                    self.remote_gss_seq_number, wrap_token.seq_num
                ),
            ));
        }

        let decryption_flags = if wrap_token.flags & WRAP_SEALED == 0 {
            let aes_size = self.encryption_params.aes_size().ok_or_else(|| {
                Error::new(
                    ErrorKind::UnsupportedFunction,
                    "PKU2U integrity-only Wrap tokens require an AES session key",
                )
            })?;
            decrypt_integrity_only_wrap(&wrap_token, key.as_ref(), &aes_size, key_usage, message)?
        } else {
            decrypt_sealed_wrap(&wrap_token, key.as_ref(), key_usage, message, cipher.as_ref())?
        };
        self.remote_gss_seq_number = self.remote_gss_seq_number.wrapping_add(1);

        match self.state {
            Pku2uState::PubKeyAuth => {
                self.state = Pku2uState::Credentials;
            }
            Pku2uState::Credentials => {
                self.state = Pku2uState::Final;
            }
            _ => {}
        }

        Ok(decryption_flags)
    }

    #[instrument(level = "debug", ret, fields(state = ?self.state), skip(self))]
    fn query_context_sizes(&mut self) -> Result<ContextSizes> {
        Ok(ContextSizes {
            max_token: PACKAGE_INFO.max_token_len,
            max_signature: 28,
            block: 1,
            security_trailer: PKU2U_SECURITY_TRAILER.try_into()?,
        })
    }

    #[instrument(level = "debug", ret, fields(state = ?self.state), skip(self))]
    fn query_context_names(&mut self) -> Result<ContextNames> {
        if let Some(username) = &self.peer_name {
            return Ok(ContextNames {
                username: username.clone(),
            });
        }

        if let Some(identity_buffers) = &self.auth_identity {
            let identity =
                AuthIdentity::try_from(identity_buffers).map_err(|e| Error::new(ErrorKind::InvalidParameter, e))?;

            Ok(ContextNames {
                username: identity.username,
            })
        } else {
            Err(Error::new(
                ErrorKind::NoCredentials,
                String::from("Requested Names, but no credentials were provided"),
            ))
        }
    }

    #[instrument(level = "debug", ret, fields(state = ?self.state), skip(self))]
    fn query_context_package_info(&mut self) -> Result<PackageInfo> {
        crate::query_security_package_info(SecurityPackageType::Pku2u)
    }

    #[instrument(level = "debug", ret, fields(state = ?self.state), skip(self))]
    fn query_context_cert_trust_status(&mut self) -> Result<CertTrustStatus> {
        self.ensure_message_protection_ready()?;
        Ok(if self.peer_certificate_trusted {
            CertTrustStatus {
                error_status: CertTrustErrorStatus::NO_ERROR,
                info_status: CertTrustInfoStatus::IS_PEER_TRUSTED,
            }
        } else {
            CertTrustStatus {
                error_status: CertTrustErrorStatus::IS_UNTRUSTED_ROOT,
                info_status: CertTrustInfoStatus::empty(),
            }
        })
    }

    #[instrument(level = "debug", ret, fields(state = ?self.state), skip(self))]
    fn query_context_remote_cert(&mut self) -> Result<CertContext> {
        self.ensure_message_protection_ready()?;
        let certificate = self
            .peer_certificate
            .clone()
            .ok_or_else(|| Error::new(ErrorKind::CertificateUnknown, "PKU2U peer certificate is not available"))?;
        Ok(CertContext {
            encoding_type: CertEncodingType::X509AsnEncoding,
            raw_cert: picky_asn1_der::to_vec(&certificate)?,
            cert: certificate,
        })
    }

    #[instrument(level = "debug", fields(state = ?self.state), skip(self))]
    fn query_context_session_key(&self) -> Result<crate::SessionKeys> {
        let session_key = get_encryption_key(&self.encryption_params)?;

        Ok(crate::SessionKeys {
            session_key: session_key.clone(),
        })
    }

    fn change_password(&mut self, _: ChangePassword<'_>) -> Result<crate::generator::GeneratorChangePassword<'_>> {
        Err(Error::new(
            ErrorKind::UnsupportedFunction,
            "Pku2u does not support change pasword",
        ))
    }

    fn make_signature(
        &mut self,
        _flags: u32,
        message: &mut [SecurityBufferRef<'_>],
        sequence_number: u32,
    ) -> Result<()> {
        let data = SecurityBufferRef::buffers_of_type(message, BufferType::Data).fold(Vec::new(), |mut acc, buffer| {
            acc.extend_from_slice(buffer.data());
            acc
        });
        let signature = self.generate_mic(sequence_number.into(), &data)?;
        SecurityBufferRef::find_buffer_mut(message, BufferType::Token)?.write_data(&signature)
    }

    fn verify_signature(&mut self, message: &mut [SecurityBufferRef<'_>], sequence_number: u32) -> Result<u32> {
        let token = SecurityBufferRef::find_buffer(message, BufferType::Token)?
            .data()
            .to_vec();
        let data = SecurityBufferRef::buffers_of_type(message, BufferType::Data).fold(Vec::new(), |mut acc, buffer| {
            acc.extend_from_slice(buffer.data());
            acc
        });
        self.verify_mic(sequence_number.into(), &token, &data)?;

        Ok(0)
    }
}

impl SspiImpl for Pku2u {
    type CredentialsHandle = Option<AuthIdentityBuffers>;

    type AuthenticationData = AuthIdentity;

    #[instrument(level = "trace", ret, fields(state = ?self.state), skip(self))]
    fn acquire_credentials_handle_impl(
        &mut self,
        builder: crate::builders::FilledAcquireCredentialsHandle<'_, Self::CredentialsHandle, Self::AuthenticationData>,
    ) -> Result<AcquireCredentialsHandleResult<Self::CredentialsHandle>> {
        if builder.credential_use == CredentialUse::Outbound && builder.auth_data.is_none() {
            return Err(Error::new(
                ErrorKind::NoCredentials,
                String::from("The client must specify the auth data"),
            ));
        }

        self.auth_identity = builder.auth_data.cloned().map(AuthIdentityBuffers::from);

        Ok(AcquireCredentialsHandleResult {
            credentials_handle: self.auth_identity.clone(),
            expiry: None,
        })
    }

    #[instrument(level = "debug", ret, fields(state = ?self.state), skip(self, builder))]
    fn accept_security_context_impl<'a>(
        &'a mut self,
        builder: FilledAcceptSecurityContext<'a, Self::CredentialsHandle>,
    ) -> Result<GeneratorAcceptSecurityContext<'a>> {
        Ok(GeneratorAcceptSecurityContext::new(move |mut yield_point| async move {
            self.accept_security_context_impl(&mut yield_point, builder).await
        }))
    }

    fn initialize_security_context_impl<'ctx, 'b, 'g>(
        &'ctx mut self,
        builder: &'b mut crate::builders::FilledInitializeSecurityContext<'ctx, 'ctx, Self::CredentialsHandle>,
    ) -> Result<GeneratorInitSecurityContext<'g>>
    where
        'ctx: 'g,
        'b: 'g,
    {
        Ok(self.initialize_security_context_impl(builder).into())
    }
}

impl Pku2u {
    pub(crate) async fn accept_security_context_impl(
        &mut self,
        yield_point: &mut YieldPointLocal,
        builder: FilledAcceptSecurityContext<'_, <Self as SspiImpl>::CredentialsHandle>,
    ) -> Result<AcceptSecurityContextResult> {
        server::accept_security_context(self, yield_point, builder).await
    }

    #[instrument(ret, level = "debug", fields(state = ?self.state), skip_all)]
    pub(crate) fn initialize_security_context_impl(
        &mut self,
        builder: &mut crate::builders::FilledInitializeSecurityContext<'_, '_, <Self as SspiImpl>::CredentialsHandle>,
    ) -> Result<InitializeSecurityContextResult> {
        trace!(?builder);
        self.read_channel_bindings(builder.input.as_deref())?;

        let status = match self.state {
            Pku2uState::Negotiate => {
                let auth_scheme = Uuid::from_str(DEFAULT_NEGOEX_AUTH_SCHEME).unwrap();

                let mut mech_token = Vec::new();

                let snames = check_if_empty!(builder.target_name, "service target name is not provided")
                    .split('/')
                    .collect::<Vec<_>>();
                debug!(names = ?snames, "Service principal names");

                let nego = Nego::new(
                    MessageType::InitiatorNego,
                    self.conversation_id,
                    self.next_seq_number(),
                    self.negoex_random,
                    vec![auth_scheme],
                    vec![],
                );
                nego.encode(&mut mech_token)?;

                let exchange = Exchange::new(
                    MessageType::InitiatorMetaData,
                    self.conversation_id,
                    self.next_seq_number(),
                    auth_scheme,
                    picky_asn1_der::to_vec(&generate_pku2u_nego_req(&snames, &self.config)?)?,
                );
                exchange.encode(&mut mech_token)?;

                self.negoex_messages.extend_from_slice(&mech_token);

                let encoded_neg_token_init = picky_asn1_der::to_vec(&generate_neg_token_init(mech_token)?)?;

                let output_token = SecurityBuffer::find_buffer_mut(builder.output, BufferType::Token)?;
                output_token.buffer.write_all(&encoded_neg_token_init)?;

                self.state = Pku2uState::Preauthentication;

                SecurityStatus::ContinueNeeded
            }
            Pku2uState::Preauthentication => {
                let input = builder
                    .input
                    .as_ref()
                    .ok_or_else(|| Error::new(ErrorKind::InvalidToken, "Input buffers must be specified"))?;
                let input_token = SecurityBuffer::find_buffer(input, BufferType::Token)?;

                let neg_token_targ: NegTokenTarg1 = picky_asn1_der::from_bytes(&input_token.buffer)?;
                let buffer = neg_token_targ
                    .0
                    .response_token
                    .0
                    .ok_or_else(|| Error::new(ErrorKind::InvalidToken, "Missing response_token in NegTokenTarg"))?
                    .0
                    .0;

                self.negoex_messages.extend_from_slice(&buffer);

                let (acceptor_nego, acceptor_exchange_data) = decode_nego_message(&buffer, MessageType::AcceptorNego)?;
                trace!(?acceptor_nego, "NEGOEX ACCEPTOR NEGOTIATE");

                check_conversation_id!(acceptor_nego.header.conversation_id, self.conversation_id);
                check_sequence_number!(acceptor_nego.header.sequence_num, self.next_seq_number());

                // We support only one auth scheme. So the server must choose it otherwise it's an invalid behaviour
                if let Some(auth_scheme) = acceptor_nego.auth_schemes.first() {
                    if *auth_scheme == Uuid::from_str(DEFAULT_NEGOEX_AUTH_SCHEME).unwrap() {
                        self.auth_scheme = Some(*auth_scheme);
                    } else {
                        return Err(Error::new(
                            ErrorKind::InvalidToken,
                            format!(
                                "The server selected unsupported auth scheme {auth_scheme:?}. The only one supported auth scheme: {DEFAULT_NEGOEX_AUTH_SCHEME}"
                            ),
                        ));
                    }
                } else {
                    return Err(Error::new(
                        ErrorKind::InvalidToken,
                        "Server didn't send any auth scheme",
                    ));
                }

                let (acceptor_exchange, tail) =
                    decode_exchange_message(acceptor_exchange_data, MessageType::AcceptorMetaData)?;
                ensure_no_negoex_tail(tail)?;
                trace!(?acceptor_exchange, "NEGOEX ACCEPTOR EXCHANGE");

                check_conversation_id!(acceptor_exchange.header.conversation_id, self.conversation_id);
                check_sequence_number!(acceptor_exchange.header.sequence_num, self.next_seq_number());
                check_auth_scheme!(acceptor_exchange.auth_scheme, self.auth_scheme);
                let metadata: Pku2uNegoRep = picky_asn1_der::from_bytes(&acceptor_exchange.exchange)?;
                self.select_credential_for_metadata(&metadata.metadata.0.0)?;

                let mut mech_token = Vec::new();

                let snames = check_if_empty!(builder.target_name, "service target name is not provided")
                    .split('/')
                    .collect::<Vec<_>>();
                debug!(names = ?snames, "Service principal names");

                let next_seq_number = self.next_seq_number();
                let mut rng = StdRng::try_from_rng(&mut SysRng)?;
                let request_nonce = rng.next_u32();
                let request_nonce_bytes = request_nonce.to_be_bytes();
                self.request_nonce = Some(request_nonce);
                let kdc_req_body = generate_as_req_kdc_body(&GenerateAsReqOptions {
                    realm: WELLKNOWN_REALM,
                    username: &generate_as_req_username_from_certificate(&self.config.p2p_certificate)?,
                    cname_type: 0x80,
                    snames: &snames,
                    nonce: &request_nonce_bytes,
                    hostname: &self.config.client_hostname,
                    context_requirements: builder.context_requirements,
                })?;
                let private_key = self.config.private_key.clone();
                let pa_datas = generate_pa_datas_for_as_req(&mut GenerateAsPaDataOptions {
                    p2p_cert: self.config.p2p_certificate.clone(),
                    kdc_req_body: &kdc_req_body,
                    dh_parameters: self.dh_parameters.clone(),
                    sign_data: Box::new(move |data_to_sign| {
                        private_key.sign(data_to_sign).map_err(|err| {
                            Error::new(
                                ErrorKind::InternalError,
                                format!("Cannot calculate signer info signature: {err:?}"),
                            )
                        })
                    }),
                    with_pre_auth: true,
                    authenticator_nonce: request_nonce_bytes,
                })?;
                let as_req = generate_as_req(pa_datas, kdc_req_body);

                let exchange_data = picky_asn1_der::to_vec(&generate_neg(as_req, AS_REQ_TOKEN_ID))?;
                self.gss_api_messages.extend_from_slice(&exchange_data);

                let exchange = Exchange::new(
                    MessageType::ApRequest,
                    self.conversation_id,
                    next_seq_number,
                    check_if_empty!(self.auth_scheme, "auth scheme is not set"),
                    exchange_data,
                );
                exchange.encode(&mut mech_token)?;

                self.negoex_messages.extend_from_slice(&mech_token);

                let response_token = picky_asn1_der::to_vec(&generate_neg_token_targ(mech_token, false)?)?;

                let output_token = SecurityBuffer::find_buffer_mut(builder.output, BufferType::Token)?;
                output_token.buffer.write_all(&response_token)?;

                self.state = Pku2uState::AsExchange;

                SecurityStatus::ContinueNeeded
            }
            Pku2uState::AsExchange => {
                let input = builder
                    .input
                    .as_ref()
                    .ok_or_else(|| Error::new(ErrorKind::InvalidToken, "Input buffers must be specified"))?;
                let input_token = SecurityBuffer::find_buffer(input, BufferType::Token)?;

                let neg_token_targ: NegTokenTarg1 = picky_asn1_der::from_bytes(&input_token.buffer)?;
                let buffer = neg_token_targ
                    .0
                    .response_token
                    .0
                    .ok_or_else(|| Error::new(ErrorKind::InvalidToken, "Missing response_token in NegTokenTarg"))?
                    .0
                    .0;

                self.negoex_messages.extend_from_slice(&buffer);

                let (acceptor_exchange, tail) = decode_exchange_message(&buffer, MessageType::ApRequest)?;
                ensure_no_negoex_tail(tail)?;
                trace!(?acceptor_exchange, "NEGOEX ACCEPTOR EXCHANGE MESSAGE");

                check_conversation_id!(acceptor_exchange.header.conversation_id, self.conversation_id);
                check_sequence_number!(acceptor_exchange.header.sequence_num, self.next_seq_number());
                check_auth_scheme!(acceptor_exchange.auth_scheme, self.auth_scheme);

                self.gss_api_messages.extend_from_slice(&acceptor_exchange.exchange);

                let (as_rep, _): (picky_krb::data_types::KrbResult<AsRep>, _) =
                    extract_krb_result(&acceptor_exchange.exchange)?;
                let as_rep = as_rep.map_err(Error::from)?;

                let dh_rep_info = match extract_pa_pk_as_rep(&as_rep)? {
                    PaPkAsRep::DhInfo(dh) => dh.0,
                    PaPkAsRep::EncKeyPack(_) => {
                        return Err(Error::new(
                            ErrorKind::OperationNotSupported,
                            "encKeyPack is not supported for the PA-PK-AS-REP",
                        ));
                    }
                };

                let server_nonce = extract_server_nonce(&dh_rep_info)?;
                self.dh_parameters.server_nonce = Some(server_nonce);

                let signed_data: SignedData = picky_asn1_der::from_bytes(&dh_rep_info.dh_signed_data.0)?;

                let rsa_public_key = validate_server_p2p_certificate(&signed_data)?;
                validate_signed_data(&signed_data, &rsa_public_key)?;
                let server_certificate = extract_signing_certificate(&signed_data)?;
                validate_peer_p2p_certificate(&server_certificate, self.certificate_validation_time())?;
                if !self.config.trusted_server_certificates.is_empty()
                    && !self.config.trusted_server_certificates.contains(&server_certificate)
                {
                    return Err(Error::new(
                        ErrorKind::Pku2uCertFailure,
                        "PKU2U acceptor certificate is not trusted",
                    ));
                }
                self.peer_certificate_trusted = self.config.trusted_server_certificates.contains(&server_certificate);
                self.peer_certificate = Some(server_certificate);

                let public_key = extract_server_dh_public_key(&signed_data)?;
                self.dh_parameters.other_public_key = Some(public_key);

                self.encryption_params.encryption_type =
                    Some(CipherSuite::try_from(as_rep.0.enc_part.0.etype.0.0.as_slice())?);

                let session_key = generate_key(
                    check_if_empty!(self.dh_parameters.other_public_key.as_ref(), "dh public key is not set"),
                    &self.dh_parameters.private_key,
                    &self.dh_parameters.modulus,
                    Some(DhNonce {
                        client_nonce: check_if_empty!(
                            self.dh_parameters.client_nonce.as_ref(),
                            "dh client none is not set"
                        ),
                        server_nonce: check_if_empty!(
                            self.dh_parameters.server_nonce.as_ref(),
                            "dh server nonce is not set"
                        ),
                    }),
                    check_if_empty!(
                        self.encryption_params.encryption_type.as_ref(),
                        "encryption type is not set"
                    )
                    .cipher()
                    .as_ref(),
                )?;
                trace!(?session_key, "Session key generated from DH components");

                let (session_key, response_nonce) =
                    extract_session_key_and_nonce_from_as_rep(&as_rep, &session_key, &self.encryption_params)?;
                let request_nonce = self
                    .request_nonce
                    .take()
                    .ok_or_else(|| Error::new(ErrorKind::OutOfSequence, "PKU2U AS-REQ nonce is not set"))?;
                if response_nonce != request_nonce {
                    return Err(Error::new(
                        ErrorKind::MessageAltered,
                        format!("PKU2U AS-REP nonce mismatch: expected {request_nonce}, got {response_nonce}"),
                    ));
                }
                self.encryption_params.session_key = Some(session_key);

                let exchange_seq_number = self.next_seq_number();
                let verify_seq_number = self.next_seq_number();
                self.gss_seq_number = exchange_seq_number;

                let enc_type = self
                    .encryption_params
                    .encryption_type
                    .as_ref()
                    .unwrap_or(&DEFAULT_ENCRYPTION_TYPE);
                let checksum_suite = enc_type.cipher().checksum_type();
                let mut rand = StdRng::try_from_rng(&mut SysRng)?;
                let authenticator_sub_key = generate_random_symmetric_key(enc_type, &mut rand);
                let mut checksum_value = ChecksumValues::default();
                checksum_value.set_flags(builder.context_requirements.into());

                let authenticator = generate_authenticator(GenerateAuthenticatorOptions {
                    kdc_rep: &as_rep.0,
                    seq_num: Some(exchange_seq_number),
                    sub_key: Some(EncKey {
                        key_type: enc_type.clone(),
                        key_value: authenticator_sub_key.clone(),
                    }),
                    checksum: Some(ChecksumOptions {
                        checksum_type: AUTHENTICATOR_CHECKSUM_TYPE.to_vec(),
                        checksum_value,
                    }),
                    channel_bindings: self.channel_bindings.as_ref(),
                    extensions: vec![generate_authenticator_extension(
                        &authenticator_sub_key,
                        &self.gss_api_messages,
                        &checksum_suite,
                    )?],
                })?;

                let ap_req = generate_ap_req(
                    as_rep.0.ticket.0,
                    check_if_empty!(self.encryption_params.session_key.as_ref(), "session key is not set"),
                    &authenticator,
                    &self.encryption_params,
                    builder.context_requirements.into(),
                )?;

                let mut mech_token = Vec::new();

                let exchange = Exchange::new(
                    MessageType::ApRequest,
                    self.conversation_id,
                    exchange_seq_number,
                    check_if_empty!(self.auth_scheme, "auth_scheme is not set"),
                    picky_asn1_der::to_vec(&generate_neg(ap_req, AP_REQ_TOKEN_ID))?,
                );
                exchange.encode(&mut mech_token)?;

                exchange.encode(&mut self.negoex_messages)?;

                let verify = Verify::new(
                    MessageType::Verify,
                    self.conversation_id,
                    verify_seq_number,
                    check_if_empty!(self.auth_scheme, "auth_scheme is not set"),
                    u32::from(&checksum_suite),
                    checksum_suite
                        .hasher()
                        .checksum(&authenticator_sub_key, INITIATOR_SIGN, &self.negoex_messages)?,
                );
                verify.encode(&mut mech_token)?;

                verify.encode(&mut self.negoex_messages)?;

                let encoded_neg_token_targ = picky_asn1_der::to_vec(&generate_neg_token_targ(mech_token, false)?)?;

                let output_token = SecurityBuffer::find_buffer_mut(builder.output, BufferType::Token)?;
                output_token.buffer.write_all(&encoded_neg_token_targ)?;

                self.state = Pku2uState::ApExchange;

                SecurityStatus::ContinueNeeded
            }
            Pku2uState::ApExchange => {
                let input = builder
                    .input
                    .as_ref()
                    .ok_or_else(|| Error::new(ErrorKind::InvalidToken, "Input buffers must be specified"))?;
                let input_token = SecurityBuffer::find_buffer(input, BufferType::Token)?;

                let neg_token_targ: NegTokenTarg1 = picky_asn1_der::from_bytes(&input_token.buffer)?;

                let buffer = neg_token_targ
                    .0
                    .response_token
                    .0
                    .ok_or_else(|| Error::new(ErrorKind::InvalidToken, "Missing response_token in NegTokenTarg"))?
                    .0
                    .0;

                let (acceptor_exchange, acceptor_verify_data) =
                    decode_exchange_message(&buffer, MessageType::ApRequest)?;
                trace!(?acceptor_exchange, "NEGOEX ACCEPTOR EXCHANGE MESSAGE");

                check_conversation_id!(acceptor_exchange.header.conversation_id, self.conversation_id);
                check_sequence_number!(acceptor_exchange.header.sequence_num, self.next_seq_number());
                check_auth_scheme!(acceptor_exchange.auth_scheme, self.auth_scheme);

                let exchange_message_len = buffer.len() - acceptor_verify_data.len();
                self.negoex_messages.extend_from_slice(&buffer[0..exchange_message_len]);

                let (acceptor_verify, tail) = decode_verify_message(acceptor_verify_data)?;
                ensure_no_negoex_tail(tail)?;
                trace!(?acceptor_exchange, "NEGOEX ACCEPTOR VERIFY MESSAGE");

                check_conversation_id!(acceptor_verify.header.conversation_id, self.conversation_id);
                check_sequence_number!(acceptor_verify.header.sequence_num, self.next_seq_number());
                check_auth_scheme!(acceptor_verify.auth_scheme, self.auth_scheme);

                let (ap_rep, _): (ApRep, _) = extract_krb_rep(&acceptor_exchange.exchange)?;

                let ap_rep_enc_part = decrypt_ap_rep(
                    &ap_rep,
                    check_if_empty!(self.encryption_params.session_key.as_ref(), "session key is not set"),
                    &self.encryption_params,
                )?;
                let sub_session_key = extract_sub_session_key_from_ap_rep(&ap_rep_enc_part)?;
                self.remote_gss_seq_number = extract_seq_number_from_ap_rep(&ap_rep_enc_part)?;

                self.encryption_params.sub_session_key = Some(sub_session_key);

                let checksum_type: usize = acceptor_verify.checksum.checksum_type.try_into().map_err(|_| {
                    Error::new(
                        ErrorKind::InvalidToken,
                        "NEGOEX checksum type is too big to fit into usize",
                    )
                })?;
                let checksum_suite = ChecksumSuite::try_from(checksum_type)?;
                let expected_checksum_suite = self
                    .encryption_params
                    .encryption_type
                    .as_ref()
                    .unwrap_or(&DEFAULT_ENCRYPTION_TYPE)
                    .cipher()
                    .checksum_type();
                if checksum_suite != expected_checksum_suite {
                    return Err(Error::new(
                        ErrorKind::InvalidToken,
                        format!(
                            "invalid NEGOEX checksum type: expected {expected_checksum_suite:?}, got {checksum_suite:?}"
                        ),
                    ));
                }
                let acceptor_checksum = checksum_suite.hasher().checksum(
                    check_if_empty!(
                        self.encryption_params.sub_session_key.as_ref(),
                        "sub-session key is not set"
                    )
                    .as_ref(),
                    ACCEPTOR_SIGN,
                    &self.negoex_messages,
                )?;
                if acceptor_verify.checksum.checksum_value != acceptor_checksum {
                    return Err(Error::new(
                        ErrorKind::MessageAltered,
                        "bad verify message signature from server",
                    ));
                }

                self.state = Pku2uState::PubKeyAuth;

                SecurityStatus::Ok
            }
            _ => {
                return Err(Error::new(
                    ErrorKind::OutOfSequence,
                    format!("Got wrong PKU2U state: {:?}", self.state),
                ));
            }
        };

        trace!(output_buffers = ?builder.output);

        Ok(InitializeSecurityContextResult {
            status,
            flags: ClientResponseFlags::empty(),
            expiry: None,
        })
    }
}

impl SspiEx for Pku2u {
    #[instrument(level = "trace", ret, fields(state = ?self.state), skip(self))]
    fn custom_set_auth_identity(&mut self, identity: Self::AuthenticationData) -> Result<()> {
        self.auth_identity = Some(identity.into());

        Ok(())
    }

    fn verify_mic_token(&mut self, token: &[u8], data: &[u8], _: crate::private::Sealed) -> Result<()> {
        self.verify_mic(self.remote_gss_seq_number.into(), token, data)?;
        self.remote_gss_seq_number = self.remote_gss_seq_number.wrapping_add(1);
        Ok(())
    }

    fn generate_mic_token(&mut self, data: &[u8], _: crate::private::Sealed) -> Result<Vec<u8>> {
        let sequence_number = self.next_gss_seq_number();
        self.generate_mic(sequence_number.into(), data)
    }
}

#[cfg(feature = "__test-data")]
#[doc(hidden)]
pub fn fuzz_token(data: &[u8]) {
    use std::io::Cursor;

    use picky_krb::gss_api::{ApplicationTag0, GssApiNegInit, KrbMessage, MicToken};
    use picky_krb::messages::{ApReq, AsReq, KrbError};

    if let Ok(token) = picky_asn1_der::from_bytes::<ApplicationTag0<GssApiNegInit>>(data)
        && let Some(mech_token) = token.0.neg_token_init.0.mech_token.0
    {
        let mech_token = mech_token.0.0;
        if let Ok((_, tail)) = decode_nego_message(&mech_token, MessageType::InitiatorNego) {
            let _ = decode_exchange_message(tail, MessageType::InitiatorMetaData);
        }
        if let Ok((_, tail)) = decode_nego_message(&mech_token, MessageType::AcceptorNego) {
            let _ = decode_exchange_message(tail, MessageType::AcceptorMetaData);
        }
    }

    if let Ok(token) = picky_asn1_der::from_bytes::<NegTokenTarg1>(data)
        && let Some(response_token) = token.0.response_token.0
    {
        let response_token = response_token.0.0;
        if let Ok((_, tail)) = decode_exchange_message(&response_token, MessageType::ApRequest) {
            let _ = decode_verify_message(tail);
        }
    }

    let _ = extract_krb_result::<AsRep>(data);
    let _ = KrbMessage::<AsReq>::decode_application_krb_message(data);
    let _ = KrbMessage::<KrbError>::decode_application_krb_message(data);
    let _ = KrbMessage::<ApReq>::decode_application_krb_message(data);
    let _ = KrbMessage::<ApRep>::decode_application_krb_message(data);
    let _ = WrapToken::decode(Cursor::new(data));
    let _ = MicToken::decode(Cursor::new(data));
}
