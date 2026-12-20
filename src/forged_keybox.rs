//! Local forged Keybox generation from the device's own build information.

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DnType, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SerialNumber,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;

const RKP_PROVISIONING_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 30];
const SERIAL_LEN: usize = 16;
const LEAF_VALID_DAYS: i64 = 14;

#[derive(Debug, Clone)]
pub struct ForgeInputs {
    pub manufacturer: String,
    pub fingerprint: String,
    pub vb_hash: String,
    pub security_patch: u32,
    pub device_type: String,
    pub now_days: i64,
}

#[derive(Debug, Serialize)]
struct GeneratedInfo {
    manufacturer: String,
    fingerprint: String,
    vb_hash: String,
    security_patch: u32,
    device_type: String,
    certificates: usize,
    valid_days: i64,
}

enum CborValue {
    UInt(u64),
    Text(String),
    Map(Vec<(u8, CborValue)>),
}

fn cbor_head(major: u8, value: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    if value < 24 {
        out.push((major << 5) | value as u8);
    } else if value <= u8::MAX as u64 {
        out.push((major << 5) | 24);
        out.push(value as u8);
    } else if value <= u16::MAX as u64 {
        out.push((major << 5) | 25);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value <= u32::MAX as u64 {
        out.push((major << 5) | 26);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        out.push((major << 5) | 27);
        out.extend_from_slice(&value.to_be_bytes());
    }
    out
}

fn encode_cbor(value: &CborValue) -> Vec<u8> {
    match value {
        CborValue::UInt(value) => cbor_head(0, *value),
        CborValue::Text(value) => {
            let mut out = cbor_head(3, value.len() as u64);
            out.extend_from_slice(value.as_bytes());
            out
        }
        CborValue::Map(entries) => {
            debug_assert!(entries.windows(2).all(|pair| pair[0].0 < pair[1].0));
            let mut out = cbor_head(5, entries.len() as u64);
            for (key, value) in entries {
                out.extend_from_slice(&cbor_head(0, *key as u64));
                out.extend_from_slice(&encode_cbor(value));
            }
            out
        }
    }
}

fn rkp_provisioning_cbor(input: &ForgeInputs) -> Vec<u8> {
    let build_metadata = CborValue::Map(vec![
        (1, CborValue::Text("APPROVED".into())),
        (2, CborValue::Text(input.vb_hash.clone())),
        (3, CborValue::Text("APPROVED".into())),
        (4, CborValue::Text(input.fingerprint.clone())),
        (6, CborValue::Text(input.device_type.clone())),
    ]);
    encode_cbor(&CborValue::Map(vec![
        (1, CborValue::UInt(32)),
        (3, CborValue::Text(input.manufacturer.clone())),
        (5, build_metadata),
        (7, CborValue::UInt(input.security_patch as u64)),
        (8, CborValue::Text("green".into())),
    ]))
}

fn read_prop(name: &str) -> Option<String> {
    rsproperties::get::<String>(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn parse_security_patch(value: &str) -> Option<u32> {
    let digits: String = value.chars().filter(|ch| ch.is_ascii_digit()).collect();
    if digits.len() != 8 {
        return None;
    }
    let value = digits.parse::<u32>().ok()?;
    crate::local_rkp::is_valid_patch_level(value).then_some(value)
}

fn is_hex_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn current_unix_days() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| (duration.as_secs() / 86_400) as i64)
        .unwrap_or(0)
}

fn civil_from_days(days_since_epoch: i64) -> (i32, u8, u8) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    year += if month <= 2 { 1 } else { 0 };
    (year as i32, month as u8, day as u8)
}

fn set_validity(params: &mut CertificateParams, now_days: i64, before_days: i64, after_days: i64) {
    let before = civil_from_days(now_days - before_days);
    let after = civil_from_days(now_days + after_days);
    params.not_before = rcgen::date_time_ymd(before.0, before.1, before.2);
    params.not_after = rcgen::date_time_ymd(after.0, after.1, after.2);
}

fn random_serial() -> Result<(SerialNumber, Vec<u8>)> {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; SERIAL_LEN];
    rng.fill(&mut bytes).map_err(|_| anyhow!("cannot generate certificate serial"))?;
    // Keep the DER INTEGER positive and inside the 20-octet RFC 5280 limit.
    bytes[0] = (bytes[0] & 0x7f) | 0x01;
    let bytes = bytes.to_vec();
    Ok((SerialNumber::from(bytes.clone()), bytes))
}

fn new_params(serial: SerialNumber) -> Result<CertificateParams> {
    let mut params = CertificateParams::new(Vec::new())?;
    params.serial_number = Some(serial);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    Ok(params)
}

fn ca_key_usage() -> Vec<KeyUsagePurpose> {
    vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign]
}

fn leaf_key_usage() -> Vec<KeyUsagePurpose> {
    vec![KeyUsagePurpose::KeyCertSign]
}

pub fn generate_forged_keybox_xml(input: &ForgeInputs) -> Result<String> {
    if !is_hex_digest(&input.vb_hash) {
        bail!("vbmeta digest must be exactly 64 hexadecimal characters");
    }
    if input.manufacturer.is_empty() || input.fingerprint.is_empty() {
        bail!("local manufacturer and build fingerprint are required");
    }

    let root_serial = random_serial()?.0;
    let mut root_params = new_params(root_serial)?;
    root_params.distinguished_name.push(DnType::CountryName, "US");
    root_params.distinguished_name.push(DnType::OrganizationName, "Google LLC");
    root_params.distinguished_name.push(DnType::OrganizationalUnitName, "Android");
    root_params.distinguished_name.push(DnType::CommonName, "Key Attestation CA1");
    root_params.key_usages = ca_key_usage();
    set_validity(&mut root_params, input.now_days, 365, 3_650);
    let root_key = KeyPair::generate().context("cannot generate root key")?;
    let root_certificate = root_params.self_signed(&root_key)?;
    let root_issuer = Issuer::new(root_params, root_key);

    let ca2_serial = random_serial()?.0;
    let mut ca2_params = new_params(ca2_serial)?;
    ca2_params.distinguished_name.push(DnType::CommonName, "Droid CA2");
    ca2_params.distinguished_name.push(DnType::OrganizationName, "Google LLC");
    ca2_params.key_usages = ca_key_usage();
    ca2_params.use_authority_key_identifier_extension = true;
    set_validity(&mut ca2_params, input.now_days, 30, 900);
    let ca2_key = KeyPair::generate().context("cannot generate CA2 key")?;
    let ca2_certificate = ca2_params.signed_by(&ca2_key, &root_issuer)?;
    let ca2_issuer = Issuer::new(ca2_params, ca2_key);

    let ca3_serial = random_serial()?.0;
    let mut ca3_params = new_params(ca3_serial)?;
    ca3_params.distinguished_name.push(DnType::CommonName, "Droid CA3");
    ca3_params.distinguished_name.push(DnType::OrganizationName, "Google LLC");
    ca3_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ca3_params.use_authority_key_identifier_extension = true;
    set_validity(&mut ca3_params, input.now_days, 10, 60);
    let ca3_key = KeyPair::generate().context("cannot generate CA3 key")?;
    let ca3_certificate = ca3_params.signed_by(&ca3_key, &ca2_issuer)?;
    let ca3_issuer = Issuer::new(ca3_params, ca3_key);

    let (leaf_serial, leaf_serial_bytes) = random_serial()?;
    let mut leaf_params = new_params(leaf_serial)?;
    leaf_params.distinguished_name.push(DnType::CommonName, hex::encode(&leaf_serial_bytes));
    leaf_params.distinguished_name.push(DnType::OrganizationName, "TEE");
    leaf_params.key_usages = leaf_key_usage();
    leaf_params.use_authority_key_identifier_extension = true;
    leaf_params.custom_extensions.push(CustomExtension::from_oid_content(
        RKP_PROVISIONING_OID,
        rkp_provisioning_cbor(input),
    ));
    set_validity(&mut leaf_params, input.now_days, 1, LEAF_VALID_DAYS);
    let leaf_key = KeyPair::generate().context("cannot generate provisioning key")?;
    let leaf_certificate = leaf_params.signed_by(&leaf_key, &ca3_issuer)?;

    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
<AndroidAttestation>\n\
<NumberOfKeyboxes>1</NumberOfKeyboxes>\n\
<Keybox DeviceID=\"omk-forged-local\">\n\
<Key algorithm=\"ecdsa\">\n\
<PrivateKey format=\"pem\">{}</PrivateKey>\n\
<CertificateChain>\n\
<NumberOfCertificates>4</NumberOfCertificates>\n\
<Certificate format=\"pem\">{}</Certificate>\n\
<Certificate format=\"pem\">{}</Certificate>\n\
<Certificate format=\"pem\">{}</Certificate>\n\
<Certificate format=\"pem\">{}</Certificate>\n\
</CertificateChain>\n\
</Key>\n\
</Keybox>\n\
</AndroidAttestation>\n",
        leaf_key.serialize_pem(),
        leaf_certificate.pem(),
        ca3_certificate.pem(),
        ca2_certificate.pem(),
        root_certificate.pem()
    ))
}

fn collect_local_inputs() -> Result<ForgeInputs> {
    let config = crate::config::config().read().ok().map(|config| config.clone());
    let manufacturer = read_prop("ro.product.manufacturer")
        .or_else(|| config.as_ref().map(|config| config.device.manufacturer.clone()))
        .context("local manufacturer is unavailable")?;
    let fingerprint =
        read_prop("ro.build.fingerprint").context("local build fingerprint is unavailable")?;
    let vb_hash = read_prop("ro.boot.vbmeta.digest")
        .map(|value| value.to_ascii_lowercase())
        .filter(|value| is_hex_digest(value))
        .or_else(|| config.as_ref().map(|config| hex::encode(config.trust.vb_hash)))
        .context("local vbmeta digest is unavailable")?;
    let security_patch = read_prop("ro.build.version.security_patch")
        .and_then(|value| parse_security_patch(&value))
        .or_else(|| {
            config.as_ref().and_then(|config| parse_security_patch(&config.trust.security_patch))
        })
        .context("local security patch date is unavailable")?;
    let characteristics = read_prop("ro.build.characteristics").unwrap_or_default();
    let device_type = if characteristics.split(',').any(|part| part.eq_ignore_ascii_case("tablet"))
    {
        "TABLET"
    } else {
        "PHONE"
    };
    Ok(ForgeInputs {
        manufacturer,
        fingerprint,
        vb_hash,
        security_patch,
        device_type: device_type.to_string(),
        now_days: current_unix_days(),
    })
}

pub fn generate_local_forged_keybox() -> Result<String> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("generating a local forged Keybox requires root");
    }
    let input = collect_local_inputs()?;
    let xml = generate_forged_keybox_xml(&input)?;
    crate::keybox::install_forged_keybox_xml(xml.as_bytes())?;
    serde_json::to_string(&GeneratedInfo {
        manufacturer: input.manufacturer,
        fingerprint: input.fingerprint,
        vb_hash: input.vb_hash,
        security_patch: input.security_patch,
        device_type: input.device_type,
        certificates: 4,
        valid_days: LEAF_VALID_DAYS,
    })
    .context("cannot encode forged Keybox generation result")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_forge_generates_a_parseable_keybox() {
        let input = ForgeInputs {
            manufacturer: "Xiaomi".into(),
            fingerprint: "Redmi/test/test:16/TEST:user/release-keys".into(),
            vb_hash: "00".repeat(32),
            security_patch: 20_260_301,
            device_type: "PHONE".into(),
            now_days: 20_000,
        };
        let xml = generate_forged_keybox_xml(&input).unwrap();
        assert!(crate::keybox::KeyBox::from_xml_str(&xml).is_ok());
        assert!(xml.contains("NumberOfCertificates>4<"));
        assert!(xml.contains("BEGIN CERTIFICATE"));
        assert!(xml.contains("BEGIN PRIVATE KEY") || xml.contains("BEGIN EC PRIVATE KEY"));
    }
}
