#![forbid(unsafe_code)]

//! Pure-Rust RFC 2104 HMAC-SHA256 device pairing, expiring named device registry, and revocation.

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use hexcore_ports::surface::wire::{decode_hex_32, encode_hex_32};
use hexcore_ports::verification::sha256_bytes;

use crate::registry_store::{load_registry, now_epoch_s, save_registry};
use crate::webauthn::{EnrolledPasskey, PendingWarrantChallenge};

const MAX_PENDING_CODES: usize = 8;
const MAX_PAIRED_DEVICES: usize = 32;
pub(crate) const MAX_PENDING_WARRANTS: usize = 16;
const MAX_FAILED_EXCHANGES: u32 = 5;
const LOCKOUT_WINDOW: Duration = Duration::from_secs(60);
const DEFAULT_DEVICE_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Reads `N` bytes from the kernel CSPRNG (`/dev/urandom`).
pub fn os_random<const N: usize>() -> std::io::Result<[u8; N]> {
    use std::io::Read;
    let mut buf = [0u8; N];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf)
}

/// Computes RFC 2104 `HMAC-SHA256(key, message)` in pure safe Rust.
#[must_use]
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        k_block[..32].copy_from_slice(&sha256_bytes(key));
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner_buf = Vec::with_capacity(64 + message.len());
    inner_buf.extend_from_slice(&ipad);
    inner_buf.extend_from_slice(message);
    let inner_hash = sha256_bytes(&inner_buf);
    let mut outer_buf = [0u8; 96];
    outer_buf[..64].copy_from_slice(&opad);
    outer_buf[64..].copy_from_slice(&inner_hash);
    sha256_bytes(&outer_buf)
}

/// Constant-time 32-byte digest comparison.
#[must_use]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[derive(Clone, Debug)]
struct PendingCode {
    code: String,
    expires_at: Instant,
}

/// Public summary of an active paired device session (`GET /api/v1/devices`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedDeviceSummary {
    pub subject: String,
    pub label: String,
    pub passkey_enrolled: bool,
    pub rp_id: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct PairedDeviceRecord {
    pub(crate) label: String,
    pub(crate) expires_epoch_s: u64,
    pub(crate) passkey: Option<EnrolledPasskey>,
}

/// Stateful pairing manager, persistent expiring device registry, and Passkey warrant verifier.
#[derive(Debug)]
pub struct PairingAuth {
    secret: [u8; 32],
    require_on_loopback: bool,
    pub(crate) device_ttl: Duration,
    registry_path: Option<PathBuf>,
    pub(crate) state: Mutex<AuthState>,
}

#[derive(Debug)]
pub(crate) struct AuthState {
    pub(crate) counter: u64,
    pending: VecDeque<PendingCode>,
    pub(crate) devices: BTreeMap<String, PairedDeviceRecord>,
    pub(crate) pending_warrants: VecDeque<PendingWarrantChallenge>,
    failures: u32,
    window_start: Instant,
}

impl PairingAuth {
    #[must_use]
    pub fn new(secret: [u8; 32], require_on_loopback: bool) -> Self {
        Self::with_device_ttl(secret, require_on_loopback, DEFAULT_DEVICE_TTL)
    }

    #[must_use]
    pub fn with_device_ttl(
        secret: [u8; 32],
        require_on_loopback: bool,
        device_ttl: Duration,
    ) -> Self {
        Self {
            secret,
            require_on_loopback,
            device_ttl,
            registry_path: None,
            state: Mutex::new(AuthState {
                counter: 1,
                pending: VecDeque::with_capacity(MAX_PENDING_CODES),
                devices: BTreeMap::new(),
                pending_warrants: VecDeque::with_capacity(MAX_PENDING_WARRANTS),
                failures: 0,
                window_start: Instant::now(),
            }),
        }
    }

    /// Creates a [`PairingAuth`] backed by an atomic `0600` device/Passkey registry file.
    pub fn with_persistence(
        secret: [u8; 32],
        require_on_loopback: bool,
        device_ttl: Duration,
        registry_path: PathBuf,
    ) -> Result<Self, String> {
        let (counter, devices) = load_registry(&registry_path)?;
        Ok(Self {
            secret,
            require_on_loopback,
            device_ttl,
            registry_path: Some(registry_path),
            state: Mutex::new(AuthState {
                counter,
                pending: VecDeque::with_capacity(MAX_PENDING_CODES),
                devices,
                pending_warrants: VecDeque::with_capacity(MAX_PENDING_WARRANTS),
                failures: 0,
                window_start: Instant::now(),
            }),
        })
    }

    pub(crate) fn persist_locked(&self, st: &AuthState) -> Result<(), String> {
        match self.registry_path {
            Some(ref path) => save_registry(path, st.counter, &st.devices),
            None => Ok(()),
        }
    }

    #[must_use]
    pub const fn require_on_loopback(&self) -> bool {
        self.require_on_loopback
    }

    /// Mints a short-lived 6-digit pairing code valid for `ttl`.
    #[must_use]
    pub fn mint_pair_code(&self, ttl: Duration) -> String {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let counter = guard.counter;
        guard.counter = counter.wrapping_add(1);
        let now = Instant::now();
        guard.pending.retain(|p| p.expires_at > now);
        if guard.pending.len() >= MAX_PENDING_CODES {
            guard.pending.pop_front();
        }
        let mut material = counter.to_le_bytes().to_vec();
        match os_random::<16>() {
            Ok(r) => material.extend_from_slice(&r),
            Err(_) => material.extend_from_slice(
                &std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos())
                    .to_le_bytes(),
            ),
        }
        let tag = hmac_sha256(&self.secret, &material);
        let num = u32::from_le_bytes([tag[0], tag[1], tag[2], tag[3]]) % 900_000 + 100_000;
        let code = format!("{num:06}");
        guard.pending.push_back(PendingCode {
            code: code.clone(),
            expires_at: now + ttl,
        });
        code
    }

    pub fn exchange_pair_code(&self, candidate: &str) -> Option<String> {
        self.exchange_pair_code_labeled(candidate, None)
    }

    /// Consumes a one-time pairing code, records `device_label` with bounded TTL, and returns token.
    pub fn exchange_pair_code_labeled(
        &self,
        candidate: &str,
        device_label: Option<&str>,
    ) -> Option<String> {
        let trimmed = candidate.trim();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if now.duration_since(guard.window_start) >= LOCKOUT_WINDOW {
            guard.window_start = now;
            guard.failures = 0;
        }
        if guard.failures >= MAX_FAILED_EXCHANGES {
            return None;
        }
        guard.pending.retain(|p| p.expires_at > now);
        let Some(pos) = guard.pending.iter().position(|p| p.code == trimmed) else {
            guard.failures += 1;
            return None;
        };
        guard.pending.remove(pos);
        let nonce = guard.counter;
        guard.counter = nonce.wrapping_add(1);
        let subject = format!("dev-{nonce}");
        let now_s = now_epoch_s();
        guard.devices.retain(|_, rec| rec.expires_epoch_s > now_s);
        if guard.devices.len() >= MAX_PAIRED_DEVICES
            && let Some(oldest_key) = guard
                .devices
                .iter()
                .min_by_key(|(_, rec)| rec.expires_epoch_s)
                .map(|(k, _)| k.clone())
        {
            guard.devices.remove(&oldest_key);
        }
        let label = device_label
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(
                || format!("Mobile Surface #{nonce}"),
                |s| s.chars().take(48).collect(),
            );
        let expires_epoch_s = if self.device_ttl.is_zero() {
            0
        } else {
            now_s.saturating_add(self.device_ttl.as_secs().max(1))
        };
        guard.devices.insert(
            subject.clone(),
            PairedDeviceRecord {
                label,
                expires_epoch_s,
                passkey: None,
            },
        );
        if let Err(err) = self.persist_locked(&guard) {
            eprintln!("hexcore surface-http: failed to persist paired device: {err}");
            guard.devices.remove(&subject);
            return None;
        }
        drop(guard);
        Some(self.sign_session_token(&subject))
    }

    #[must_use]
    pub fn sign_session_token(&self, subject: &str) -> String {
        let mac = hmac_sha256(&self.secret, subject.as_bytes());
        format!("hx1.{subject}.{}", encode_hex_32(&mac))
    }

    #[must_use]
    pub fn verify_session_token(&self, token: &str) -> bool {
        self.verify_session_subject(token).is_some()
    }

    /// Verifies `token` and returns its authenticated `subject` identifier if registered and unexpired.
    #[must_use]
    pub fn verify_session_subject(&self, token: &str) -> Option<String> {
        let trimmed = token.trim();
        let rest = trimmed.strip_prefix("hx1.")?;
        let (subject, mac_hex) = rest.rsplit_once('.')?;
        if subject.is_empty() {
            return None;
        }
        let provided = decode_hex_32(mac_hex).ok()?;
        let expected = hmac_sha256(&self.secret, subject.as_bytes());
        if !ct_eq_32(&provided, &expected) {
            return None;
        }
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let rec = guard.devices.get(subject)?;
        if now_epoch_s() >= rec.expires_epoch_s {
            return None;
        }
        Some(subject.to_owned())
    }

    /// Lists all active (non-expired, registered) paired devices.
    #[must_use]
    pub fn list_devices(&self) -> Vec<PairedDeviceSummary> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now_s = now_epoch_s();
        guard.devices.retain(|_, rec| rec.expires_epoch_s > now_s);
        guard
            .devices
            .iter()
            .map(|(subject, rec)| PairedDeviceSummary {
                subject: subject.clone(),
                label: rec.label.clone(),
                passkey_enrolled: rec.passkey.is_some(),
                rp_id: rec.passkey.as_ref().map(|pk| pk.rp_id.clone()),
            })
            .collect()
    }

    /// Revokes a paired device session immediately without rotating keys for other devices.
    pub fn revoke_device(&self, subject: &str) -> bool {
        let clean = subject.trim();
        if clean.is_empty() {
            return false;
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let existed = guard.devices.remove(clean).is_some();
        guard.pending_warrants.retain(|w| w.subject != clean);
        if existed && let Err(err) = self.persist_locked(&guard) {
            eprintln!("hexcore surface-http: failed to persist device revocation: {err}");
        }
        existed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_matches_rfc4231_test_vector_and_pairing_flows_once() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            encode_hex_32(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        let auth = PairingAuth::new([0x77; 32], true);
        let code = auth.mint_pair_code(Duration::from_secs(60));
        assert_eq!(code.len(), 6);

        let token = auth
            .exchange_pair_code_labeled(&code, Some("Pixel 11 Pro XL"))
            .expect("first exchange succeeds");
        assert!(auth.exchange_pair_code(&code).is_none());
        assert!(auth.verify_session_token(&token));
        assert_eq!(auth.list_devices().len(), 1);
        assert_eq!(auth.list_devices()[0].label, "Pixel 11 Pro XL");

        let subj = auth.verify_session_subject(&token).unwrap();
        assert!(auth.revoke_device(&subj));
        assert!(!auth.verify_session_token(&token));
        assert!(!auth.verify_session_token(
            "hx1.dev-1.0000000000000000000000000000000000000000000000000000000000000000"
        ));
    }

    #[test]
    fn failed_exchanges_lock_out_even_the_valid_code_and_ttl_expires_tokens() {
        let auth = PairingAuth::with_device_ttl([0x42; 32], true, Duration::ZERO);
        let exp_code = auth.mint_pair_code(Duration::from_secs(60));
        let exp_tok = auth.exchange_pair_code(&exp_code).expect("issue zero-ttl");
        assert!(
            !auth.verify_session_token(&exp_tok),
            "expired TTL must fail closed"
        );

        let auth2 = PairingAuth::new([0x42; 32], true);
        let code = auth2.mint_pair_code(Duration::from_secs(60));
        let wrong = if code == "100000" { "100001" } else { "100000" };
        for _ in 0..MAX_FAILED_EXCHANGES {
            assert!(auth2.exchange_pair_code(wrong).is_none());
        }
        assert!(auth2.exchange_pair_code(&code).is_none(), "locked out");
    }

    #[test]
    fn minted_codes_are_not_a_pure_function_of_secret_and_counter() {
        let a = PairingAuth::new([0x42; 32], true);
        let b = PairingAuth::new([0x42; 32], true);
        let same = (0..8)
            .filter(|_| {
                a.mint_pair_code(Duration::from_secs(1)) == b.mint_pair_code(Duration::from_secs(1))
            })
            .count();
        assert!(same < 8, "identical secret+counter must not repeat codes");
    }
}
