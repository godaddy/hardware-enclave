// Copyright 2026 Jay Gowdy
// SPDX-License-Identifier: MIT

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use crate::internal::app_storage::StorageConfig;
pub use crate::internal::app_storage::WindowsSoftwareFallback;
use crate::types::AccessPolicy;

/// Default reverse-DNS prefix for keychain / Credential Manager entry names.
pub const DEFAULT_SERVICE_PREFIX: &str = "com.godaddy";

static SERVICE_PREFIX: OnceLock<String> = OnceLock::new();

/// Set the reverse-DNS prefix used for keychain service names (macOS) and
/// Credential Manager target names (Windows), e.g. `"com.example"`.
/// Defaults to [`DEFAULT_SERVICE_PREFIX`].
///
/// Call once at startup, before any key operation. Fails if the prefix is
/// invalid or was already set or used; changing it orphans existing keys.
pub fn set_service_prefix(prefix: impl Into<String>) -> crate::Result<()> {
    let prefix = prefix.into();
    let valid = !prefix.is_empty()
        && !prefix.starts_with('.')
        && !prefix.ends_with('.')
        && prefix
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_');
    if !valid {
        return Err(crate::Error::Config(format!(
            "invalid service prefix {prefix:?}"
        )));
    }
    SERVICE_PREFIX
        .set(prefix)
        .map_err(|_| crate::Error::Config("service prefix already set or in use".into()))
}

/// The active service prefix (see [`set_service_prefix`]).
pub fn service_prefix() -> &'static str {
    SERVICE_PREFIX.get_or_init(|| DEFAULT_SERVICE_PREFIX.to_string())
}

/// Platform-specific escape hatches. Use `PlatformConfig::Default` for the common case.
#[derive(Debug, Clone, Default)]
pub enum PlatformConfig {
    /// Auto-detect the platform and apply sensible defaults: no wrapping-key user-presence,
    /// no keychain access group, standard keys directory.
    #[default]
    Default,
    /// macOS-specific overrides. See [`MacOsConfig`].
    MacOs(MacOsConfig),
    /// Windows-specific overrides. See [`WindowsConfig`].
    Windows(WindowsConfig),
    /// Linux-specific overrides. See [`LinuxConfig`].
    Linux(LinuxConfig),
}

/// macOS-specific configuration overrides.
///
/// When using struct-update syntax (`..MacOsConfig::default()`), newly added
/// security-relevant fields will use their default values. Review the changelog
/// when updating the crate version to check for new fields.
#[derive(Debug, Clone)]
pub struct MacOsConfig {
    /// Protect the wrapping key with a `.userPresence` ACL (requires `keychain_access_group`
    /// and the `keychain-access-groups` entitlement). Each decrypt/sign will prompt once per
    /// `wrapping_key_cache_ttl`.
    pub wrapping_key_user_presence: bool,
    /// How long a loaded wrapping key may be reused without another LAContext prompt.
    /// `Duration::ZERO` means prompt on every operation.
    pub wrapping_key_cache_ttl: Duration,
    /// `<TEAMID>.<group>` access group. Requires keychain-access-groups entitlement.
    pub keychain_access_group: Option<String>,
    /// Extra WSL bridge discovery paths.
    pub extra_bridge_paths: Vec<String>,
}

impl Default for MacOsConfig {
    fn default() -> Self {
        Self {
            wrapping_key_user_presence: false,
            wrapping_key_cache_ttl: Duration::ZERO,
            keychain_access_group: None,
            extra_bridge_paths: Vec::new(),
        }
    }
}

/// Windows-specific configuration overrides.
///
/// When using struct-update syntax (`..WindowsConfig::default()`), newly added
/// security-relevant fields will use their default values. Review the changelog
/// when updating the crate version to check for new fields.
#[derive(Debug, Clone)]
pub struct WindowsConfig {
    /// Surface a Windows Hello biometric/PIN prompt at encrypt/decrypt time.
    /// When `false`, uses the legacy CryptUI password dialog.
    pub prefer_windows_hello_ux: bool,
    /// Whether a VM without a usable TPM may fall back to DPAPI-backed software keys.
    pub software_fallback: WindowsSoftwareFallback,
    /// Optional application-layer AES-256-GCM key applied around DPAPI when the
    /// software fallback is in use. Defeats automated DPAPI oracle tools that don't
    /// carry knowledge of this binary.
    pub dpapi_app_key: Option<[u8; 32]>,
}

impl Default for WindowsConfig {
    fn default() -> Self {
        Self {
            prefer_windows_hello_ux: false,
            software_fallback: WindowsSoftwareFallback::Disabled,
            dpapi_app_key: None,
        }
    }
}

/// Linux-specific configuration.
#[derive(Debug, Clone, Default)]
pub struct LinuxConfig {
    /// Force the software keyring backend, bypassing WSL bridge detection and TPM probing.
    pub force_keyring: bool,
    /// Additional paths to search for the Windows TPM bridge executable (WSL only).
    pub extra_bridge_paths: Vec<String>,
}

/// Configuration for all enclave handles created via factory functions.
#[derive(Debug, Clone)]
pub struct EnclaveConfig {
    /// Requested app identifier. The `-unsigned` suffix is applied automatically
    /// for unsigned binaries to prevent key namespace collisions.
    pub app_name: String,
    /// Default key label for factory-initialized keys.
    pub default_key_label: String,
    /// Default access policy for new keys. When None, the factory picks
    /// AccessPolicy::None for signed binaries and AccessPolicy::Any for unsigned.
    pub access_policy: Option<AccessPolicy>,
    /// Override key storage directory (default: platform default).
    pub keys_dir: Option<PathBuf>,
    /// Platform-specific overrides.
    pub platform: PlatformConfig,
}

impl EnclaveConfig {
    /// Create a config with sensible defaults. The binary's signing state is detected
    /// automatically; unsigned binaries get `-unsigned` appended to `app_name`.
    pub fn new(app_name: impl Into<String>, default_key_label: impl Into<String>) -> Self {
        Self {
            app_name: app_name.into(),
            default_key_label: default_key_label.into(),
            access_policy: None,
            keys_dir: None,
            platform: PlatformConfig::Default,
        }
    }

    /// Resolved effective app name (with -unsigned applied if needed).
    pub fn effective_app_name(&self) -> String {
        crate::internal::core::signing::ensure_safe_app_name(&self.app_name)
    }

    /// Resolved access policy: explicit override, or signed->None / unsigned->Any.
    pub fn resolved_access_policy(&self) -> AccessPolicy {
        self.access_policy.unwrap_or_else(|| {
            if crate::internal::core::signing::is_binary_signed() {
                AccessPolicy::None
            } else {
                AccessPolicy::Any
            }
        })
    }

    /// Build a StorageConfig for enclaveapp-app-storage.
    pub(crate) fn to_storage_config(&self) -> StorageConfig {
        let (
            wrapping_key_user_presence,
            wrapping_key_cache_ttl,
            keychain_access_group,
            extra_bridge_paths,
            force_keyring,
            prefer_windows_hello_ux,
            windows_software_fallback,
            dpapi_app_key,
        ) = match &self.platform {
            PlatformConfig::MacOs(m) => (
                m.wrapping_key_user_presence,
                m.wrapping_key_cache_ttl,
                m.keychain_access_group.clone(),
                m.extra_bridge_paths.clone(),
                false,
                false,
                WindowsSoftwareFallback::Disabled,
                None,
            ),
            PlatformConfig::Windows(w) => (
                false,
                Duration::ZERO,
                None,
                Vec::new(),
                false,
                w.prefer_windows_hello_ux,
                w.software_fallback,
                w.dpapi_app_key,
            ),
            PlatformConfig::Linux(l) => (
                false,
                Duration::ZERO,
                None,
                l.extra_bridge_paths.clone(),
                l.force_keyring,
                false,
                WindowsSoftwareFallback::Disabled,
                None,
            ),
            PlatformConfig::Default => (
                false,
                Duration::ZERO,
                None,
                Vec::new(),
                false,
                false,
                WindowsSoftwareFallback::Disabled,
                None,
            ),
        };

        StorageConfig {
            app_name: self.effective_app_name(),
            key_label: self.default_key_label.clone(),
            access_policy: self.resolved_access_policy(),
            extra_bridge_paths,
            keys_dir: self.keys_dir.clone(),
            force_keyring,
            wrapping_key_user_presence,
            wrapping_key_cache_ttl,
            keychain_access_group,
            prefer_windows_hello_ux,
            windows_software_fallback,
            dpapi_app_key,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_service_prefix_rejected_without_setting() {
        for bad in [
            "",
            ".com.example",
            "com.example.",
            "com/example",
            "com example",
        ] {
            assert!(set_service_prefix(bad).is_err(), "{bad:?}");
        }
        // Setting a valid prefix would poison the global for other tests, so
        // only the default is checked here.
        assert_eq!(service_prefix(), DEFAULT_SERVICE_PREFIX);
    }
}
