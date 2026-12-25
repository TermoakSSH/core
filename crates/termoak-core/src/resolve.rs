//! Host resolution: merges the settings inherited from its groups, fetches
//! the (decrypted) credentials and prepares the jump chain.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::Id;
use crate::error::{CoreError, Result};
use crate::model::{
    Entity, Group, Host, HostSettings, Identity, Network, NetworkSecret, ProxySettings, Snippet,
    SshKey,
};
use crate::store::{SecretUse, Store, VaultAccess};

/// Private key ready to use.
#[derive(Clone, Serialize, Deserialize)]
pub struct ResolvedKey {
    pub id: Id,
    pub label: String,
    pub private_key: String,
    pub passphrase: Option<String>,
    pub certificate: Option<String>,
    /// Security key details (0.7), when the key is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_key: Option<crate::model::SecurityKeyInfo>,
}

impl std::fmt::Debug for ResolvedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedKey")
            .field("id", &self.id)
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}

/// Host with everything needed to connect.
#[derive(Clone, Serialize, Deserialize)]
pub struct ResolvedHost {
    pub host: Host,
    /// Effective settings (groups + host).
    pub settings: HostSettings,
    pub port: u16,
    pub username: String,
    pub password: Option<String>,
    pub key: Option<ResolvedKey>,
    /// Preceding jumps, in order.
    pub jumps: Vec<ResolvedHost>,
    /// Resolved startup script.
    pub startup_script: Option<String>,
    /// Effective proxy (from the host or its groups), with its password.
    pub proxy: Option<ResolvedProxy>,
    /// Effective private network (`settings.network_id`, same vault), with
    /// its secret (empty for a Use-only member's local copy). Absent in
    /// data from cores before 0.7.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<ResolvedNetwork>,
    /// Name of the host's group (snippet built-in `{{group}}`, 0.7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_name: Option<String>,
    /// Some secret of this hop (host, identity, key, network) is end-to-end
    /// encrypted and could not be opened here (0.7 phase 5a): it resolved
    /// without it. The server needs a per-session unlock (or a team
    /// certificate); a client needs the vault unlocked.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub e2ee_locked: bool,
    /// Whose host certificates to trust for this hop (its vault's host CA,
    /// 0.8). `None`: known hosts only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ca: Option<crate::access::HostCaTrust>,
}

/// Private network ready to use (by the server's `termoak-netd`).
#[derive(Clone, Serialize, Deserialize)]
pub struct ResolvedNetwork {
    pub network: Network,
    #[serde(default)]
    pub secret: NetworkSecret,
}

impl std::fmt::Debug for ResolvedNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedNetwork")
            .field("id", &self.network.id)
            .field("name", &self.network.name)
            .field("kind", &self.network.kind)
            .field("secret", &self.secret)
            .finish()
    }
}

impl ResolvedHost {
    /// The network of the first connection to this host: the first jump's
    /// or, if it has none, the host's own (like the proxy). `None`: direct.
    pub fn first_hop_network_id(&self) -> Option<Id> {
        self.jumps
            .first()
            .and_then(|j| j.settings.network_id)
            .or(self.settings.network_id)
    }

    /// The resolved network of the first connection (see
    /// [`first_hop_network_id`](Self::first_hop_network_id)).
    pub fn first_hop_network(&self) -> Option<&ResolvedNetwork> {
        match self.jumps.first() {
            Some(j) if j.settings.network_id.is_some() => j.network.as_ref(),
            _ => self.network.as_ref(),
        }
    }

    /// The first host connected to: the first jump, or this host.
    pub fn first_hop(&self) -> &ResolvedHost {
        self.jumps.first().unwrap_or(self)
    }

    /// The snippet built-ins of this host (`{{host}}`, `{{user}}`...).
    pub fn template_context(&self) -> crate::template::TemplateContext {
        crate::template::TemplateContext {
            host: Some(self.host.address.clone()),
            label: Some(self.host.label.clone()),
            user: Some(self.username.clone()),
            port: Some(self.port),
            group: self.group_name.clone(),
            now: None,
        }
    }
}

/// Proxy ready to use.
#[derive(Clone, Serialize, Deserialize)]
pub struct ResolvedProxy {
    pub settings: ProxySettings,
    pub password: Option<String>,
}

impl std::fmt::Debug for ResolvedProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedProxy")
            .field("settings", &self.settings)
            .field("has_password", &self.password.is_some())
            .finish()
    }
}

impl std::fmt::Debug for ResolvedHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedHost")
            .field("host", &self.host.label)
            .field("address", &self.host.address)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("has_password", &self.password.is_some())
            .field("key", &self.key)
            .field("jumps", &self.jumps)
            .field("proxy", &self.proxy)
            .field("network", &self.network)
            .finish()
    }
}

impl ResolvedHost {
    /// Whether this host or one of its jumps resolved without an end-to-end
    /// encrypted secret.
    pub fn any_e2ee_locked(&self) -> bool {
        self.e2ee_locked || self.jumps.iter().any(|j| j.e2ee_locked)
    }

    /// Wipes the credentials (password, private key, passphrase, proxy
    /// password) of the host and its jumps from memory: just-in-time
    /// credentials of Use-only items are dropped once the connection is
    /// authenticated.
    pub fn zeroize_secrets(&mut self) {
        use zeroize::Zeroize;
        if let Some(p) = self.password.as_mut() {
            p.zeroize();
        }
        self.password = None;
        if let Some(k) = self.key.as_mut() {
            k.private_key.zeroize();
            if let Some(p) = k.passphrase.as_mut() {
                p.zeroize();
            }
        }
        self.key = None;
        if let Some(p) = self.proxy.as_mut().and_then(|p| p.password.as_mut()) {
            p.zeroize();
        }
        if let Some(p) = self.proxy.as_mut() {
            p.password = None;
        }
        if let Some(n) = self.network.as_mut() {
            n.secret.zeroize();
        }
        for j in &mut self.jumps {
            j.zeroize_secrets();
        }
    }
}

/// Credentials a device sends for one server connection to a host of an
/// end-to-end encrypted vault (per-session unlock). Kept in memory only
/// and wiped on drop.
#[derive(Clone, Default, Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct E2eeUnlock {
    /// The jumps and the host, each by id.
    pub hops: Vec<UnlockHop>,
}

/// One hop of an [`E2eeUnlock`].
#[derive(Clone, Default, Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct UnlockHop {
    #[zeroize(skip)]
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub host_id: Id,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub key: Option<UnlockKey>,
    #[serde(default)]
    pub proxy_password: Option<String>,
}

/// A private key of an [`UnlockHop`].
#[derive(Clone, Default, Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct UnlockKey {
    pub private_key: String,
    #[serde(default)]
    pub passphrase: Option<String>,
}

impl std::fmt::Debug for E2eeUnlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("E2eeUnlock")
            .field("hops", &self.hops.len())
            .finish()
    }
}

impl E2eeUnlock {
    /// Fills the hops that resolved without their end-to-end encrypted
    /// secret (only those: a server-readable credential is never replaced).
    pub fn apply(&self, resolved: &mut ResolvedHost) {
        let fill = |h: &mut ResolvedHost| {
            if !h.e2ee_locked {
                return;
            }
            let Some(u) = self.hops.iter().find(|u| u.host_id == h.host.id) else {
                return;
            };
            if h.password.is_none() {
                h.password = u.password.clone();
            }
            if h.key.is_none()
                && let Some(k) = &u.key
                && !k.private_key.trim().is_empty()
            {
                h.key = Some(ResolvedKey {
                    id: h.host.id,
                    label: "unlocked".into(),
                    private_key: k.private_key.clone(),
                    passphrase: k.passphrase.clone(),
                    certificate: None,
                    security_key: None,
                });
            }
            if let Some(p) = h.proxy.as_mut()
                && p.password.is_none()
            {
                p.password = u.proxy_password.clone();
            }
        };
        fill(resolved);
        for j in &mut resolved.jumps {
            fill(j);
        }
    }
}

/// Maximum depth of nested groups and of jumps.
const MAX_DEPTH: usize = 16;

/// Where the references of a host are looked up.
#[derive(Clone, Copy)]
enum Scope<'a> {
    /// Owner-based (a client's own store).
    Owner(Id),
    /// Same-vault rule: only items of this vault (`None`: rows without a
    /// vault); then, optionally, a fallback store (a client's device store,
    /// owner-based).
    Vault {
        vault: Option<Id>,
        fallback: Option<(&'a Store, Id)>,
    },
}

impl Store {
    /// A live entity in the scope; `None` if missing there. The flag tells
    /// whether it came from the fallback store.
    async fn scoped_get<T: Entity>(&self, scope: Scope<'_>, id: Id) -> Result<Option<(T, bool)>> {
        let found = match scope {
            Scope::Owner(owner) => match self.get::<T>(owner, id).await {
                Ok(r) => Some(r.data),
                Err(CoreError::NotFound(_)) => None,
                Err(e) => return Err(e),
            },
            Scope::Vault { vault, .. } => self.get_in_vault::<T>(vault, id).await?,
        };
        if let Some(d) = found {
            return Ok(Some((d, false)));
        }
        if let Scope::Vault {
            fallback: Some((store, owner)),
            ..
        } = scope
        {
            return match store.get::<T>(owner, id).await {
                Ok(r) => Ok(Some((r.data, true))),
                Err(CoreError::NotFound(_)) => Ok(None),
                Err(e) => Err(e),
            };
        }
        Ok(None)
    }

    /// The secret of an entity found with [`Store::scoped_get`]. Only called
    /// after the access to the whole scope was authorized.
    async fn scoped_secret<T: Entity>(
        &self,
        scope: Scope<'_>,
        id: Id,
        from_fallback: bool,
    ) -> Result<T::Secret> {
        match scope {
            Scope::Owner(owner) => self.secret::<T>(owner, id).await,
            Scope::Vault {
                fallback: Some((store, owner)),
                ..
            } if from_fallback => store.secret::<T>(owner, id).await,
            Scope::Vault { vault, .. } => self.secret_in_vault::<T>(vault, id).await,
        }
    }

    /// Effective settings of a host (without credentials).
    pub async fn effective_settings(&self, owner: Id, host: &Host) -> Result<HostSettings> {
        self.effective_scoped(Scope::Owner(owner), host).await
    }

    /// Effective settings of a host of `vault` (groups of the same vault
    /// only). Needs any access to the vault.
    pub async fn effective_settings_in(
        &self,
        access: &VaultAccess,
        vault: Id,
        host: &Host,
    ) -> Result<HostSettings> {
        access.require(vault, crate::model::VaultRole::ConnectOnly)?;
        self.effective_scoped(
            Scope::Vault {
                vault: Some(vault),
                fallback: None,
            },
            host,
        )
        .await
    }

    async fn effective_scoped(&self, scope: Scope<'_>, host: &Host) -> Result<HostSettings> {
        let mut chain: Vec<Group> = Vec::new();
        let mut seen = HashSet::new();
        let mut next = host.group_id;
        while let Some(gid) = next {
            if !seen.insert(gid) || chain.len() >= MAX_DEPTH {
                break;
            }
            match self.scoped_get::<Group>(scope, gid).await? {
                Some((g, _)) => {
                    next = g.parent_id;
                    chain.push(g);
                }
                None => break,
            }
        }
        let mut settings = HostSettings::default();
        for group in chain.iter().rev() {
            settings = settings.overlay(&group.settings);
        }
        Ok(settings.overlay(&host.settings))
    }

    /// Resolves a host and its jump chain.
    pub async fn resolve_host(&self, owner: Id, host_id: Id) -> Result<ResolvedHost> {
        self.resolve_scoped(Scope::Owner(owner), host_id).await
    }

    /// Resolves a host of a vault `access` reaches, for `purpose` (checked
    /// once with [`VaultAccess::authorize_secret`] for the host's vault).
    /// Every reference (groups, identity, key, jumps, snippet) is looked up
    /// in the same vault only: one outside it resolves as missing, so nobody
    /// can make the server use a key from a vault they cannot see.
    pub async fn resolve_in(
        &self,
        access: &VaultAccess,
        host_id: Id,
        purpose: SecretUse,
    ) -> Result<ResolvedHost> {
        self.resolve_in_with(access, host_id, purpose, None).await
    }

    /// [`resolve_in`](Self::resolve_in) with the credentials a device sent
    /// for this one connection (per-session unlock of an end-to-end
    /// encrypted vault, docs/E2EE-SSO-AUDIT.md §2.6): they fill the hops
    /// that resolved without their E2EE secret. A hop still without any
    /// credential (and no team certificate from the hook) fails with
    /// `e2ee_unlock_required` (`e2ee_vault` for just-in-time credentials).
    pub async fn resolve_in_with(
        &self,
        access: &VaultAccess,
        host_id: Id,
        purpose: SecretUse,
        unlock: Option<&E2eeUnlock>,
    ) -> Result<ResolvedHost> {
        let vault = self.vault_of::<Host>(access, host_id).await?;
        access.authorize_secret(vault, purpose)?;
        let mut resolved = self
            .resolve_scoped(
                Scope::Vault {
                    vault: Some(vault),
                    fallback: None,
                },
                host_id,
            )
            .await?;
        // Team policy: no private networks in this vault (0.7 phase 4b).
        if !access.networks_allowed(vault)
            && std::iter::once(&resolved)
                .chain(resolved.jumps.iter())
                .any(|h| h.settings.network_id.is_some())
        {
            return Err(CoreError::vault(
                crate::error::codes::NETWORKS_FORBIDDEN_BY_POLICY,
                "the team does not allow private networks in this vault",
            ));
        }
        if let Some(u) = unlock {
            u.apply(&mut resolved);
        }
        if let Some(hook) = self.resolve_hook() {
            hook.after_resolve(access, vault, purpose, &mut resolved)
                .await?;
        }
        let missing = std::iter::once(&resolved)
            .chain(resolved.jumps.iter())
            .any(|h| h.e2ee_locked && h.password.is_none() && h.key.is_none());
        if missing {
            return Err(if purpose == SecretUse::Credentials {
                CoreError::vault(
                    crate::error::codes::E2EE_VAULT,
                    "this vault is end-to-end encrypted: the server cannot hand out its secrets",
                )
            } else {
                CoreError::vault(
                    crate::error::codes::E2EE_UNLOCK_REQUIRED,
                    "this host's credentials are end-to-end encrypted: send them for this session from an unlocked device",
                )
            });
        }
        Ok(resolved)
    }

    /// Client side: resolves a host of this store's `vault` (same-vault
    /// rule), looking up missing references in `fallback` (the device
    /// store, owner-based). For a client's own data only: no access check.
    pub async fn resolve_local(
        &self,
        vault: Option<Id>,
        host_id: Id,
        fallback: Option<(&Store, Id)>,
    ) -> Result<ResolvedHost> {
        self.resolve_scoped(Scope::Vault { vault, fallback }, host_id)
            .await
    }

    async fn resolve_scoped(&self, scope: Scope<'_>, host_id: Id) -> Result<ResolvedHost> {
        let resolved = self.resolve_single(scope, host_id).await?;
        let mut jumps = Vec::new();
        if let Some(ids) = resolved.settings.jump_host_ids.clone() {
            if ids.len() > MAX_DEPTH {
                return Err(CoreError::Invalid("too many jumps".into()));
            }
            for jid in ids {
                if jid == host_id {
                    return Err(CoreError::Invalid(
                        "a host cannot jump through itself".into(),
                    ));
                }
                // A jump's own jumps are ignored: the chain is the one set by the final host.
                jumps.push(self.resolve_single(scope, jid).await?);
            }
        }
        Ok(ResolvedHost { jumps, ..resolved })
    }

    async fn resolve_single(&self, scope: Scope<'_>, host_id: Id) -> Result<ResolvedHost> {
        let (host, host_fb) = self
            .scoped_get::<Host>(scope, host_id)
            .await?
            .ok_or_else(|| CoreError::NotFound(format!("host {host_id}")))?;
        let settings = self.effective_scoped(scope, &host).await?;
        // End-to-end encrypted secrets that cannot be opened here resolve
        // as absent, and the hop says so (`e2ee_locked`).
        let mut locked = false;
        let host_secret = lenient(
            self.scoped_secret::<Host>(scope, host_id, host_fb).await,
            &mut locked,
        )?;

        let identity = match settings.identity_id {
            Some(iid) => match self.scoped_get::<Identity>(scope, iid).await? {
                Some((i, fb)) => Some((
                    i,
                    lenient(
                        self.scoped_secret::<Identity>(scope, iid, fb).await,
                        &mut locked,
                    )?,
                )),
                None => None,
            },
            None => None,
        };

        let username = settings
            .username
            .clone()
            .or_else(|| identity.as_ref().map(|(i, _)| i.username.clone()))
            .filter(|u| !u.trim().is_empty());
        // Telnet logs in at the host's own prompt: the username is optional
        // (empty: typed by hand).
        let username = match username {
            Some(u) => u,
            None if host.protocol.is_telnet() => String::new(),
            None => {
                return Err(CoreError::Invalid(format!(
                    "host \"{}\" has no username (not set directly, by a group or by an identity)",
                    host.label
                )));
            }
        };

        let password = host_secret
            .password
            .clone()
            .or_else(|| identity.as_ref().and_then(|(_, s)| s.password.clone()));

        let key_id = settings
            .key_id
            .or_else(|| identity.as_ref().and_then(|(i, _)| i.key_id));
        let key = match key_id {
            // Telnet has no keys.
            Some(_) if host.protocol.is_telnet() => None,
            Some(kid) => {
                let (meta, fb) = self
                    .scoped_get::<SshKey>(scope, kid)
                    .await?
                    .ok_or_else(|| CoreError::NotFound(format!("key {kid}")))?;
                let secret = lenient(
                    self.scoped_secret::<SshKey>(scope, kid, fb).await,
                    &mut locked,
                )?;
                secret.private_key.map(|private_key| ResolvedKey {
                    id: kid,
                    label: meta.label,
                    private_key,
                    passphrase: secret.passphrase,
                    certificate: meta.certificate,
                    security_key: meta.security_key,
                })
            }
            None => None,
        };

        let group_name = match host.group_id {
            Some(gid) => self
                .scoped_get::<Group>(scope, gid)
                .await?
                .map(|(g, _)| g.name),
            None => None,
        };

        // Startup snippets cannot ask: built-ins, defaults and first options
        // are filled, other tags stay as written (docs/SSH-PRO.md §7.3).
        let startup_script = match settings.startup_snippet_id {
            Some(sid) => self
                .scoped_get::<Snippet>(scope, sid)
                .await?
                .map(|(s, _)| s.script),
            None => None,
        };
        let port = settings.port.unwrap_or(host.protocol.default_port());
        let startup_script = startup_script.map(|script| {
            crate::template::render_startup(
                &script,
                &crate::template::TemplateContext {
                    host: Some(host.address.clone()),
                    label: Some(host.label.clone()),
                    user: Some(username.clone()),
                    port: Some(port),
                    group: group_name.clone(),
                    now: None,
                },
            )
        });

        let proxy = settings
            .proxy
            .clone()
            .filter(|p| !p.host.trim().is_empty() && p.port != 0)
            .map(|settings| ResolvedProxy {
                settings,
                password: host_secret.proxy_password.clone(),
            });

        // A host with a network never falls back to a direct connection:
        // a network missing from the vault is an error.
        let network = match settings.network_id {
            Some(nid) => {
                let (network, fb) =
                    self.scoped_get::<Network>(scope, nid)
                        .await?
                        .ok_or_else(|| {
                            CoreError::vault_detail(
                                crate::error::codes::NETWORK_NOT_FOUND,
                                format!(
                                    "host \"{}\" uses a private network that is not in its vault",
                                    host.label
                                ),
                                serde_json::json!({ "network_id": nid }),
                            )
                        })?;
                let secret = lenient(
                    self.scoped_secret::<Network>(scope, nid, fb).await,
                    &mut locked,
                )?;
                Some(ResolvedNetwork { network, secret })
            }
            None => None,
        };

        // Only the CA of the vault the host lives in vouches for it.
        let host_ca = match scope {
            Scope::Vault { vault: Some(v), .. } if !host_fb && host.protocol.is_ssh() => {
                self.host_ca_trust(v).await?
            }
            _ => None,
        };

        Ok(ResolvedHost {
            port,
            proxy,
            host_ca,
            network,
            group_name,
            host,
            settings,
            username,
            password,
            key,
            jumps: Vec::new(),
            startup_script,
            e2ee_locked: locked,
        })
    }
}

/// A secret that is end-to-end encrypted here resolves as empty and sets
/// `locked`; every other error stays an error.
fn lenient<S: Default>(r: Result<S>, locked: &mut bool) -> Result<S> {
    match r {
        Err(e) if e.vault_code() == Some(crate::error::codes::E2EE_LOCKED) => {
            *locked = true;
            Ok(S::default())
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use crate::model::*;
    use crate::store::test_store;
    use crate::{Id, new_id};

    #[tokio::test]
    async fn resolves_inheritance_and_credentials() {
        let store = test_store();
        let owner = new_id();
        let key = store
            .save(
                owner,
                SshKey {
                    id: Id::nil(),
                    label: "prod".into(),
                    algorithm: "ssh-ed25519".into(),
                    public_key: "ssh-ed25519 AAAA".into(),
                    fingerprint: "SHA256:x".into(),
                    comment: String::new(),
                    has_passphrase: false,
                    certificate: None,
                    security_key: None,
                },
                SecretUpdate::Set(SshKeySecret {
                    private_key: Some("PRIVATE".into()),
                    passphrase: None,
                }),
                None,
            )
            .await
            .unwrap();
        let ident = store
            .save(
                owner,
                Identity {
                    id: Id::nil(),
                    label: "deploy".into(),
                    username: "deploy".into(),
                    key_id: Some(key.data.id),
                },
                SecretUpdate::Keep,
                None,
            )
            .await
            .unwrap();
        let parent = store
            .save(
                owner,
                Group {
                    id: Id::nil(),
                    name: "prod".into(),
                    parent_id: None,
                    color: None,
                    settings: HostSettings {
                        port: Some(2222),
                        identity_id: Some(ident.data.id),
                        ..Default::default()
                    },
                },
                SecretUpdate::Keep,
                None,
            )
            .await
            .unwrap();
        let child = store
            .save(
                owner,
                Group {
                    id: Id::nil(),
                    name: "web".into(),
                    parent_id: Some(parent.data.id),
                    color: None,
                    settings: HostSettings::default(),
                },
                SecretUpdate::Keep,
                None,
            )
            .await
            .unwrap();
        let bastion = store
            .save(
                owner,
                Host {
                    id: Id::nil(),
                    label: "bastion".into(),
                    address: "bastion.example.com".into(),
                    group_id: Some(child.data.id),
                    tags: vec![],
                    settings: HostSettings::default(),
                    notes: String::new(),
                    color: None,
                    os: None,
                    os_version: None,
                    favorite: false,
                    protocol: HostProtocol::Ssh,
                    icon: None,
                },
                SecretUpdate::Keep,
                None,
            )
            .await
            .unwrap();
        let web = store
            .save(
                owner,
                Host {
                    id: Id::nil(),
                    label: "web1".into(),
                    address: "10.0.0.5".into(),
                    group_id: Some(child.data.id),
                    tags: vec![],
                    settings: HostSettings {
                        port: Some(22),
                        jump_host_ids: Some(vec![bastion.data.id]),
                        ..Default::default()
                    },
                    notes: String::new(),
                    color: None,
                    os: None,
                    os_version: None,
                    favorite: false,
                    protocol: HostProtocol::Ssh,
                    icon: None,
                },
                SecretUpdate::Set(HostSecret {
                    password: Some("pw".into()),
                    ..Default::default()
                }),
                None,
            )
            .await
            .unwrap();

        let r = store.resolve_host(owner, web.data.id).await.unwrap();
        assert_eq!(r.port, 22);
        assert_eq!(r.username, "deploy");
        assert_eq!(r.password.as_deref(), Some("pw"));
        assert_eq!(r.key.as_ref().unwrap().private_key, "PRIVATE");
        assert_eq!(r.jumps.len(), 1);
        assert_eq!(r.jumps[0].port, 2222);
        assert_eq!(r.jumps[0].host.label, "bastion");
    }

    #[tokio::test]
    async fn resolves_telnet_without_username_or_key() {
        let store = test_store();
        let owner = new_id();
        let mut host: Host = serde_json::from_value(serde_json::json!({
            "label": "switch", "address": "10.0.0.2", "protocol": "telnet",
            "settings": {"key_id": new_id()}
        }))
        .unwrap();
        host.id = Id::nil();
        let saved = store
            .save(
                owner,
                host,
                SecretUpdate::Set(HostSecret {
                    password: Some("pw".into()),
                    ..Default::default()
                }),
                None,
            )
            .await
            .unwrap();
        let r = store.resolve_host(owner, saved.data.id).await.unwrap();
        assert_eq!(r.port, 23);
        assert_eq!(r.username, "");
        assert_eq!(r.password.as_deref(), Some("pw"));
        assert!(r.key.is_none());
    }
}
