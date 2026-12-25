//! Cloud & Proxmox host discovery integrations (Hetzner Cloud, DigitalOcean,
//! Proxmox VE, Vultr).
//!
//! API tokens are sealed at rest with the store master key bound to the
//! integration and owner (AAD `termoak:cloud:{id}:{owner_id}`) and are never
//! returned by the API (only their last 4 characters as a hint). They are
//! deleted with the integration, its vault or its owner's account.

use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::Store;
use crate::error::{CoreError, Result};
use crate::time::now_ms;
use crate::{Id, new_id};

/// Supported cloud / hypervisor discovery providers.
pub const CLOUD_PROVIDERS: &[&str] = &["hetzner", "digitalocean", "proxmox", "vultr"];

/// Shortest and longest time between automatic syncs, in minutes.
pub const AUTO_SYNC_MINUTES: std::ops::RangeInclusive<i64> = 15..=10_080;

/// Public metadata of a saved cloud integration (never contains the token).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CloudIntegration {
    pub id: Uuid,
    pub vault_id: Uuid,
    /// `hetzner`, `digitalocean`, `vultr` or `proxmox`.
    pub provider: String,
    pub name: String,
    /// API URL (Proxmox).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// User of the hosts it creates.
    pub default_user: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag_prefix: Option<String>,
    /// Last 4 characters of the token.
    pub hint: String,
    /// Private network of the vault the API is reached through (Proxmox);
    /// the hosts it creates use it too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_id: Option<Uuid>,
    /// SHA-256 of the certificate to accept (Proxmox, self-signed), in
    /// lowercase hexadecimal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_fingerprint: Option<String>,
    /// Minutes between automatic syncs (0 = only by hand).
    #[serde(default)]
    pub auto_sync_minutes: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync_at: Option<i64>,
    pub last_count: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Decrypted credentials for running a sync against a cloud provider.
#[derive(Clone)]
pub struct CloudSecret {
    pub integration: CloudIntegration,
    pub token: Zeroizing<String>,
}

impl std::fmt::Debug for CloudSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudSecret")
            .field("integration", &self.integration)
            .field("token", &"***")
            .finish()
    }
}

/// Input to create a cloud integration.
#[derive(Clone, Copy)]
pub struct NewCloudIntegration<'a> {
    pub owner_id: Id,
    pub vault_id: Id,
    pub provider: &'a str,
    pub name: &'a str,
    pub endpoint: Option<&'a str>,
    pub default_user: &'a str,
    pub tag_prefix: Option<&'a str>,
    pub token: &'a str,
    pub network_id: Option<Id>,
    pub tls_fingerprint: Option<&'a str>,
    pub auto_sync_minutes: i64,
}

/// Changes to a cloud integration: `None` keeps the stored value, and an
/// empty text (or `Some(None)`) clears an optional one.
#[derive(Debug, Clone, Default)]
pub struct CloudIntegrationChanges {
    pub name: Option<String>,
    pub endpoint: Option<String>,
    pub default_user: Option<String>,
    pub tag_prefix: Option<String>,
    pub token: Option<Zeroizing<String>>,
    pub network_id: Option<Option<Id>>,
    pub tls_fingerprint: Option<String>,
    pub auto_sync_minutes: Option<i64>,
}

/// What the last sync wrote in the host of a server: a field is only
/// updated while the host still has this value (the user did not edit it).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncedFields {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub os_version: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// A server of the provider and the host it is in the vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudHost {
    pub external_id: String,
    pub host_id: Id,
    pub synced: SyncedFields,
    /// Since when the provider no longer lists it.
    pub missing_since: Option<i64>,
}

fn aad(id: Id, owner_id: Id) -> Vec<u8> {
    format!("termoak:cloud:{id}:{owner_id}").into_bytes()
}

fn hint(token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    chars[chars.len().saturating_sub(4)..].iter().collect()
}

fn parse_id(s: &str) -> Result<Id> {
    s.parse()
        .map_err(|_| CoreError::Invalid(format!("invalid uuid: {s}")))
}

fn optional(s: Option<&str>) -> Option<String> {
    s.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn clean_name(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 120 {
        return Err(CoreError::Invalid("invalid integration name".into()));
    }
    Ok(name.to_string())
}

fn clean_token(token: &str) -> Result<&str> {
    let token = token.trim();
    if token.is_empty() || token.len() > 2048 || token.chars().any(char::is_control) {
        return Err(CoreError::Invalid("invalid cloud API token".into()));
    }
    Ok(token)
}

fn clean_endpoint(provider: &str, endpoint: Option<&str>) -> Result<Option<String>> {
    if provider != "proxmox" {
        return Ok(None);
    }
    optional(endpoint)
        .map(|s| Some(s.trim_end_matches('/').to_string()))
        .ok_or_else(|| {
            CoreError::Invalid(
                "Proxmox requires an endpoint URL (e.g. https://pve.example.com:8006)".into(),
            )
        })
}

/// SHA-256 fingerprint as lowercase hexadecimal; accepts the `AA:BB:…` form
/// Proxmox shows.
fn clean_fingerprint(s: Option<&str>) -> Result<Option<String>> {
    let Some(s) = optional(s) else {
        return Ok(None);
    };
    let hex: String = s
        .chars()
        .filter(|c| !matches!(c, ':' | ' '))
        .collect::<String>()
        .to_ascii_lowercase();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CoreError::Invalid(
            "invalid certificate fingerprint (SHA-256 expected)".into(),
        ));
    }
    Ok(Some(hex))
}

fn clean_auto_sync(minutes: i64) -> Result<i64> {
    if minutes == 0 || AUTO_SYNC_MINUTES.contains(&minutes) {
        return Ok(minutes);
    }
    Err(CoreError::Invalid(format!(
        "automatic sync must be 0 (off) or {} to {} minutes",
        AUTO_SYNC_MINUTES.start(),
        AUTO_SYNC_MINUTES.end()
    )))
}

const COLUMNS: &str = "id, vault_id, provider, name, endpoint, default_user, tag_prefix, hint,
    network_id, tls_fingerprint, auto_sync_minutes, last_sync_at, last_count, last_error,
    created_at, updated_at";

fn to_model(r: &Row<'_>) -> rusqlite::Result<Result<CloudIntegration>> {
    let (id, vault): (String, String) = (r.get(0)?, r.get(1)?);
    let network: Option<String> = r.get(8)?;
    let ids = (|| {
        Ok((
            parse_id(&id)?,
            parse_id(&vault)?,
            network.as_deref().map(parse_id).transpose()?,
        ))
    })();
    let (id, vault_id, network_id) = match ids {
        Ok(ids) => ids,
        Err(e) => return Ok(Err(e)),
    };
    Ok(Ok(CloudIntegration {
        id,
        vault_id,
        provider: r.get(2)?,
        name: r.get(3)?,
        endpoint: r.get(4)?,
        default_user: r.get(5)?,
        tag_prefix: r.get(6)?,
        hint: r.get(7)?,
        network_id,
        tls_fingerprint: r.get(9)?,
        auto_sync_minutes: r.get(10)?,
        last_sync_at: r.get(11)?,
        last_count: r.get(12)?,
        last_error: r.get(13)?,
        created_at: r.get(14)?,
        updated_at: r.get(15)?,
    }))
}

fn load(c: &Connection, owner_id: Id, id: Id) -> Result<Option<CloudIntegration>> {
    c.query_row(
        &format!("SELECT {COLUMNS} FROM cloud_integrations WHERE owner_id = ?1 AND id = ?2"),
        params![owner_id.to_string(), id.to_string()],
        to_model,
    )
    .optional()?
    .transpose()
}

/// Deletes the integrations (with their tokens) whose `column` (`owner_id`
/// or `vault_id`) is `value`, inside the caller's transaction. Their hosts
/// stay in the vault.
pub(crate) fn delete_integrations_tx(
    conn: &Connection,
    column: &'static str,
    value: &str,
) -> Result<()> {
    conn.execute(
        &format!(
            "DELETE FROM cloud_hosts WHERE integration_id IN
             (SELECT id FROM cloud_integrations WHERE {column} = ?1)"
        ),
        [value],
    )?;
    conn.execute(
        &format!("DELETE FROM cloud_integrations WHERE {column} = ?1"),
        [value],
    )?;
    Ok(())
}

impl Store {
    pub async fn list_cloud_integrations(&self, owner_id: Id) -> Result<Vec<CloudIntegration>> {
        self.call(move |c, _| {
            let mut stmt = c.prepare(&format!(
                "SELECT {COLUMNS} FROM cloud_integrations
                 WHERE owner_id = ?1 ORDER BY created_at DESC"
            ))?;
            stmt.query_map([owner_id.to_string()], to_model)?
                .collect::<rusqlite::Result<Vec<_>>>()?
                .into_iter()
                .collect()
        })
        .await
    }

    pub async fn cloud_integration_secret(
        &self,
        owner_id: Id,
        id: Id,
    ) -> Result<Option<CloudSecret>> {
        self.call(move |c, master| {
            let Some(integration) = load(c, owner_id, id)? else {
                return Ok(None);
            };
            let blob: Vec<u8> = c.query_row(
                "SELECT token_sealed FROM cloud_integrations WHERE id = ?1",
                [id.to_string()],
                |r| r.get(0),
            )?;
            let plain = master.open(&blob, &aad(id, owner_id))?;
            let token = String::from_utf8(plain.to_vec())
                .map_err(|e| CoreError::Crypto(format!("cloud token utf8: {e}")))?;
            Ok(Some(CloudSecret {
                integration,
                token: Zeroizing::new(token),
            }))
        })
        .await
    }

    pub async fn create_cloud_integration(
        &self,
        input: NewCloudIntegration<'_>,
    ) -> Result<CloudIntegration> {
        let provider = input.provider.trim().to_lowercase();
        if !CLOUD_PROVIDERS.contains(&provider.as_str()) {
            return Err(CoreError::Invalid(format!(
                "unknown cloud provider: {provider}"
            )));
        }
        let token = clean_token(input.token)?;
        let id = new_id();
        let owner_id = input.owner_id;
        let sealed = self
            .master_key()
            .seal(token.as_bytes(), &aad(id, owner_id))?;
        let now = now_ms();
        let out = CloudIntegration {
            id,
            vault_id: input.vault_id,
            name: clean_name(input.name)?,
            endpoint: clean_endpoint(&provider, input.endpoint)?,
            default_user: optional(Some(input.default_user)).unwrap_or_else(|| "root".into()),
            tag_prefix: optional(input.tag_prefix),
            hint: hint(token),
            network_id: input.network_id,
            tls_fingerprint: clean_fingerprint(input.tls_fingerprint)?,
            auto_sync_minutes: clean_auto_sync(input.auto_sync_minutes)?,
            provider,
            last_sync_at: None,
            last_count: 0,
            last_error: None,
            created_at: now,
            updated_at: now,
        };
        let row = out.clone();
        self.call(move |c, _| {
            c.execute(
                "INSERT INTO cloud_integrations
                 (id, owner_id, vault_id, provider, name, endpoint, default_user, tag_prefix,
                  token_sealed, hint, network_id, tls_fingerprint, auto_sync_minutes,
                  last_count, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 0, ?14, ?14)",
                params![
                    row.id.to_string(),
                    owner_id.to_string(),
                    row.vault_id.to_string(),
                    row.provider,
                    row.name,
                    row.endpoint,
                    row.default_user,
                    row.tag_prefix,
                    sealed,
                    row.hint,
                    row.network_id.map(|n| n.to_string()),
                    row.tls_fingerprint,
                    row.auto_sync_minutes,
                    now
                ],
            )?;
            Ok(())
        })
        .await?;
        Ok(out)
    }

    /// Changes an integration; the token only when a new one is given.
    /// `None`: it does not exist (or is somebody else's).
    pub async fn update_cloud_integration(
        &self,
        owner_id: Id,
        id: Id,
        changes: CloudIntegrationChanges,
    ) -> Result<Option<CloudIntegration>> {
        self.call(move |c, master| {
            let tx = c.transaction()?;
            let Some(mut row) = load(&tx, owner_id, id)? else {
                return Ok(None);
            };
            if let Some(name) = &changes.name {
                row.name = clean_name(name)?;
            }
            if let Some(url) = &changes.endpoint {
                row.endpoint = clean_endpoint(&row.provider, Some(url))?;
            }
            if let Some(user) = &changes.default_user {
                row.default_user = optional(Some(user)).unwrap_or_else(|| "root".into());
            }
            if let Some(prefix) = &changes.tag_prefix {
                row.tag_prefix = optional(Some(prefix));
            }
            if let Some(network) = changes.network_id {
                row.network_id = network;
            }
            if let Some(fp) = &changes.tls_fingerprint {
                row.tls_fingerprint = clean_fingerprint(Some(fp))?;
            }
            if let Some(minutes) = changes.auto_sync_minutes {
                row.auto_sync_minutes = clean_auto_sync(minutes)?;
            }
            if let Some(token) = &changes.token {
                let token = clean_token(token)?;
                row.hint = hint(token);
                tx.execute(
                    "UPDATE cloud_integrations SET token_sealed = ?1 WHERE id = ?2",
                    params![
                        master.seal(token.as_bytes(), &aad(id, owner_id))?,
                        id.to_string()
                    ],
                )?;
            }
            row.updated_at = now_ms();
            tx.execute(
                "UPDATE cloud_integrations
                 SET name = ?1, endpoint = ?2, default_user = ?3, tag_prefix = ?4, hint = ?5,
                     network_id = ?6, tls_fingerprint = ?7, auto_sync_minutes = ?8,
                     updated_at = ?9
                 WHERE id = ?10",
                params![
                    row.name,
                    row.endpoint,
                    row.default_user,
                    row.tag_prefix,
                    row.hint,
                    row.network_id.map(|n| n.to_string()),
                    row.tls_fingerprint,
                    row.auto_sync_minutes,
                    row.updated_at,
                    id.to_string()
                ],
            )?;
            tx.commit()?;
            Ok(Some(row))
        })
        .await
    }

    /// Notes the result of a sync; an error keeps the last count.
    pub async fn record_cloud_sync(
        &self,
        owner_id: Id,
        id: Id,
        result: std::result::Result<i64, String>,
    ) -> Result<()> {
        let now = now_ms();
        let (count, error) = match result {
            Ok(n) => (Some(n), None),
            Err(e) => (None, Some(e.chars().take(500).collect::<String>())),
        };
        self.call(move |c, _| {
            c.execute(
                "UPDATE cloud_integrations
                 SET last_sync_at = ?1, last_count = IFNULL(?2, last_count), last_error = ?3
                 WHERE owner_id = ?4 AND id = ?5",
                params![now, count, error, owner_id.to_string(), id.to_string()],
            )?;
            Ok(())
        })
        .await
    }

    /// Integrations whose automatic sync is due: `(owner, integration)`,
    /// the longest waiting first.
    pub async fn due_cloud_integrations(&self, now: i64, limit: u32) -> Result<Vec<(Id, Id)>> {
        self.call(move |c, _| {
            let mut stmt = c.prepare(
                "SELECT owner_id, id FROM cloud_integrations
                 WHERE auto_sync_minutes > 0
                   AND IFNULL(last_sync_at, 0) + auto_sync_minutes * 60000 <= ?1
                 ORDER BY IFNULL(last_sync_at, 0) LIMIT ?2",
            )?;
            stmt.query_map(params![now, limit], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .iter()
            .map(|(owner, id)| Ok((parse_id(owner)?, parse_id(id)?)))
            .collect()
        })
        .await
    }

    /// The servers an integration already synced.
    pub async fn cloud_hosts(&self, integration: Id) -> Result<Vec<CloudHost>> {
        self.call(move |c, _| {
            let mut stmt = c.prepare(
                "SELECT external_id, host_id, synced, missing_since
                 FROM cloud_hosts WHERE integration_id = ?1",
            )?;
            stmt.query_map([integration.to_string()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .map(|(external_id, host, synced, missing_since)| {
                Ok(CloudHost {
                    external_id,
                    host_id: parse_id(&host)?,
                    synced: serde_json::from_str(&synced).unwrap_or_default(),
                    missing_since,
                })
            })
            .collect()
        })
        .await
    }

    /// Saves (or replaces) synced servers of an integration.
    pub async fn save_cloud_hosts(&self, integration: Id, hosts: Vec<CloudHost>) -> Result<()> {
        let now = now_ms();
        self.call(move |c, _| {
            let tx = c.transaction()?;
            for h in &hosts {
                tx.execute(
                    "INSERT OR REPLACE INTO cloud_hosts
                     (integration_id, external_id, host_id, synced, missing_since, updated_at)
                     SELECT ?1, ?2, ?3, ?4, ?5, ?6
                     WHERE EXISTS (SELECT 1 FROM cloud_integrations WHERE id = ?1)",
                    params![
                        integration.to_string(),
                        h.external_id,
                        h.host_id.to_string(),
                        serde_json::to_string(&h.synced).unwrap_or_default(),
                        h.missing_since,
                        now
                    ],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn delete_cloud_integration(&self, owner_id: Id, id: Id) -> Result<bool> {
        self.call(move |c, _| {
            let tx = c.transaction()?;
            let n = tx.execute(
                "DELETE FROM cloud_integrations WHERE owner_id = ?1 AND id = ?2",
                params![owner_id.to_string(), id.to_string()],
            )?;
            if n > 0 {
                tx.execute(
                    "DELETE FROM cloud_hosts WHERE integration_id = ?1",
                    [id.to_string()],
                )?;
            }
            tx.commit()?;
            Ok(n > 0)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::test_store;

    fn hetzner(owner: Id, vault: Id) -> NewCloudIntegration<'static> {
        NewCloudIntegration {
            owner_id: owner,
            vault_id: vault,
            provider: "hetzner",
            name: "Hetzner EU",
            endpoint: None,
            default_user: "root",
            tag_prefix: Some("hetzner"),
            token: "hcloud-secret-9876",
            network_id: None,
            tls_fingerprint: None,
            auto_sync_minutes: 0,
        }
    }

    async fn rows(store: &Store, table: &'static str) -> i64 {
        store
            .call(move |c, _| {
                Ok(c.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))?)
            })
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn cloud_integration_lifecycle_and_sealing() {
        let store = test_store();
        let owner = new_id();
        let vault = new_id();
        let created = store
            .create_cloud_integration(hetzner(owner, vault))
            .await
            .unwrap();
        assert_eq!(created.hint, "9876");
        assert_eq!(created.provider, "hetzner");

        let list = store.list_cloud_integrations(owner).await.unwrap();
        assert_eq!(list, vec![created.clone()]);
        let secret = store
            .cloud_integration_secret(owner, created.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(secret.token.as_str(), "hcloud-secret-9876");
        assert!(!format!("{secret:?}").contains("hcloud-secret"));

        store
            .record_cloud_sync(owner, created.id, Ok(12))
            .await
            .unwrap();
        store
            .record_cloud_sync(owner, created.id, Err("401".into()))
            .await
            .unwrap();
        let updated = store.list_cloud_integrations(owner).await.unwrap();
        assert_eq!(updated[0].last_count, 12);
        assert_eq!(updated[0].last_error.as_deref(), Some("401"));
        assert!(updated[0].last_sync_at.is_some());

        assert!(
            store
                .delete_cloud_integration(owner, created.id)
                .await
                .unwrap()
        );
        assert!(
            store
                .list_cloud_integrations(owner)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn cloud_integration_changes() {
        let store = test_store();
        let (owner, vault) = (new_id(), new_id());
        let it = store
            .create_cloud_integration(hetzner(owner, vault))
            .await
            .unwrap();
        let network = new_id();
        let changed = store
            .update_cloud_integration(
                owner,
                it.id,
                CloudIntegrationChanges {
                    name: Some("Renamed".into()),
                    tag_prefix: Some(String::new()),
                    token: Some(Zeroizing::new("other-1234".into())),
                    network_id: Some(Some(network)),
                    tls_fingerprint: Some("AB:".repeat(31) + "AB"),
                    auto_sync_minutes: Some(60),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(changed.name, "Renamed");
        assert_eq!(changed.tag_prefix, None);
        assert_eq!(changed.hint, "1234");
        assert_eq!(changed.default_user, "root");
        assert_eq!(changed.network_id, Some(network));
        assert_eq!(changed.tls_fingerprint, Some("ab".repeat(32)));
        let secret = store
            .cloud_integration_secret(owner, it.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(secret.token.as_str(), "other-1234");
        assert_eq!(secret.integration, changed);

        // Somebody else's, and invalid values.
        let other = store
            .update_cloud_integration(new_id(), it.id, Default::default())
            .await
            .unwrap();
        assert!(other.is_none());
        for bad in [
            CloudIntegrationChanges {
                auto_sync_minutes: Some(1),
                ..Default::default()
            },
            CloudIntegrationChanges {
                tls_fingerprint: Some("abc".into()),
                ..Default::default()
            },
        ] {
            assert!(
                store
                    .update_cloud_integration(owner, it.id, bad)
                    .await
                    .is_err()
            );
        }

        // Automatic syncs: due at once, then not until the hour passes.
        let now = now_ms();
        let due = store.due_cloud_integrations(now, 10).await.unwrap();
        assert_eq!(due, vec![(owner, it.id)]);
        store.record_cloud_sync(owner, it.id, Ok(1)).await.unwrap();
        let due = store.due_cloud_integrations(now, 10).await.unwrap();
        assert!(due.is_empty());
        let later = now_ms() + 61 * 60_000;
        assert_eq!(
            store.due_cloud_integrations(later, 10).await.unwrap().len(),
            1
        );
    }

    #[tokio::test]
    async fn tokens_go_with_the_account_and_the_vault() {
        let store = test_store();
        let user = store
            .create_user("cloud@example.com", "Cloud", "correct horse battery", false)
            .await
            .unwrap();
        let it = store
            .create_cloud_integration(hetzner(user.id, user.id))
            .await
            .unwrap();
        let host = CloudHost {
            external_id: "42".into(),
            host_id: new_id(),
            synced: SyncedFields {
                label: "web".into(),
                ..Default::default()
            },
            missing_since: None,
        };
        store
            .save_cloud_hosts(it.id, vec![host.clone()])
            .await
            .unwrap();
        assert_eq!(store.cloud_hosts(it.id).await.unwrap(), vec![host]);
        store.delete_user(user.id).await.unwrap();
        assert_eq!(rows(&store, "cloud_integrations").await, 0);
        assert_eq!(rows(&store, "cloud_hosts").await, 0);
    }
}
