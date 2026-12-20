//! Cloud & Proxmox host discovery integrations (Hetzner Cloud, DigitalOcean,
//! Proxmox VE, Vultr).
//!
//! API tokens are sealed at rest with the store master key bound to the
//! integration and owner (AAD `termoak:cloud:{id}:{owner_id}`) and are never
//! returned by the API (only their last 4 characters as a hint).

use rusqlite::params;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::Store;
use crate::error::{CoreError, Result};
use crate::time::now_ms;
use crate::{Id, new_id};

/// Supported cloud / hypervisor discovery providers.
pub const CLOUD_PROVIDERS: &[&str] = &["hetzner", "digitalocean", "proxmox", "vultr"];

/// Public metadata of a saved cloud integration (never contains the token).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CloudIntegration {
    pub id: Id,
    pub vault_id: Id,
    pub provider: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    pub default_user: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag_prefix: Option<String>,
    pub hint: String,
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
pub struct NewCloudIntegration<'a> {
    pub owner_id: Id,
    pub vault_id: Id,
    pub provider: &'a str,
    pub name: &'a str,
    pub endpoint: Option<&'a str>,
    pub default_user: &'a str,
    pub tag_prefix: Option<&'a str>,
    pub token: &'a str,
}

fn aad(id: Id, owner_id: Id) -> Vec<u8> {
    format!("termoak:cloud:{id}:{owner_id}").into_bytes()
}

fn hint(token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    chars[chars.len().saturating_sub(4)..].iter().collect()
}

fn parse_id(s: String) -> Result<Id> {
    s.parse()
        .map_err(|_| CoreError::Invalid(format!("invalid uuid: {s}")))
}

type RawRow = (
    String,
    String,
    String,
    String,
    Option<String>,
    String,
    Option<String>,
    Vec<u8>,
    String,
    Option<i64>,
    i64,
    Option<String>,
    i64,
    i64,
);

fn row_to_model(r: RawRow) -> Result<(CloudIntegration, Vec<u8>)> {
    Ok((
        CloudIntegration {
            id: parse_id(r.0)?,
            vault_id: parse_id(r.1)?,
            provider: r.2,
            name: r.3,
            endpoint: r.4,
            default_user: r.5,
            tag_prefix: r.6,
            hint: r.8,
            last_sync_at: r.9,
            last_count: r.10,
            last_error: r.11,
            created_at: r.12,
            updated_at: r.13,
        },
        r.7,
    ))
}

impl Store {
    pub async fn list_cloud_integrations(&self, owner_id: Id) -> Result<Vec<CloudIntegration>> {
        self.call(move |c, _| {
            let mut stmt = c.prepare(
                "SELECT id, vault_id, provider, name, endpoint, default_user, tag_prefix,
                        token_sealed, hint, last_sync_at, last_count, last_error, created_at, updated_at
                 FROM cloud_integrations
                 WHERE owner_id = ?1
                 ORDER BY created_at DESC",
            )?;
            let rows = stmt
                .query_map(params![owner_id.to_string()], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                        r.get(10)?,
                        r.get(11)?,
                        r.get(12)?,
                        r.get(13)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<RawRow>>>()?;
            rows.into_iter()
                .map(|r| Ok(row_to_model(r)?.0))
                .collect::<Result<Vec<_>>>()
        })
        .await
    }

    pub async fn cloud_integration_secret(
        &self,
        owner_id: Id,
        id: Id,
    ) -> Result<Option<CloudSecret>> {
        self.call(move |c, master| {
            let mut stmt = c.prepare(
                "SELECT id, vault_id, provider, name, endpoint, default_user, tag_prefix,
                        token_sealed, hint, last_sync_at, last_count, last_error, created_at, updated_at
                 FROM cloud_integrations
                 WHERE owner_id = ?1 AND id = ?2",
            )?;
            let mut rows = stmt.query_map(params![owner_id.to_string(), id.to_string()], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                    r.get(10)?,
                    r.get(11)?,
                    r.get(12)?,
                    r.get(13)?,
                ))
            })?;
            let Some(row) = rows.next() else {
                return Ok(None);
            };
            let (integration, blob) = row_to_model(row?)?;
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
        let name = input.name.trim().to_string();
        if name.is_empty() || name.chars().count() > 120 {
            return Err(CoreError::Invalid("invalid integration name".into()));
        }
        let token = input.token.trim();
        if token.is_empty() || token.len() > 2048 {
            return Err(CoreError::Invalid("invalid cloud API token".into()));
        }
        let endpoint = input
            .endpoint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.trim_end_matches('/').to_string());
        if provider == "proxmox" && endpoint.is_none() {
            return Err(CoreError::Invalid(
                "Proxmox requires an endpoint URL (e.g. https://pve.example.com:8006)".into(),
            ));
        }
        let default_user = {
            let u = input.default_user.trim();
            if u.is_empty() { "root" } else { u }.to_string()
        };
        let tag_prefix = input
            .tag_prefix
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let id = new_id();
        let owner_id = input.owner_id;
        let vault_id = input.vault_id;
        let sealed = self
            .master_key()
            .seal(token.as_bytes(), &aad(id, owner_id))?;
        let token_hint = hint(token);
        let now = now_ms();
        let out = CloudIntegration {
            id,
            vault_id,
            provider: provider.clone(),
            name: name.clone(),
            endpoint: endpoint.clone(),
            default_user: default_user.clone(),
            tag_prefix: tag_prefix.clone(),
            hint: token_hint.clone(),
            last_sync_at: None,
            last_count: 0,
            last_error: None,
            created_at: now,
            updated_at: now,
        };
        self.call(move |c, _| {
            c.execute(
                "INSERT INTO cloud_integrations
                 (id, owner_id, vault_id, provider, name, endpoint, default_user, tag_prefix,
                  token_sealed, hint, last_sync_at, last_count, last_error, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, 0, NULL, ?11, ?11)",
                params![
                    id.to_string(),
                    owner_id.to_string(),
                    vault_id.to_string(),
                    provider,
                    name,
                    endpoint,
                    default_user,
                    tag_prefix,
                    sealed,
                    token_hint,
                    now
                ],
            )?;
            Ok(())
        })
        .await?;
        Ok(out)
    }

    pub async fn record_cloud_sync(
        &self,
        owner_id: Id,
        id: Id,
        count: i64,
        error: Option<String>,
    ) -> Result<()> {
        let now = now_ms();
        self.call(move |c, _| {
            c.execute(
                "UPDATE cloud_integrations
                 SET last_sync_at = ?1, last_count = ?2, last_error = ?3, updated_at = ?1
                 WHERE owner_id = ?4 AND id = ?5",
                params![now, count, error, owner_id.to_string(), id.to_string()],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn delete_cloud_integration(&self, owner_id: Id, id: Id) -> Result<bool> {
        self.call(move |c, _| {
            let n = c.execute(
                "DELETE FROM cloud_integrations WHERE owner_id = ?1 AND id = ?2",
                params![owner_id.to_string(), id.to_string()],
            )?;
            Ok(n > 0)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::test_store;

    #[tokio::test]
    async fn cloud_integration_lifecycle_and_sealing() {
        let store = test_store();
        let owner = new_id();
        let vault = new_id();
        let created = store
            .create_cloud_integration(NewCloudIntegration {
                owner_id: owner,
                vault_id: vault,
                provider: "hetzner",
                name: "Hetzner EU",
                endpoint: None,
                default_user: "root",
                tag_prefix: Some("hetzner"),
                token: "hcloud-secret-9876",
            })
            .await
            .unwrap();
        assert_eq!(created.hint, "9876");
        assert_eq!(created.provider, "hetzner");

        let list = store.list_cloud_integrations(owner).await.unwrap();
        assert_eq!(list.len(), 1);
        let secret = store
            .cloud_integration_secret(owner, created.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(secret.token.as_str(), "hcloud-secret-9876");
        assert!(!format!("{secret:?}").contains("hcloud-secret"));

        store
            .record_cloud_sync(owner, created.id, 12, None)
            .await
            .unwrap();
        let updated = store.list_cloud_integrations(owner).await.unwrap();
        assert_eq!(updated[0].last_count, 12);
        assert!(updated[0].last_sync_at.is_some());

        assert!(store.delete_cloud_integration(owner, created.id).await.unwrap());
        assert!(store.list_cloud_integrations(owner).await.unwrap().is_empty());
    }
}
