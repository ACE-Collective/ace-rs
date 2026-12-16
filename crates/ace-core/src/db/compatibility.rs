//! One declaration per build. A client entry promises startup, reads and writes
//! across a restart. List extra versions only alongside mixed-build tests.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{MIGRATOR, latest_migration};

pub const CLIENTS: &[&str] = &[
    "core",
    "web",
    "ai",
    "scheduler",
    "collectors",
    "hunts",
    "exports",
    "reporting",
    "operator",
];

/// The compiled contract, or a validated declaration from another image.
#[derive(Clone, Debug, Serialize)]
#[serde(transparent)]
pub struct Compatibility(Declaration);

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Declaration {
    version: u8,
    target: i64,
    #[serde(deserialize_with = "unique_map")]
    clients: BTreeMap<String, Vec<i64>>,
    #[serde(deserialize_with = "unique_map")]
    checksums: BTreeMap<i64, String>,
}

// BTreeMap's default decoder would keep only the last value for a key.
fn unique_map<'de, K, V, D>(decoder: D) -> Result<BTreeMap<K, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    struct Unique<K, V>(std::marker::PhantomData<(K, V)>);

    impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> serde::de::Visitor<'de> for Unique<K, V> {
        type Value = BTreeMap<K, V>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a map with unique keys")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut entries: A,
        ) -> Result<Self::Value, A::Error> {
            let mut result = BTreeMap::new();
            while let Some((key, value)) = entries.next_entry()? {
                if result.insert(key, value).is_some() {
                    return Err(serde::de::Error::custom("duplicate declaration key"));
                }
            }
            Ok(result)
        }
    }

    decoder.deserialize_map(Unique(std::marker::PhantomData))
}

impl Compatibility {
    pub fn build() -> Self {
        Self::exact(latest_migration())
    }

    fn exact(target: i64) -> Self {
        Self(Declaration {
            version: 1,
            target,
            clients: CLIENTS
                .iter()
                .map(|&client| (client.to_owned(), vec![target]))
                .collect(),
            checksums: MIGRATOR
                .iter()
                .take_while(|m| m.version <= target)
                .map(|m| (m.version, hex::encode(&m.checksum)))
                .collect(),
        })
    }

    /// For release planning only. A pre-contract image needs a trusted target
    /// in this checkout's migration chain. A malformed document never falls back.
    pub fn for_release(declaration: Option<&[u8]>, pinned: Option<i64>) -> Option<Self> {
        let Some(json) = declaration else {
            let target = pinned?;
            return MIGRATOR
                .iter()
                .any(|m| m.version == target)
                .then(|| Self::exact(target));
        };
        let contract: Declaration = serde_json::from_slice(json).ok()?;
        if contract.version != 1
            || pinned.is_some_and(|target| target != contract.target)
            || !contract.checksums.contains_key(&contract.target)
            || !MIGRATOR
                .iter()
                .take(contract.checksums.len())
                .map(|m| (m.version, hex::encode(&m.checksum)))
                .eq(contract
                    .checksums
                    .iter()
                    .map(|(&version, sum)| (version, sum.clone())))
            || CLIENTS
                .iter()
                .any(|&name| !contract.clients.contains_key(name))
            || contract.clients.values().any(|allowed| {
                !allowed.contains(&contract.target)
                    || allowed
                        .iter()
                        .any(|version| !contract.checksums.contains_key(version))
            })
        {
            return None;
        }
        Some(Self(contract))
    }

    pub fn target(&self) -> i64 {
        self.0.target
    }

    pub(super) fn checksums(&self) -> &BTreeMap<i64, String> {
        &self.0.checksums
    }

    pub fn supports(&self, client: &str, schema: i64) -> bool {
        CLIENTS.contains(&client)
            && self
                .0
                .clients
                .get(client)
                .is_some_and(|versions| versions.contains(&schema))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TestDb;
    use crate::{Db, cache, queue};

    #[test]
    fn only_a_known_legacy_target_can_substitute_for_a_missing_contract() {
        assert!(
            Compatibility::for_release(None, Some(118))
                .is_some_and(|legacy| legacy.supports("web", 118)
                    && !legacy.supports("web", 119)
                    && !legacy.supports("unknown", 118))
        );
        assert!(Compatibility::for_release(None, None).is_none());
        assert!(Compatibility::for_release(None, Some(0)).is_none());
        assert!(Compatibility::for_release(None, Some(i64::MAX)).is_none());
        let mut contract = serde_json::to_value(Compatibility::exact(118)).unwrap();
        let read = |value: &serde_json::Value| {
            Compatibility::for_release(Some(&serde_json::to_vec(value).unwrap()), Some(118))
        };
        assert!(read(&contract).is_some());
        let mut unknown = serde_json::to_value(Compatibility::build()).unwrap();
        let version = latest_migration() + 1;
        unknown["checksums"][version.to_string()] = "00".repeat(48).into();
        unknown["clients"]["web"] = serde_json::json!([latest_migration(), version]);
        assert!(
            Compatibility::for_release(Some(&serde_json::to_vec(&unknown).unwrap()), None)
                .is_none()
        );
        contract["version"] = 2.into();
        assert!(read(&contract).is_none());
        contract["version"] = 1.into();
        assert!(
            Compatibility::for_release(Some(&serde_json::to_vec(&contract).unwrap()), Some(119))
                .is_none()
        );
        contract["checksums"]["1"] = "00".repeat(48).into();
        assert!(read(&contract).is_none());
    }

    #[test]
    fn release_declarations_reject_duplicate_clients_and_checksums() {
        let json = serde_json::to_string(&Compatibility::exact(119)).unwrap();
        let clients = json.replace(r#""web":[119]"#, r#""web":[119],"web":[118,119]"#);
        let checksums = json.replace(r#""1":"#, r#""1":"wrong","1":"#);
        for duplicate in [clients, checksums] {
            assert_ne!(duplicate, json);
            assert!(Compatibility::for_release(Some(duplicate.as_bytes()), Some(119)).is_none());
        }
    }

    #[test]
    fn every_client_must_include_the_target_and_only_versions_with_checksums() {
        let contract = Compatibility::exact(118);
        for versions in [None, Some(vec![117]), Some(vec![118, 119])] {
            let mut invalid = contract.clone();
            if let Some(allowed) = versions {
                invalid.0.clients.insert("web".into(), allowed);
            } else {
                invalid.0.clients.remove("web");
            }
            let json = serde_json::to_vec(&invalid).unwrap();
            assert!(Compatibility::for_release(Some(&json), Some(118)).is_none());
        }
    }

    #[tokio::test]
    async fn web_restarts_across_an_additive_migration_and_an_image_rollback() {
        let test = TestDb::empty().await.unwrap();
        let pool = test.db().pool();
        MIGRATOR.run_to(118, pool).await.unwrap();
        // Closing the session releases the advisory lock before the next repair.
        let mut conn = pool.acquire().await.unwrap().detach();
        cache::ensure_partition_indexes(&mut conn).await.unwrap();
        queue::ensure_task_depth(&mut conn).await.unwrap();
        drop(conn);

        let mut bridge = Compatibility::exact(118);
        let new = Compatibility::exact(119);
        bridge.0.clients.get_mut("web").unwrap().push(119);
        bridge
            .0
            .checksums
            .insert(119, new.checksums()[&119].clone());

        let declaration = serde_json::to_vec(&bridge).unwrap();
        let bridge = Compatibility::for_release(Some(&declaration), Some(118)).unwrap();
        assert!(bridge.supports("web", 119));
        assert!(!bridge.supports("scheduler", 119));

        let old = Db::connect(test.config()).await.unwrap();
        old.inspect_build(bridge.clone())
            .await
            .unwrap()
            .require_clients(&["web"])
            .unwrap();
        MIGRATOR.run_to(119, pool).await.unwrap();
        drop(old);
        let old = Db::connect(test.config()).await.unwrap();
        let live = old.inspect_build(bridge.clone()).await.unwrap();
        assert_eq!(serde_json::to_value(&live).unwrap()["target"], 118);
        assert_eq!(live.state, crate::db::schema::State::Ahead);
        assert!(!live.supports(&[]));
        assert!(
            old.inspect_build(Compatibility::exact(118))
                .await
                .unwrap()
                .require_clients(&["web"])
                .is_err()
        );
        assert!(
            old.inspect_build(bridge.clone())
                .await
                .unwrap()
                .require_ready()
                .is_err()
        );
        assert!(!live.supports(&["scheduler"]));
        assert!(!live.supports(&["web", "scheduler"]));
        live.require_clients(&["web"]).unwrap();
        sqlx::query("DROP INDEX queue.tasks_pending_depth")
            .execute(pool)
            .await
            .unwrap();
        let unfinished = old.inspect_build(bridge.clone()).await.unwrap();
        assert_eq!(unfinished.state, crate::db::schema::State::Ahead);
        assert!(unfinished.require_clients(&["web"]).is_err());
        queue::ensure_task_depth(&mut pool.acquire().await.unwrap().detach())
            .await
            .unwrap();
        old.inspect_build(bridge.clone())
            .await
            .unwrap()
            .require_clients(&["web"])
            .unwrap();

        let new_db = Db::connect(test.config()).await.unwrap();
        new_db
            .inspect_build(new)
            .await
            .unwrap()
            .require_clients(&["web"])
            .unwrap();

        sqlx::query("INSERT INTO workspace_metrics.events
            (dedupe,version,expires_at,analyst,review_id,workspace,workspace_version,is_default,screen,renderer,renderer_version,kind)
            VALUES ('old',1,now(),gen_random_uuid(),gen_random_uuid(),'original',1,false,'screen','web',1,'review')")
            .execute(old.pool()).await.unwrap();
        let read: (String, bool) = sqlx::query_as(
            "SELECT workspace, timing IS NULL FROM workspace_metrics.events WHERE dedupe='old'",
        )
        .fetch_one(new_db.pool())
        .await
        .unwrap();
        assert_eq!(read, ("original".into(), true));
        sqlx::query("INSERT INTO workspace_metrics.events
            (dedupe,version,expires_at,analyst,review_id,workspace,workspace_version,is_default,screen,renderer,renderer_version,kind,timing)
            VALUES ('new',1,now(),gen_random_uuid(),gen_random_uuid(),'updated',1,false,'screen','web',1,'review','{}')")
            .execute(new_db.pool()).await.unwrap();
        drop(new_db);
        drop(old);
        let rollback = Db::connect(test.config()).await.unwrap();
        rollback
            .inspect_build(bridge.clone())
            .await
            .unwrap()
            .require_clients(&["web"])
            .unwrap();
        let value: String =
            sqlx::query_scalar("SELECT workspace FROM workspace_metrics.events WHERE dedupe='new'")
                .fetch_one(rollback.pool())
                .await
                .unwrap();
        assert_eq!(value, "updated");

        sqlx::query(
            "UPDATE public._sqlx_migrations SET checksum = 'replacement' WHERE version=119",
        )
        .execute(pool)
        .await
        .unwrap();
        let refused = Db::connect(test.config())
            .await
            .unwrap()
            .inspect_build(bridge)
            .await
            .unwrap();
        assert_eq!(refused.state, crate::db::schema::State::Invalid);
        assert!(!refused.supports(&["web"]));
        assert!(refused.to_string().contains("checksum at version 119"));
    }
}
