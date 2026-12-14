//! A pin points to the unedited decision comment. The comparison reads the
//! text under the same grant and in the same snapshot as ordinary history.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use uuid::Uuid;

use super::history::History;
use crate::{DispositionClass, Service, ServiceError};

#[derive(Clone, Copy)]
pub enum PinDuration {
    SevenDays,
    ThirtyDays,
}

#[derive(Debug, PartialEq)]
pub struct Pin {
    pub comment_id: i64,
    pub source: Uuid,
    pub can_revoke: bool,
    pub author: String,
    pub comment: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(serde::Serialize)]
pub(crate) struct PinRecord {
    comment_id: i64,
    version: i32,
    expires_at: DateTime<Utc>,
}

impl crate::Recorded for PinRecord {}

impl Service {
    /// Revoking removes the reference. Only its author may withdraw it.
    pub async fn revoke_activity_pin(
        &self,
        actor: &crate::Actor,
        comment_id: i64,
    ) -> Result<(), ServiceError> {
        let author = crate::observable_comments::author_of(actor)?;
        self.gate
            .write(actor, "revoke_activity_pin", &crate::ALERT_WRITE, &|tx| {
                Box::pin(async move {
                    crate::gate::require(
                        tx.conn(),
                        actor,
                        &crate::ALERT_READ,
                        "revoke_activity_pin",
                    )
                    .await?;
                    let pin = sqlx::query_as!(PinRecord,
                    "DELETE FROM analysis.activity_pins WHERE comment_id = $1 AND author_id = $2
                     RETURNING comment_id, version, expires_at",
                    comment_id,author.0
                )
                    .fetch_optional(tx.conn())
                    .await?
                    .ok_or_else(|| {
                        tracing::warn!(%actor, action = "revoke_activity_pin", comment_id, "pin revocation refused");
                        ServiceError::Forbidden("You can revoke only your own pins.".into())
                    })?;
                    let change =
                        crate::Change::removed(crate::Target::alert_comment(comment_id), &pin)?;
                    Ok(crate::Audited::changed((), change))
                })
            })
            .await
    }

    pub fn pin_dispositions(&self) -> Vec<String> {
        self.dispositions()
            .selectable()
            .into_iter()
            .filter(|name| self.dispositions().class(name) == Some(DispositionClass::Fp))
            .collect()
    }

    pub(super) async fn active_pin(
        &self,
        conn: &mut PgConnection,
        actor: &crate::Actor,
        id: Uuid,
    ) -> Result<Option<Pin>, ServiceError> {
        let choices = self.pin_dispositions();
        let Some(pin) = sqlx::query_file!("src/activity/pin.sql", id, &choices)
            .fetch_optional(&mut *conn)
            .await?
        else {
            return Ok(None);
        };
        let can_revoke = crate::observable_comments::author_of(actor)
            .is_ok_and(|id| id.0 == pin.author_id)
            && crate::gate::holds(conn, actor, &crate::ALERT_WRITE).await?;
        Ok(Some(Pin {
            comment_id: pin.comment_id,
            source: pin.source,
            can_revoke,
            author: pin.author,
            comment: pin.comment,
            expires_at: pin.expires_at,
        }))
    }
}

// Keep only the match fields while the renderer consumes the history.
pub(crate) struct Match {
    rule: String,
    version: i32,
    anchors: serde_json::Value,
    attributes: serde_json::Value,
}

impl Match {
    pub(crate) fn reviewed(
        history: Option<&History>,
        alert: &crate::alert_preview::AlertPreview,
    ) -> Result<Self, ServiceError> {
        let Some(h) = history.filter(|h| h.can_pin(alert)) else {
            return Err(ServiceError::Conflict(
                "Pinning requires complete evidence without warnings.".into(),
            ));
        };
        Ok(Self {
            rule: h.rule.clone().unwrap_or_default(),
            version: h.version.unwrap_or_default(),
            anchors: serde_json::to_value(&h.anchors)?,
            attributes: serde_json::to_value(&h.attributes)?,
        })
    }
}

pub(crate) async fn save(
    conn: &mut PgConnection,
    comment: i64,
    key: &Match,
    duration: PinDuration,
) -> Result<PinRecord, ServiceError> {
    let hours = match duration {
        PinDuration::SevenDays => 168,
        PinDuration::ThirtyDays => 720,
    };
    // The comment and the root share the decision's transaction timestamp.
    // Check the index again in case a definition changed during the write.
    sqlx::query_as!(PinRecord,
        r#"INSERT INTO analysis.activity_pins
            (comment_id, author_id, revision, disposition, rule, version, anchors, attributes, expires_at)
           SELECT c.id, c.author_id, c.created_at, r.disposition, s.rule, s.version,
                  s.anchors, s.attributes, now() + make_interval(hours => $2)
           FROM analysis.alert_comments c
           JOIN analysis.roots r ON r.id = c.root_id
           JOIN analysis.activity s ON s.root_id = r.id AND s.alerted_at = r.alerted_at
           WHERE c.id = $1 AND NOT s.pending AND s.reason IS NULL
             AND s.rule = $3 AND s.version = $4 AND s.anchors = $5 AND s.attributes = $6
           RETURNING comment_id, version, expires_at"#,
        comment, hours, key.rule, key.version, key.anchors, key.attributes
    ).fetch_optional(conn).await?.ok_or_else(|| ServiceError::Conflict(
        "Activity changed. Review the alert again.".into()
    ))
}
