/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    ConfigMigration, Rewrite,
    legacy::{self, LegacyRelayAuth, RetiredSlot},
};
use registry::schema::{
    prelude::{ObjectInner, ObjectType},
    structs::{MtaRelayAuth, MtaRoute},
};

const TEMPLATE_SLOTS: [(ObjectType, &[RetiredSlot]); 2] = [
    (ObjectType::CalendarAlarm, &[RetiredSlot::ALARM_TEMPLATE]),
    (
        ObjectType::CalendarScheduling,
        &[
            RetiredSlot::SCHEDULING_EMAIL_TEMPLATE,
            RetiredSlot::SCHEDULING_RSVP_TEMPLATE,
        ],
    ),
];

pub(super) async fn migrate(migration: &mut ConfigMigration<'_>) -> trc::Result<()> {
    relay_auth(migration).await?;
    #[cfg(any())]
    {
        enterprise::domain_logos(migration).await?;
        enterprise::tenant_logos(migration).await?;
        enterprise::server_logo(migration).await?;
    }
    templates(migration).await
}

async fn relay_auth(migration: &mut ConfigMigration<'_>) -> trc::Result<()> {
    for object_id in migration
        .affected(ObjectType::MtaRoute, legacy::has_relay_auth)
        .await?
    {
        migration
            .rewrite(object_id, |bp, object_id, old, raw| {
                match LegacyRelayAuth::read(raw) {
                    Some(LegacyRelayAuth::Complete(basic)) => {
                        let ObjectInner::MtaRoute(route) = &old.inner else {
                            return Rewrite::Skip;
                        };
                        let MtaRoute::Relay(relay) = route.as_ref() else {
                            return Rewrite::Skip;
                        };
                        if relay.auth != MtaRelayAuth::None {
                            return Rewrite::Purge;
                        }
                        let mut relay = relay.clone();
                        relay.auth = MtaRelayAuth::Basic(basic);
                        Rewrite::Moved(MtaRoute::Relay(relay).into())
                    }
                    Some(LegacyRelayAuth::Partial) => {
                        bp.build_warning(
                            object_id,
                            "Relay authentication was removed during the configuration migration because only a username or only a secret was stored",
                        );
                        Rewrite::Purge
                    }
                    Some(LegacyRelayAuth::Absent) | None => Rewrite::Skip,
                }
            })
            .await?;
    }
    Ok(())
}

async fn templates(migration: &mut ConfigMigration<'_>) -> trc::Result<()> {
    for (object_type, slots) in TEMPLATE_SLOTS {
        migration
            .rewrite(object_type.singleton(), |bp, object_id, _, raw| {
                if legacy::has_retired(raw, slots) {
                    bp.build_warning(
                        object_id,
                        "Custom HTML template removed during the configuration migration; branding now styles these emails and pages",
                    );
                    Rewrite::Purge
                } else {
                    Rewrite::Skip
                }
            })
            .await?;
    }
    Ok(())
}

