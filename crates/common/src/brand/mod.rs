/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

pub mod color;
pub mod email;
pub mod public;
pub mod text;

use crate::{
    Server,
    operations_brand::{BrandConfig, OperationsBrandApi},
};
use ahash::AHashMap;
use registry::schema::{
    enums::Locale,
    structs::{Brand, BrandText, Branding, Domain, PublicLink},
};
use std::sync::Arc;
use trc::AddContext;
use types::id::Id;
use utils::{map::vec_map::VecMap, outbound::OutboundPolicy};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrandScope<'x> {
    Host(&'x str),
    Account(u32),
    Global,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BrandKey {
    Global,
    Tenant(u32),
    Domain(u32),
}

#[derive(Default)]
pub struct BrandCache {
    entries: AHashMap<BrandKey, Arc<ResolvedBrand>>,
    generation: u64,
}

impl BrandCache {
    fn get(&self, key: BrandKey, is_enterprise: bool) -> Result<Arc<ResolvedBrand>, u64> {
        self.entries
            .get(&key)
            .filter(|brand| brand.is_enterprise == is_enterprise)
            .cloned()
            .ok_or(self.generation)
    }

    fn insert(&mut self, brand: &Arc<ResolvedBrand>, generation: u64) {
        if self.generation == generation {
            self.entries.insert(brand.key, brand.clone());
        }
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.generation = self.generation.wrapping_add(1);
    }

    pub fn retain(&mut self, f: impl FnMut(&BrandKey, &mut Arc<ResolvedBrand>) -> bool) {
        self.entries.retain(f);
        self.generation = self.generation.wrapping_add(1);
    }
}

pub struct ResolvedBrand {
    pub(crate) operations_brand: Option<BrandConfig>,
    key: BrandKey,
    tenant_id: Option<u32>,
    is_enterprise: bool,
    texts: LevelTexts,
    links: Arc<[PublicLink]>,
    parent: Option<Arc<ResolvedBrand>>,
}

pub(crate) struct LevelTexts {
    plain: BrandText,
    translations: VecMap<Locale, BrandText>,
}

pub struct BrandLevel {
    pub key: BrandKey,
    pub tenant_id: Option<u32>,
    pub brand: Brand,
    pub policy: OutboundPolicy,
}

#[derive(Debug, Clone, Copy)]
struct TextAccess {
    footer_text: bool,
    cookie_notice: bool,
    links: bool,
}

impl BrandKey {
    pub fn parse(value: &str) -> Option<Self> {
        match value.as_bytes().split_first()? {
            (b'g', []) => Some(BrandKey::Global),
            (b't', id) => parse_id(id).map(BrandKey::Tenant),
            (b'd', id) => parse_id(id).map(BrandKey::Domain),
            _ => None,
        }
    }

    pub fn write(&self, out: &mut String) {
        use std::fmt::Write;
        let _ = match self {
            BrandKey::Global => write!(out, "g"),
            BrandKey::Tenant(id) => write!(out, "t{id}"),
            BrandKey::Domain(id) => write!(out, "d{id}"),
        };
    }
}

impl BrandLevel {
    pub fn global(branding: Branding) -> Self {
        BrandLevel {
            key: BrandKey::Global,
            tenant_id: None,
            brand: Brand {
                footer_text: branding.footer_text,
                links: branding.links,
                cookie_notice: branding.cookie_notice,
                translations: branding.translations,
            },
            policy: OutboundPolicy::Trusted,
        }
    }
}

impl ResolvedBrand {
    pub fn resolve(
        level: BrandLevel,
        parent: Option<Arc<ResolvedBrand>>,
        is_enterprise: bool,
    ) -> Self {
        let BrandLevel {
            key,
            tenant_id,
            brand,
            policy,
        } = level;

        let (access, _) = (
            TextAccess {
                footer_text: true,
                cookie_notice: true,
                links: true,
            },
            policy,
        );

        let links = if !access.links || brand.links.is_empty() {
            parent
                .as_ref()
                .map_or_else(|| Arc::from([]), |parent| parent.links.clone())
        } else {
            brand.links.into_iter().collect()
        };

        let mut plain = BrandText {
            footer_text: brand.footer_text,
            cookie_notice: brand.cookie_notice,
        };
        LevelTexts::filter(&mut plain, access);
        let mut translations = VecMap::with_capacity(brand.translations.len());
        for (locale, mut text) in brand.translations.into_iter() {
            if LevelTexts::filter(&mut text, access) {
                translations.append(locale, text);
            }
        }
        let texts = LevelTexts {
            plain,
            translations,
        };
        let operations_brand = parent.as_ref().and_then(|p| p.operations_brand.clone());
        let parent = parent.and_then(|parent| {
            if parent.texts.is_empty() {
                parent.parent.clone()
            } else {
                Some(parent)
            }
        });

        ResolvedBrand {
            operations_brand,
            key,
            tenant_id,
            is_enterprise,
            texts,
            links,
            parent,
        }
    }

    pub fn key(&self) -> BrandKey {
        self.key
    }

    pub fn tenant_id(&self) -> Option<u32> {
        self.tenant_id
    }

    pub fn is_enterprise(&self) -> bool {
        self.is_enterprise
    }

    pub fn hide_powered_by(&self) -> bool {
        false
    }

    fn levels(&self) -> impl Iterator<Item = &ResolvedBrand> {
        std::iter::successors(Some(self), |brand| brand.parent.as_deref())
    }
}

impl LevelTexts {
    fn filter(text: &mut BrandText, access: TextAccess) -> bool {
        retain_text(&mut text.footer_text, access.footer_text);
        retain_text(&mut text.cookie_notice, access.cookie_notice);
        !is_empty_text(text)
    }

    fn is_empty(&self) -> bool {
        is_empty_text(&self.plain) && self.translations.is_empty()
    }
}

fn is_empty_text(text: &BrandText) -> bool {
    text.footer_text.is_none() && text.cookie_notice.is_none()
}

fn retain_text(value: &mut Option<String>, allowed: bool) {
    if !allowed
        || value
            .as_deref()
            .is_some_and(|value| value.trim().is_empty())
    {
        *value = None;
    }
}

fn parse_id(id: &[u8]) -> Option<u32> {
    match id {
        [b'0'] => Some(0),
        [b'1'..=b'9', ..] => std::str::from_utf8(id).ok()?.parse().ok(),
        _ => None,
    }
}

impl Server {
    pub async fn brand(&self, scope: BrandScope<'_>) -> trc::Result<Arc<ResolvedBrand>> {
        let key = self.brand_key(scope).await?;
        self.brand_by_key(key).await
    }

    pub async fn brand_key(&self, scope: BrandScope<'_>) -> trc::Result<BrandKey> {
        match scope {
            BrandScope::Host(host) => self.brand_key_for_host(host).await,
            BrandScope::Account(account_id) => {
                let Some(account) = self.try_account(account_id).await? else {
                    return Ok(BrandKey::Global);
                };
                if let Some(address) = account.addresses.first() {
                    return Ok(BrandKey::Domain(address.domain_id));
                }
                Ok(BrandKey::Global)
            }
            BrandScope::Global => Ok(BrandKey::Global),
        }
    }

    async fn brand_key_for_host(&self, host: &str) -> trc::Result<BrandKey> {
        let host = host.trim_end_matches('.');
        if host.is_empty() {
            return Ok(BrandKey::Global);
        }
        if let Some(domain) = self.domain(host).await? {
            return Ok(BrandKey::Domain(domain.id));
        }
        if let Some(registrable) = psl::domain_str(host).filter(|name| *name != host)
            && let Some(domain) = self.domain(registrable).await?
        {
            return Ok(BrandKey::Domain(domain.id));
        }
        Ok(BrandKey::Global)
    }

    pub async fn brand_by_key(&self, key: BrandKey) -> trc::Result<Arc<ResolvedBrand>> {
        let is_enterprise = self.brand_edition();
        let generation = match self.cached_brand(key, is_enterprise) {
            Ok(brand) => return Ok(brand),
            Err(generation) => generation,
        };

        let global = match self.cached_brand(BrandKey::Global, is_enterprise) {
            Ok(global) => global,
            Err(_) => {
                let branding = self
                    .registry()
                    .object::<Branding>(Id::singleton())
                    .await
                    .caused_by(trc::location!())?
                    .unwrap_or_default();
                let mut resolved =
                    ResolvedBrand::resolve(BrandLevel::global(branding), None, is_enterprise);
                resolved.operations_brand = Some(self.operations_brand().await?);
                self.cache_brand(resolved, generation)
            }
        };

        match key {
            BrandKey::Global => Ok(global),
            BrandKey::Tenant(tenant_id) => {
                self.tenant_brand(tenant_id, global, is_enterprise, generation)
                    .await
            }
            BrandKey::Domain(domain_id) => {
                let Some(domain) = self
                    .registry()
                    .object::<Domain>(domain_id.into())
                    .await
                    .caused_by(trc::location!())?
                else {
                    return Ok(global);
                };

                let (tenant_id, parent, policy) = (None, global, OutboundPolicy::Trusted);

                Ok(self.cache_brand(
                    ResolvedBrand::resolve(
                        BrandLevel {
                            key,
                            tenant_id,
                            brand: domain.branding,
                            policy,
                        },
                        Some(parent),
                        is_enterprise,
                    ),
                    generation,
                ))
            }
        }
    }

    async fn tenant_brand(
        &self,
        tenant_id: u32,
        global: Arc<ResolvedBrand>,
        is_enterprise: bool,
        generation: u64,
    ) -> trc::Result<Arc<ResolvedBrand>> {
        let _ = (tenant_id, is_enterprise, generation);
        Ok(global)
    }

    fn cached_brand(&self, key: BrandKey, is_enterprise: bool) -> Result<Arc<ResolvedBrand>, u64> {
        self.inner.data.brands.lock().get(key, is_enterprise)
    }

    fn cache_brand(&self, brand: ResolvedBrand, generation: u64) -> Arc<ResolvedBrand> {
        let brand = Arc::new(brand);
        self.inner.data.brands.lock().insert(&brand, generation);
        brand
    }

    fn brand_edition(&self) -> bool {
        false
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/common/src/brand/tests.rs"]
mod tests;
