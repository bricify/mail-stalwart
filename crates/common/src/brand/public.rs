/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{ResolvedBrand, text::BrandTexts};
use crate::i18n::locale_or_default;
use registry::types::EnumImpl;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrandImageField {
    Logo,
    LogoDark,
    Icon,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PublicBrand<'x> {
    #[serde(skip_serializing_if = "Option::is_none")]
    display_name: Option<&'x str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    logo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    logo_dark: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    icon: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    footer_text: Option<&'x str>,
    links: Vec<PublicLink<'x>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cookie_notice: Option<&'x str>,
    hide_powered_by: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    powered_by: Option<&'static str>,
}

#[derive(Serialize)]
struct PublicLink<'x> {
    kind: &'static str,
    label: &'x str,
    url: &'x str,
}

impl BrandImageField {
    pub fn parse(value: &str) -> Option<Self> {
        hashify::map!(
            value.as_bytes(),
            BrandImageField,
            "logo" => BrandImageField::Logo,
            "logoDark" => BrandImageField::LogoDark,
            "icon" => BrandImageField::Icon,
        )
        .copied()
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            BrandImageField::Logo => "logo",
            BrandImageField::LogoDark => "logoDark",
            BrandImageField::Icon => "icon",
        }
    }
}

impl ResolvedBrand {
    pub fn public_json(&self, lang: &str) -> String {
        let BrandTexts {
            display_name,
            footer_text,
            cookie_notice,
        } = self.texts(lang);
        let hide_powered_by = self.hide_powered_by();

        let (logo, logo_dark, icon) = (None, None, None);

        let base = PublicBrand {
            display_name,
            logo,
            logo_dark,
            icon,
            #[cfg(any())]
            style,
            footer_text,
            links: self
                .links(lang)
                .filter_map(|link| {
                    link.url.map(|url| PublicLink {
                        kind: link.kind.as_str(),
                        label: link.label,
                        url,
                    })
                })
                .collect(),
            cookie_notice,
            hide_powered_by,
            powered_by: (!hide_powered_by).then(|| locale_or_default(lang).brand_powered_by),
        };
        let mut json = serde_json::to_value(base).unwrap_or_default();
        if let (Some(config), Some(fields)) = (&self.operations_brand, json.as_object_mut()) {
            if let Some(custom) = config.public_json().as_object() {
                for name in ["displayName", "logo", "logoDark", "icon", "style"] {
                    if let Some(value) = custom.get(name) {
                        fields.insert(name.into(), value.clone());
                    }
                }
            }
        }
        json.to_string()
    }
}
