/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    ResolvedBrand,
    color::{BrandPalette, DEFAULT_PALETTE, HexColor},
    text::{BrandLink, BrandTexts},
};
use crate::{
    config::groupware::CalendarTemplateVariable, i18n::locale_or_default,
    manager::application::Resource,
};
use bytes::Bytes;
use utils::template::Variables;

pub enum EmailLogo {
    Square(Resource<Bytes>),
    Wide(Resource<Bytes>),
    Text,
    BuiltIn,
}

pub struct EmailBrand<'x> {
    pub texts: BrandTexts<'x>,
    pub logo: EmailLogo,
    links: Vec<BrandLink<'x>>,
    powered_by: Option<&'static str>,
    colors: [(CalendarTemplateVariable, HexColor); 8],
}

impl ResolvedBrand {
    pub async fn email<'x>(&'x self, lang: &'x str) -> EmailBrand<'x> {
        let texts = self.texts(lang);

        let (palette, logo) = if let Some(config) = &self.operations_brand {
            let image = config.image("logo").ok().flatten();
            let logo = image.map_or(EmailLogo::Text, |(data, content_type)| {
                EmailLogo::Wide(Resource::new(content_type, Bytes::from(data)))
            });
            (config.palette(), logo)
        } else {
            (DEFAULT_PALETTE, EmailLogo::BuiltIn)
        };

        EmailBrand {
            texts,
            logo,
            links: self.links(lang).filter(|link| link.url.is_some()).collect(),
            powered_by: (!self.hide_powered_by()).then(|| locale_or_default(lang).brand_powered_by),
            colors: email_colors(&palette),
        }
    }
}

impl<'x> EmailBrand<'x> {
    pub fn sender_name(&self) -> Option<&'x str> {
        self.texts.display_name
    }

    pub fn insert_variables<'y, V>(&'y self, variables: &mut Variables<CalendarTemplateVariable, V>)
    where
        V: AsRef<str> + From<&'y str>,
        'x: 'y,
    {
        for (variable, color) in &self.colors {
            variables.insert_single(*variable, V::from(color.as_str()));
        }
        let logo = match &self.logo {
            EmailLogo::Square(_) => Some(CalendarTemplateVariable::LogoSquare),
            EmailLogo::Wide(_) | EmailLogo::BuiltIn => Some(CalendarTemplateVariable::LogoWide),
            EmailLogo::Text => self
                .texts
                .display_name
                .map(|_| CalendarTemplateVariable::LogoText),
        };
        if let Some(logo) = logo {
            variables.insert_single(logo, V::from("1"));
            variables.insert_single(CalendarTemplateVariable::BrandHeader, V::from("1"));
        }
        if let Some(name) = self.texts.display_name {
            variables.insert_single(CalendarTemplateVariable::BrandName, V::from(name));
        }
        if let Some(footer) = self.texts.footer_text {
            variables.insert_single(CalendarTemplateVariable::FooterText, V::from(footer));
        }
        if !self.links.is_empty() {
            variables.insert_block(
                CalendarTemplateVariable::Links,
                self.links.iter().map(|link| {
                    [
                        (CalendarTemplateVariable::Label, V::from(link.label)),
                        (
                            CalendarTemplateVariable::Url,
                            V::from(link.url.unwrap_or_default()),
                        ),
                    ]
                }),
            );
        }
        if let Some(powered_by) = self.powered_by {
            variables.insert_single(CalendarTemplateVariable::PoweredBy, V::from(powered_by));
        }
    }
}

fn email_colors(palette: &BrandPalette) -> [(CalendarTemplateVariable, HexColor); 8] {
    [
        (
            CalendarTemplateVariable::Accent,
            palette.light.primary.hex(),
        ),
        (
            CalendarTemplateVariable::AccentText,
            palette.light.primary_text.hex(),
        ),
        (CalendarTemplateVariable::AccentInk, palette.light.ink.hex()),
        (
            CalendarTemplateVariable::AccentTint,
            palette.light.tint.hex(),
        ),
        (
            CalendarTemplateVariable::AccentTintStrong,
            palette.light.tint_strong.hex(),
        ),
        (
            CalendarTemplateVariable::AccentInkDark,
            palette.dark.ink.hex(),
        ),
        (
            CalendarTemplateVariable::AccentTintDark,
            palette.dark.tint.hex(),
        ),
        (
            CalendarTemplateVariable::AccentTintStrongDark,
            palette.dark.tint_strong.hex(),
        ),
    ]
}
