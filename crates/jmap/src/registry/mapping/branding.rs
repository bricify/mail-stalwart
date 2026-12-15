/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::Server;
use jmap_proto::error::set::{InvalidProperty, SetError};
use registry::schema::{
    prelude::Property,
    structs::{Brand, PublicLink},
};

const LINK_SCHEMES: [&str; 3] = ["https", "http", "mailto"];

pub(crate) struct BrandTarget {
    pub parent: Option<Property>,
}


pub(crate) async fn validate_brand(
    server: &Server,
    target: BrandTarget,
    brand: &Brand,
    old: Option<&Brand>,
) -> trc::Result<Result<(), SetError<Property>>> {
    
    let _ = server;

    if old.is_none_or(|old| old.links != brand.links)
        && let Some(err) = brand.links.iter().find_map(validate_link)
    {
        return Ok(Err(invalid(&target, Property::Links).with_description(err)));
    }

    Ok(Ok(()))
}

fn validate_link(link: &PublicLink) -> Option<&'static str> {
    let has_target = |url: &Option<String>, text: &Option<String>| {
        url.as_deref().is_some_and(|url| !url.trim().is_empty())
            || text.as_deref().is_some_and(|text| !text.trim().is_empty())
    };
    if !has_target(&link.url, &link.text)
        && !link
            .translations
            .values()
            .any(|translation| has_target(&translation.url, &translation.text))
    {
        return Some("Links must have an address or a text");
    }
    link.url
        .iter()
        .chain(link.translations.values().filter_map(|t| t.url.as_ref()))
        .any(|url| !is_valid_link_url(url))
        .then_some("Link addresses must use https, http or mailto")
}

fn is_valid_link_url(url: &str) -> bool {
    url.trim().is_empty()
        || (url.split_once(':').is_some_and(|(scheme, rest)| {
            LINK_SCHEMES
                .iter()
                .any(|allowed| scheme.eq_ignore_ascii_case(allowed))
                && !rest.is_empty()
        }) && !url
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' '))
}

fn invalid(target: &BrandTarget, property: Property) -> SetError<Property> {
    SetError::invalid_properties().with_property(brand_property(target, property))
}

fn brand_property(target: &BrandTarget, property: Property) -> InvalidProperty<Property> {
    match target.parent {
        Some(parent) => InvalidProperty::from((parent, property)),
        None => InvalidProperty::from(property),
    }
}


#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/jmap/src/registry/mapping/branding/tests.rs"]
mod tests;
