// SPDX-License-Identifier: AGPL-3.0-only
//! Global, independently implemented branding. No remote asset fetching.
use crate::{
    Server,
    brand::color::{BrandPalette, PaletteMode, Rgb},
};
use encodify::base64::STANDARD;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use store::{
    Subspace,
    write::{AnyClass, AnyKey, BatchBuilder, ValueClass, serialize::RawValue},
};

const KEY: &[u8] = b"\xffbricify.operations.v1/branding";
pub const MAX_IMAGE_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct BrandConfig {
    pub display_name: String,
    pub logo: Option<String>,
    pub logo_dark: Option<String>,
    pub icon: Option<String>,
    pub accent_color: String,
    pub accent_color_dark: String,
    pub color_scheme: String,
    pub footer_text: String,
    pub cookie_notice: String,
}
impl Default for BrandConfig {
    fn default() -> Self {
        Self {
            display_name: "Bricify Mail".into(),
            logo: None,
            logo_dark: None,
            icon: None,
            accent_color: "#db2d54".into(),
            accent_color_dark: "#ed6380".into(),
            color_scheme: "auto".into(),
            footer_text: String::new(),
            cookie_notice: String::new(),
        }
    }
}

fn invalid(detail: &'static str) -> trc::Error {
    trc::ResourceEvent::BadParameters.into_err().details(detail)
}

impl BrandConfig {
    pub fn validate(&self) -> trc::Result<()> {
        if self.display_name.trim().is_empty()
            || self.display_name.chars().count() > 64
            || self.display_name.chars().any(char::is_control)
        {
            return Err(invalid(
                "Brand name must contain 1 to 64 printable characters",
            ));
        }
        if self.footer_text.len() > 4096 || self.cookie_notice.len() > 4096 {
            return Err(invalid("Brand text exceeds 4096 bytes"));
        }
        if Rgb::parse(&self.accent_color).is_none() || Rgb::parse(&self.accent_color_dark).is_none()
        {
            return Err(invalid("Brand colors must use #RRGGBB"));
        }
        if !matches!(self.color_scheme.as_str(), "auto" | "light" | "dark") {
            return Err(invalid("Unknown brand color scheme"));
        }
        for image in [&self.logo, &self.logo_dark, &self.icon]
            .into_iter()
            .flatten()
        {
            decode_image(image)?;
        }
        Ok(())
    }

    pub fn palette(&self) -> BrandPalette {
        BrandPalette::new(
            Rgb::parse(&self.accent_color),
            Rgb::parse(&self.accent_color_dark),
        )
        .unwrap_or(crate::brand::color::DEFAULT_PALETTE)
    }

    pub fn image(&self, field: &str) -> trc::Result<Option<(Vec<u8>, String)>> {
        let data = match field {
            "logo" => &self.logo,
            "logoDark" => &self.logo_dark,
            "icon" => &self.icon,
            _ => return Ok(None),
        };
        data.as_deref().map(decode_image).transpose()
    }

    pub fn public_json(&self) -> Value {
        fn mode(p: PaletteMode) -> Value {
            json!({"primary":p.primary.hex(),"primaryHover":p.primary_hover.hex(),
                "primaryText":p.primary_text.hex(),"ink":p.ink.hex(),"tint":p.tint.hex(),
                "tintStrong":p.tint_strong.hex()})
        }
        let palette = self.palette();
        let image_url = |data: &Option<String>, name: &str| {
            data.as_ref().map(|data| {
                format!(
                    "/branding/image/{name}?v={:016x}",
                    xxhash_rust::xxh3::xxh3_64(data.as_bytes())
                )
            })
        };
        json!({"displayName":self.display_name,
            "logo":image_url(&self.logo, "logo"),
            "logoDark":image_url(&self.logo_dark, "logoDark"),
            "icon":image_url(&self.icon, "icon"),
            "style":{"light":mode(palette.light),"dark":mode(palette.dark),"font":null,"colorScheme":self.color_scheme},
            "footerText":self.footer_text,"cookieNotice":self.cookie_notice,
            "links":[],"hidePoweredBy":false,"poweredBy":"Powered by Stalwart"})
    }
}

fn decode_image(value: &str) -> trc::Result<(Vec<u8>, String)> {
    if value.len() > MAX_IMAGE_BYTES.div_ceil(3) * 4 + 64 {
        return Err(invalid("Brand image exceeds 256 KiB"));
    }
    let (prefix, encoded) = value
        .split_once(',')
        .ok_or_else(|| invalid("Expected raster image data URL"))?;
    let content_type = match prefix {
        "data:image/png;base64" => "image/png",
        "data:image/jpeg;base64" => "image/jpeg",
        "data:image/webp;base64" => "image/webp",
        _ => return Err(invalid("Only PNG, JPEG and WebP are supported")),
    };
    let data = STANDARD
        .decode(encoded)
        .map_err(|_| invalid("Invalid image encoding"))?;
    if data.is_empty()
        || data.len() > MAX_IMAGE_BYTES
        || infer::get(&data).is_none_or(|kind| kind.mime_type() != content_type)
    {
        return Err(invalid("Image content does not match its type"));
    }
    let size = imagesize::blob_size(&data).map_err(|_| invalid("Invalid raster image"))?;
    if size.width == 0 || size.height == 0 || size.width > 4096 || size.height > 4096 {
        return Err(invalid(
            "Image dimensions must be between 1 and 4096 pixels",
        ));
    }
    Ok((data, content_type.into()))
}

pub trait OperationsBrandApi: Sync + Send {
    fn operations_brand(&self) -> impl Future<Output = trc::Result<BrandConfig>> + Send;
    fn operations_save_brand(
        &self,
        config: BrandConfig,
    ) -> impl Future<Output = trc::Result<()>> + Send;
    fn operations_public_brand(&self) -> impl Future<Output = trc::Result<Value>> + Send;
    fn operations_brand_image(
        &self,
        kind: &str,
    ) -> impl Future<Output = trc::Result<Option<(Vec<u8>, String)>>> + Send;
}
async fn load_brand(store: &store::Store) -> trc::Result<BrandConfig> {
    let brand = store
        .get_value::<RawValue>(AnyKey {
            subspace: Subspace::System,
            key: KEY.to_vec(),
        })
        .await?
        .map(|bytes| {
            serde_json::from_slice::<BrandConfig>(&bytes.0).map_err(|_| {
                trc::StoreEvent::DataCorruption
                    .into_err()
                    .details("Invalid saved brand configuration")
            })
        })
        .transpose()?
        .unwrap_or_default();
    brand.validate()?;
    Ok(brand)
}

async fn save_brand(store: &store::Store, config: &BrandConfig) -> trc::Result<()> {
    config.validate()?;
    let bytes =
        serde_json::to_vec(config).map_err(|_| invalid("Could not encode brand configuration"))?;
    let mut batch = BatchBuilder::new();
    batch.set(
        ValueClass::Any(AnyClass {
            subspace: Subspace::System,
            key: KEY.to_vec(),
        }),
        bytes,
    );
    store.write_batch(&mut batch).await?;
    Ok(())
}

impl OperationsBrandApi for Server {
    async fn operations_brand(&self) -> trc::Result<BrandConfig> {
        load_brand(self.store()).await
    }
    async fn operations_save_brand(&self, config: BrandConfig) -> trc::Result<()> {
        save_brand(self.store(), &config).await?;
        self.inner.data.brands.lock().clear();
        Ok(())
    }
    async fn operations_public_brand(&self) -> trc::Result<Value> {
        Ok(self.operations_brand().await?.public_json())
    }
    async fn operations_brand_image(&self, kind: &str) -> trc::Result<Option<(Vec<u8>, String)>> {
        self.operations_brand().await?.image(kind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn store_round_trip_and_rejected_write_preserves_previous_brand() {
        let store = store::backend::ephemeral::EphemeralStore::open();
        assert_eq!(
            load_brand(&store).await.unwrap().display_name,
            "Bricify Mail"
        );
        let config = BrandConfig {
            display_name: "Bricify Test".into(),
            ..Default::default()
        };
        save_brand(&store, &config).await.unwrap();
        assert_eq!(
            load_brand(&store).await.unwrap().display_name,
            "Bricify Test"
        );
        let invalid = BrandConfig {
            display_name: "".into(),
            ..config
        };
        assert!(save_brand(&store, &invalid).await.is_err());
        assert_eq!(
            load_brand(&store).await.unwrap().display_name,
            "Bricify Test"
        );
    }
    #[tokio::test]
    async fn brand_reaches_public_pages_and_system_email() {
        use crate::brand::{BrandLevel, ResolvedBrand, email::EmailLogo};
        let mut resolved =
            ResolvedBrand::resolve(BrandLevel::global(Default::default()), None, false);
        resolved.operations_brand = Some(BrandConfig {
            display_name: "Bricify Mail".into(),
            footer_text: "Company mail".into(),
            ..Default::default()
        });
        let public: Value = serde_json::from_str(&resolved.public_json("en")).unwrap();
        assert_eq!(public["displayName"], "Bricify Mail");
        assert_eq!(public["footerText"], "Company mail");
        assert!(public["style"]["light"]["primary"].is_string());
        let email = resolved.email("en").await;
        assert_eq!(email.sender_name(), Some("Bricify Mail"));
        assert_eq!(email.texts.footer_text, Some("Company mail"));
        assert!(matches!(email.logo, EmailLogo::Text));
    }
    #[test]
    fn validates_brand_input_and_never_fetches_urls() {
        let mut brand = BrandConfig::default();
        assert!(brand.validate().is_ok());
        for image in [
            "https://127.0.0.1/secret",
            "data:image/svg+xml;base64,PHN2Zy8+",
            "data:image/png;base64,ZmFrZQ==",
        ] {
            brand.logo = Some(image.into());
            assert!(brand.validate().is_err());
        }
        brand.logo = None;
        brand.accent_color = "red; background:url(x)".into();
        assert!(brand.validate().is_err());
        brand.accent_color = "#123456".into();
        brand.color_scheme = "custom".into();
        assert!(brand.validate().is_err());
    }
    #[test]
    fn public_brand_excludes_embedded_assets_and_is_theme_aware() {
        let mut brand = BrandConfig::default();
        brand.logo = Some("private raster data".into());
        let public = brand.public_json();
        assert!(
            public["logo"]
                .as_str()
                .unwrap()
                .starts_with("/branding/image/logo?v=")
        );
        assert_ne!(
            public["style"]["light"]["primary"],
            public["style"]["dark"]["primary"]
        );
        assert!(!public.to_string().contains("private raster data"));
    }
    #[test]
    fn accepts_small_png_and_rejects_mime_mismatch() {
        let png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
        assert!(decode_image(&format!("data:image/png;base64,{png}")).is_ok());
        assert!(decode_image(&format!("data:image/jpeg;base64,{png}")).is_err());
        assert!(decode_image(&format!("data:image/png;base64,{}", "A".repeat(400_000))).is_err());
    }
}
