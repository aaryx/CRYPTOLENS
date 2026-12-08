use crate::ingestion::MediaFormat;
use c2pa::{create_signer, Builder, BuilderIntent, Context, Settings, SigningAlg};
use cryptolens_types::CryptolensError;
use std::io::Cursor;

pub struct ResearchSigningInput<'a> {
    pub source_bytes: &'a [u8],
    pub format: MediaFormat,
    pub claim_generator: &'a str,
    pub digital_source_type_uri: &'a str,
    pub cert_chain_pem: &'a [u8],
    pub private_key_pem: &'a [u8],
    pub parent_ingredient: Option<(&'a [u8], &'a str, MediaFormat)>,
}

/// Research-only C2PA fixture signer operating solely on caller-supplied ephemeral/test keys
/// and returning a separate signed byte buffer (never overwrites original bytes, never saves keys).
pub fn sign_research_asset(req: &ResearchSigningInput<'_>) -> Result<Vec<u8>, CryptolensError> {
    let settings = Settings::new()
        .with_json(
            r#"{
                "version": 1,
                "verify": {
                    "verify_after_sign": false,
                    "ocsp_fetch": false,
                    "remote_manifest_fetch": false
                }
            }"#,
        )
        .map_err(|e| CryptolensError::C2paError(e.to_string()))?;
    let ctx = Context::new()
        .with_settings(settings)
        .map_err(|e| CryptolensError::C2paError(e.to_string()))?;

    let manifest_json = serde_json::json!({
        "claim_generator_info": [{
            "name": req.claim_generator,
            "version": "0.2.0-research"
        }],
        "assertions": [
            {
                "label": "c2pa.actions.v2",
                "data": {
                    "actions": [
                        {
                            "action": if req.parent_ingredient.is_some() { "c2pa.edited" } else { "c2pa.created" },
                            "digitalSourceType": req.digital_source_type_uri,
                            "description": "CRYPTOLENS M02 research-only non-production test signature"
                        }
                    ]
                }
            }
        ]
    });

    let manifest_str = serde_json::to_string(&manifest_json)
        .map_err(|e| CryptolensError::SerializationError(e.to_string()))?;

    let mut builder = Builder::from_context(ctx)
        .with_definition(&manifest_str)
        .map_err(|e| CryptolensError::C2paError(e.to_string()))?;

    if let Some((parent_bytes, parent_title, parent_fmt)) = req.parent_ingredient {
        builder.set_intent(BuilderIntent::Edit);
        let ing_json = serde_json::json!({
            "title": parent_title,
            "relationship": "parentOf"
        });
        let ing_str = serde_json::to_string(&ing_json)
            .map_err(|e| CryptolensError::SerializationError(e.to_string()))?;
        let mut parent_cursor = Cursor::new(parent_bytes);
        builder
            .add_ingredient_from_stream(&ing_str, parent_fmt.c2pa_format(), &mut parent_cursor)
            .map_err(|e| CryptolensError::C2paError(e.to_string()))?;
    }

    let signer = create_signer::from_keys(
        req.cert_chain_pem,
        req.private_key_pem,
        SigningAlg::Es256,
        None,
    )
    .map_err(|e| CryptolensError::C2paError(e.to_string()))?;

    let mut src_cursor = Cursor::new(req.source_bytes);
    let mut dst_vec = Vec::new();
    let mut dst_cursor = Cursor::new(&mut dst_vec);
    builder
        .sign(
            signer.as_ref(),
            req.format.c2pa_format(),
            &mut src_cursor,
            &mut dst_cursor,
        )
        .map_err(|e| CryptolensError::C2paError(e.to_string()))?;

    Ok(dst_vec)
}
