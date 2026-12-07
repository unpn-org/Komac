use std::sync::OnceLock;

#[cfg(not(test))]
use komac_core::github::{set_github_ref, set_upstream};
#[cfg(not(test))]
use napi::bindgen_prelude::{Env, JsObjectValue, Object};
#[cfg(not(test))]
use napi_derive::napi;

#[cfg(not(test))]
use super::error::InvalidArgument;

static GITHUB_TOKEN: OnceLock<Option<String>> = OnceLock::new();

pub fn github_token() -> Option<&'static str> {
    GITHUB_TOKEN.get_or_init(|| None).as_deref()
}

#[cfg(not(test))]
fn get_env(env: &Object, name: &str) -> napi::Result<Option<String>> {
    Ok(env
        .get::<String>(name)?
        .filter(|value| !value.trim().is_empty()))
}

/// Copies configuration from JavaScript's `process.env` into the native binding.
#[cfg(not(test))]
#[napi(module_exports)]
fn configure(env: Env) -> napi::Result<()> {
    let process: Object = env.get_global()?.get_named_property("process")?;
    let process_env: Object = process.get_named_property("env")?;

    if let Some(repository) = get_env(&process_env, "KOMAC_REPOSITORY")? {
        set_upstream(
            repository
                .parse()
                .map_err(|error| InvalidArgument(format!("{error}")))?,
        );
    }

    if let Some(reference) = get_env(&process_env, "KOMAC_GITHUB_REF")? {
        set_github_ref(reference);
    }

    if let Some(dry_run) = get_env(&process_env, "DRY_RUN")? {
        dry_run
            .parse::<bool>()
            .map_err(|_| InvalidArgument("DRY_RUN must be true or false".into()))?;
    }

    let _ = GITHUB_TOKEN.set(get_env(&process_env, "GITHUB_TOKEN")?);

    Ok(())
}
