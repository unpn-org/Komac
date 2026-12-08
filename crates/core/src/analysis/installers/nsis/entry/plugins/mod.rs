mod access_control;
mod lang_dll;
mod log_ex;
mod ns_process;
mod nsis_dl;
mod std_utils;
pub mod system;
mod uac;
mod user_info;

use std::borrow::Cow;

use tracing::{debug, warn};

use super::{EntryError, NsisState};

type Handler = for<'data> fn(&str, &mut NsisState<'data>, &mut Vec<Cow<'data, str>>) -> bool;

const HANDLERS: &[(&str, Handler)] = &[
    ("AccessControl.dll", access_control::simulate),
    ("LangDLL.dll", lang_dll::simulate),
    ("LogEx.dll", log_ex::simulate),
    ("NSISdl.dll", nsis_dl::simulate),
    ("nsProcess.dll", ns_process::simulate),
    ("nsProcessW.dll", ns_process::simulate),
    ("StdUtils.dll", std_utils::simulate),
    ("System.dll", system::simulate),
    ("UAC.dll", uac::simulate),
    ("UserInfo.dll", user_info::simulate),
];

pub(super) fn call(
    state: &mut NsisState<'_>,
    dll_file_name: String,
    function: String,
    no_unload: bool,
) -> Result<(), EntryError> {
    let plugin_name = dll_file_name.rsplit(['\\', '/']).next().unwrap_or_default();
    if plugin_name.eq_ignore_ascii_case("INetC.dll") {
        // The script can retry based on the download result. Stop simulation
        // before it records metadata that depends on an unavailable payload.
        return Err(EntryError::UnsupportedPlugin {
            dll_file_name,
            function,
        });
    }
    let handler = HANDLERS
        .iter()
        .find(|(name, _)| plugin_name.eq_ignore_ascii_case(name))
        .map(|(_, handler)| *handler);
    let mut stack = state
        .stack
        .iter()
        .map(|value| Cow::Owned(value.to_string_lossy().into_owned()))
        .collect();
    if !handler.is_some_and(|simulate| simulate(&function, state, &mut stack)) {
        state.unmodeled_plugin_called = true;
        warn!(%dll_file_name, %function, "Unmodeled installer plugin; subsequent state requires independent validation");
    }
    debug!(
        "CallInstDLL: {dll_file_name} {function}{}",
        if no_unload { " /NOUNLOAD" } else { "" }
    );
    state.stack = stack
        .into_iter()
        .enumerate()
        .map(|(index, value): (_, Cow<'_, str>)| {
            // Preserve unchanged native values, including unpaired UTF-16 units.
            if let Some(original) = state.stack.get(index)
                && original.to_string_lossy() == value
            {
                original.clone()
            } else {
                state.encode(&value).into()
            }
        })
        .collect();
    Ok(())
}
