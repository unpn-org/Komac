use std::borrow::Cow;

use tracing::warn;

use super::NsisState;

pub(super) fn simulate(
    function: &str,
    _: &mut NsisState<'_>,
    stack: &mut Vec<Cow<'_, str>>,
) -> bool {
    if function != "download" {
        return false;
    }
    // NSISdl::download consumes file, URL, and optional switches, then pushes
    // "success" or an error message. Treat downloads as successful so analysis
    // can continue past prerequisite bootstrapper steps.
    while stack.last().is_some_and(|arg| arg.starts_with("/")) {
        stack.pop();
    }
    if stack.len() >= 2 {
        stack.pop();
        stack.pop();
    }
    stack.push(Cow::Borrowed("success"));
    warn!(
        "NSISdl download success is assumed; external prerequisites were not downloaded or executed"
    );
    true
}
