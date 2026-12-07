use std::borrow::Cow;

use super::NsisState;

pub(super) fn simulate(
    function: &str,
    _: &mut NsisState<'_>,
    stack: &mut Vec<Cow<'_, str>>,
) -> bool {
    match function {
        "_FindProcess" | "_KillProcess" | "_CloseProcess" => {
            // Analysis starts with no application processes running. Replace the
            // process name argument with the plugin's "no match" result.
            if stack.pop().is_none() {
                return false;
            }
            stack.push(Cow::Borrowed("603"));
            true
        }
        _ => false,
    }
}
