use std::borrow::Cow;

use tracing::warn;

use super::NsisState;

pub(super) fn simulate(
    function: &str,
    _: &mut NsisState<'_>,
    stack: &mut Vec<Cow<'_, str>>,
) -> bool {
    if !matches!(function, "GetAccountType" | "GetOriginalAccountType") {
        return false;
    }
    // The account type exports take no arguments and push one account type.
    stack.push(Cow::Borrowed("Admin"));
    warn!(%function, "UserInfo uses a simulated administrator account; account-dependent metadata requires independent validation");
    true
}
