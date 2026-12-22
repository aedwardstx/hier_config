//! Interactive `SafeHtml` SSR Studio UI mounted at `/` on `hier_config_server`.

#![forbid(unsafe_code)]

#[cfg(feature = "ssr")]
pub mod assets;
#[cfg(feature = "ssr")]
pub mod html;
#[cfg(feature = "ssr")]
pub mod router;
pub mod state;
#[cfg(feature = "ssr")]
pub mod views;

#[cfg(feature = "ssr")]
pub use html::SafeHtml;
#[cfg(feature = "ssr")]
pub use router::{build_app_router, ui_router};
pub use state::{
    AssertionBlame, AssertionFailureDiagnosis, AssertionItem, AssertionWitness,
    AssertionZeroRowStage, NEUTRAL_DOMAINS, StudioQuery,
};
#[cfg(feature = "ssr")]
pub use views::{StudioPageData, render_studio_html};
