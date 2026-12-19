//! Interactive Leptos SSR Studio UI mounted at `/` on `hier_config_server`.

#![forbid(unsafe_code)]
#![recursion_limit = "256"]

#[cfg(feature = "ssr")]
pub mod assets;
#[cfg(feature = "ssr")]
pub mod router;
pub mod state;
#[cfg(feature = "ssr")]
pub mod views;

#[cfg(feature = "ssr")]
pub use router::{build_app_router, ui_router};
pub use state::{NEUTRAL_DOMAINS, StudioQuery};
#[cfg(feature = "ssr")]
pub use views::{StudioPageData, render_studio_html};
