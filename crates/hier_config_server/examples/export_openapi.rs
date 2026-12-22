//! Prints the `hier_config_server` `OpenAPI` 3.1 schema as deterministic pretty JSON
//! for Rust -> TypeScript contract codegen (`openapi-typescript`).

use hier_config_server::http::ApiDoc;
use utoipa::OpenApi as _;

fn main() {
    let spec = ApiDoc::openapi();
    let json = serde_json::to_string_pretty(&spec).expect("serialize OpenAPI 3.1 JSON");
    println!("{json}");
}
