//! Built-in platform-specific [`crate::PlatformCodec`] implementations.

pub mod cisco_ios;

pub use cisco_ios::{CISCO_IOS_CODEC, CiscoIosCodec};
