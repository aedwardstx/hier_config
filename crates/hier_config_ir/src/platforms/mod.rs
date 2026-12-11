//! Built-in platform-specific bidirectional [`crate::PlatformCodec`] implementations.

pub mod arista_eos;
pub mod cisco_ios;
pub mod juniper_junos;

pub use arista_eos::{ARISTA_EOS_CODEC, AristaEosCodec};
pub use cisco_ios::{CISCO_IOS_CODEC, CiscoIosCodec};
pub use juniper_junos::{JUNIPER_JUNOS_CODEC, JuniperJunosCodec};
