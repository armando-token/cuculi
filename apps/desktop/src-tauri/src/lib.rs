#![deny(unsafe_code)]

pub mod assets;
pub mod bridge;
pub mod commands;
#[cfg(feature = "e2e")]
pub mod e2e;
pub mod isolation;
pub mod launcher;
pub mod state;
pub mod studio_dto;
pub mod webkit_mac;

pub const HOST_NAME: &str = "antropic-desktop";

pub fn sdk_major_supported() -> u32 {
    antropic_contract::SDK_MAJOR_VERSION
}
