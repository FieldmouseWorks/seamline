//! Embedded view-only CAD console HTML/CSS/JS.
//!
//! Zero external CDNs or runtime network dependencies so the board works on
//! air-gapped PSAP networks. All EIDO fields are rendered through DOM
//! `textContent` APIs rather than `innerHTML` (`docs/GAPS.md`, G-19).

pub const BOARD_HTML: &str = include_str!("board.html");
