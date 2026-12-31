//! The UI test harness builder. Same file as `tests/support/mod.rs`, which the integration tests
//! include; keep the two in step.
//!
//! `egui_kittest` panics on a character no installed font draws. CI embeds craft-fonts, so that
//! check stays on there. A build without craft-fonts (a local run, or the coverage shards) has no
//! face for symbols or CJK, so those tests draw them as boxes instead of failing (#2871).

use egui_kittest::HarnessBuilder;

/// A harness builder that panics on missing glyphs only when craft-fonts are embedded.
pub fn builder<S>() -> HarnessBuilder<S> {
    let builder = HarnessBuilder::default();
    if crate::theme::CRAFT_FONTS.is_empty() { builder.allow_missing_glyphs() } else { builder }
}
