//! Main-thread access to the app's macOS URL event listener.

use block2::{Block, RcBlock};
use objc2::rc::Retained;
use objc2::{MainThreadMarker, MainThreadOnly, extern_class, extern_methods};
use objc2_foundation::{NSObject, NSString};

extern_class!(
    #[unsafe(super(NSObject))]
    #[name = "CraftAnythingOpenURL"]
    #[thread_kind = MainThreadOnly]
    struct Listener;
);

impl Listener {
    extern_methods!(
        #[unsafe(method(install))]
        fn install(mtm: MainThreadMarker);

        #[unsafe(method(wakeWith:))]
        fn wake_with(block: &Block<dyn Fn()>, mtm: MainThreadMarker);

        #[unsafe(method(takeURL))]
        fn take_url(mtm: MainThreadMarker) -> Option<Retained<NSString>>;
    );
}

pub fn install() {
    if let Some(mtm) = MainThreadMarker::new() {
        Listener::install(mtm);
    }
}

pub fn wake_with(ctx: eframe::egui::Context) {
    if let Some(mtm) = MainThreadMarker::new() {
        Listener::wake_with(&RcBlock::new(move || ctx.request_repaint()), mtm);
    }
}

pub fn take_url() -> Option<String> {
    Listener::take_url(MainThreadMarker::new()?).map(|url| url.to_string())
}
