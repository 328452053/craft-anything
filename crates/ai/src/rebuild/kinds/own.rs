//! A person's own project, edited in place with nothing to recreate. There's no original to
//! compare it with and nothing may be added to it for our sake (no `--screenshot` option, no
//! mechanics sheet), so it's judged by what it does for itself: its build, then its tests.

use super::super::baseline;
use super::super::check::{OwnTestsOutcome, own_build_check, own_tests_run};
use super::*;

pub struct OwnBuildCheck;

impl Check for OwnBuildCheck {
    fn id(&self) -> &'static str {
        CheckResult::BUILD
    }

    fn run(&self, cx: &mut CheckCx) -> Result<CheckResult, ToolError> {
        let (passed, note) =
            own_build_check(&cx.ws.app_dir(), cx.ws.app_place(), &cx.ws.manifest.stack, cx.ws.manifest.toolchain.as_deref(), cx.editor(), &cx.stop(), &[])?;
        Ok(CheckResult::new(self.id(), cx.round, passed, note))
    }
}

pub struct OwnTestsCheck;

impl OwnTestsCheck {
    pub const ID: &'static str = "own-tests";
}

impl Check for OwnTestsCheck {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn run(&self, cx: &mut CheckCx) -> Result<CheckResult, ToolError> {
        let app = cx.ws.app_dir();
        let tool = stacks::toolchain_for(&cx.ws.manifest.stack, cx.ws.manifest.toolchain.as_deref(), &app);
        // What the tests did before the request (R2.7), unless the person turned that off: a
        // test that was failing already isn't held against the build.
        let before = cx.worker.own_tests_baseline(&cx.ws.root);
        let run = own_tests_run(&app, tool, 30, &cx.stop(), &[])?;
        let (outcome, note) = baseline::judge(before.as_ref(), tool.map_or("", |t| t.name.as_str()), run);
        cx.worker.own_tests_checked(&cx.ws.root, cx.round, outcome)?;
        Ok(CheckResult { skipped: outcome == OwnTestsOutcome::Skipped, ..CheckResult::new(self.id(), cx.round, outcome != OwnTestsOutcome::Failed, note) })
    }
}

/// What judges a person's own project, whatever kind it is.
pub(super) fn checks() -> Vec<Box<dyn Check>> {
    vec![Box::new(OwnBuildCheck), Box::new(OwnTestsCheck)]
}
