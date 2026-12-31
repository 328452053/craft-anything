# A refused action says whether Auto mode or the project's approvals refused it

What changed: when a builder is refused permission for something, the notice says why: Auto mode
refuses it unless you choose otherwise, or this project's approvals refuse it. What is refused is the
same as before.
Why: the notice gave no reason, so a refusal looked like a fault when nobody had chosen it.
How to change it back: it has no switch of its own; to be asked instead of refused, use Approvals or
type the `/approvals … ask` command the notice gives.
PR: #3466
