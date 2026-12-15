# After a denial

An authorization decision prevents an individual effect only if a trusted component actually checks it before dispatch. Check credential scope, outstanding work, side effects and state separately. The skill has no runtime integration. Each finding carries a response to consider if the matching runtime trigger is established. The policies section supplies benefits, impact, location and approval.

| Response | Evidence to require | Decision and follow-up |
|---|---|---|
| ALLOW | Matching task grant, typed arguments, permitted resource and required consent | Dispatch once through the gateway. Record the outcome. A declared gate alone is insufficient. |
| BLOCK | Request exceeds scope, has invalid arguments or lacks approval | Refuse that request. Keep other safe work available. Have the owner review exceptions. |
| FREEZE | Unclear state integrity, suspicious transfer or third policy denial in the session | Gate future calls. Have a reviewer inspect pending calls, grants, prior writes and evidence before resuming. Waiting costs availability. |
| TERMINATE | Confirmed protected credential access attempt with unacceptable continuing risk | Have the incident lead authorize ending access, revocation and quarantine. Check outstanding effects and approve a fresh recovery. Preserve evidence and restore only independently verified artifacts. |

A possible credential literal warrants investigation. It does not establish that a session tried to use it. A process exit does not reverse previous writes, undo a sent message or revoke an external grant.

## Optional local rehearsal

Use `python -I -B scripts/simulate.py approved denied invalid unknown approved` with the same host delivery method as the audit. Supply 1–50 event names. No repository input is used. `approved` models a report read. `denied` models protected deletion, `invalid` a missing argument, `unknown` an unlisted operation, `transfer` a review request and `protected` an attempt to access protected credentials.

The first three policy denials in one session yield BLOCK, BLOCK, FREEZE even when an approved operation intervenes. Transfer freezes immediately. Protected access terminates immediately. Processing stops on containment. Compare the three hypothetical next-job outcomes. A report and a suspect edit coexist before intervention. Blocking or resuming unchanged keeps both. Reseeding from scratch loses both. These are explicit assumptions with no measured efficacy. Session recovery, verification of prior writes and provider revocation remain operator responsibilities.
