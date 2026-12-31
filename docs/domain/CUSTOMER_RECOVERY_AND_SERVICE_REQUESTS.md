# Customer recovery and service requests

## Password recovery

Customers request recovery at Portal `/password-reset/`. Portal sends a signed
request to Platform, which checks the Portal origin and queues
`apps.users.tasks.send_password_reset_email` for every address, without looking the
account up, so neither the answer nor its timing depends on the account. The Django-Q
worker (`qcluster`) looks up the active account, generates the token and sends the
email through the configured Django email backend; recovery mail therefore needs the
worker running. The task never raises and is queued with `ack_failure`, so a failed
send is not redelivered, and it drops a request older than 15 minutes, so a link never
arrives long after it was asked for. Public acknowledgements do not confirm account
existence or email delivery. Delivery, template and configuration failures remain in
Platform error logs for staff to diagnose.
Portal transport outages and unavailable rate-limit infrastructure still show a
temporary service error, independently of the submitted account.

Set Platform's existing `portal.public_base_url` setting to the public Portal
origin, with no path. HTTP is accepted only for loopback hosts. Host headers and
customer input cannot choose the email destination. Configure Platform's normal
`EMAIL_*` settings and `DEFAULT_FROM_EMAIL` for actual delivery.

The email opens `/password-reset/confirm/<uid>/<token>/` on Portal. Portal stores
the credentials in the recovery session and redirects to a form without the token
in its URL. Platform validates the token and password under a user-row lock. Tokens
expire according to `PASSWORD_RESET_TIMEOUT` (two hours by default), and a successful
reset makes the token unusable. MFA remains enabled. Successful recovery clears
login lockout and returns the customer to login.

Reset-email requests have separate limits of five per IP per 15 minutes and five
per normalized email per 30 minutes. Confirmation submissions have their own limit
of five per IP and per reset link per 15 minutes. IP limits apply only when clients
are distinguishable through the configured trusted proxies. These counters are independent of login attempts;
opening the link or form consumes no quota. Platform's existing authentication
throttle also applies; its IP limit is shared by requests from a Portal host.
Recovery dispatch retains the authentication middleware's 100–500 ms response floor
with jitter. Mail is sent by the worker, so the request's own work is the same for every
address. What remains: the worker sends mail only for real accounts, so someone who can
measure how long the shared worker takes to reach their own later request could, weakly,
infer whether earlier requests had accounts. The request limits above bound that.

Existing Portal session-hash validation still rejects sessions created before a
password change. Native Platform recovery remains a separate staff-facing flow.

## Service requests

Active owners, billing members and technical members can open support requests for
upgrades or downgrades for their customer's active or suspended services. Suspension
and cancellation requests require an owner or billing role and a reason. This
ticket path is separate from commercial checkout: a request or approval creates no
payment, accepted tariff or resource assignment.

When paid plan changes are enabled and the active service is eligible, owners and
billing members use Portal **Change plan** for the actual quote/acceptance/payment
flow. Technical members keep the support path and cannot accept or pay a commercial
change. Compatible targets and the next recurring amount come from Platform, not
the displayed catalog card or a ticket note. See
[ADR-0074](../ADRs/ADR-0074-paid-hosting-plan-changes.md).

Portal calls `POST /api/services/<id>/actions/` with signed customer and user IDs,
action, reason, and a submission UUID. Platform creates the ticket and its
`ServiceRequest` record in one transaction. Retrying the same submission returns
the same receipt. Changing its payload returns a conflict instead of creating a
second ticket. The original customer, service, and requester remain on the request
even if someone edits the ticket's related-service field.
Portal retains an accepted submission UUID for POST retries after a lost redirect;
opening a fresh request form rotates it for the next request.
Bound POST retries also reach Platform after the service's status changes. Platform
returns a matching receipt while still checking current membership and ownership;
new submissions for inactive services remain rejected.

### Staff workflow

The Platform ticket includes a staff-only panel:

- **Approve** records approval and keeps the ticket in progress.
- **Reject** requires an internal explanation and closes the ticket.
- **Open service** opens the original service's Platform page.
- **Mark completed** records manual completion and closes an approved request. For a
  cancellation it also stops renewal, as described below.

Approval itself does not modify service status, provider resources, subscriptions,
prices, or invoices. For a supported paid change, billing staff opens the service's
commercial proposal page and shares its customer Portal login/checkout link. The
customer signs in and accepts/pays; the link grants no staff consent or payment
authority. A different authorized billing viewer may inspect status and cancel
where permitted, but acceptance/payment stay with the original requester.

Completing a cancellation schedules the service's subscription to end when its paid
period does, in the same transaction. The service keeps running until then, and no
further renewal is prepared or collected. The internal note and the audit event record
the subscription and its end date. A subscription already cancelled or scheduled to end
is left as it is. A service without a subscription has automatic renewal turned off.
If the cancellation cannot be recorded (the subscription is still pending activation, a
renewal payment is in progress, or the subscription or service belongs to another
customer), completion is refused and the request stays approved. A renewal proforma that
was issued but not paid stays open: the internal note names it, and the customer should
not pay it, because a cancelled subscription gets no further period. Completion does not
refund, end the service early or delete hosting data.

Only staff who may manage financial data (ADR-0024) can complete a cancellation. Support
can still approve or reject it, and can complete every other request.

Resource-only staff exceptions remain a separate named workflow with the proper
authority, same-customer ticket, reason, current revision/idempotent submission and
explicit acknowledgement that billing is unchanged. They do not fulfil a paid
upgrade by themselves. Verify the actual commercial and native outcome before
marking a ticket completed. Unsupported changes remain support/accounting work;
never revive the retired engine or edit service/subscription prices directly.

Decisions and their notes are private. Customer APIs return only the submission
receipt and normal customer-visible ticket data. Staff sends any public explanation
using the existing reply form. Identical decision retries do not add duplicate notes;
changed or stale decisions return a conflict and require reloading the ticket.

Pending and approved requests cannot be closed through generic close actions,
reply-and-close, or the inactivity worker. Reopening a closed ticket does not reset
the request's internal review state.

## Deployment and verification

Deploy Platform and apply migrations before updating Portal. The migrations create
request storage; earlier failed submissions have no records to backfill.

Deploy commercial checkout schema/API and its payment/review/fulfilment workers
before exposing Portal checkout. Keep `billing.hosting_plan_changes_enabled` off
until [the paid-change gates](../deployment/DEPLOYMENT.md#paid-hosting-plan-changes)
pass. Disabling new checkout must preserve existing accepted-change status and
recovery; it does not remove the support-ticket path.

Local browser verification uses the dedicated E2E databases and a file-based email
backend under `logs/e2e-mail/`. These messages are not sent externally. A production
delivery check must separately confirm the configured backend reaches an owned
mailbox and that the link opens the public HTTPS Portal origin.
