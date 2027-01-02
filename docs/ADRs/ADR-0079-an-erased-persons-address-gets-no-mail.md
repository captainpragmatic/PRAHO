# ADR-0079: An Erased Person's Address Gets No Mail

## Status

**Accepted** — 2027-01-02 (#934).

## Date

2027-01-02

## Authors

PRAHO maintainers

## Context

A GDPR erasure anonymised the account and, for a person's own customer, the customer record. The address itself
lived on elsewhere: as a company's contact email, as the buyer email frozen on issued invoices and proformas, as the
customer email on orders, and in mail already queued. Customer notices were addressed from those copies, so an
erased person could keep receiving invoices, reminders and payment mail about a company they had left.

## Decision

### 1. The erasure blocks the address

The existing `EmailSuppression` table gets an `erased` reason. The block is keyed by the hash of the normalised
address (`normalize_recipient`: exactly one mailbox, trimmed, lower case, a dot-atom quoted local part unquoted, an
IDNA domain) and keeps no copy of the address. The erasure writes it in its own transaction, before it sweeps stored
mail. A bounce, an expiry and the generic unsuppress never remove it; an existing row is upgraded and keeps its
marketing opt-out.

### 2. Mail to it is refused at entry and at dispatch

`EmailSuppressionService.deliverable()` drops empty, placeholder, malformed and blocked entries from To, CC and BCC
before anything is stored. The worker and the synchronous send ask again (`refuse_erased_dispatch`) right before the
provider call. The erasure scrubs every stored message that names the address: recipients, subject and bodies go,
and undelivered mail is cancelled.

### 3. Its contacts are cleared

The erasure clears the address where it is a customer's contact email (`clear_erased_contact`, a
`customer_contact_cleared` event). It locks the user row, then the customers, then the suppression row, tickets and
messages, in that order.

### 4. Notices go to the customer's current contact

Every document and payment notice (invoices, proformas, credit notes, orders, payments, plan changes) asks
`notice_recipient()`: the customer's live contact email, or nothing. The address frozen on an issued document (an
invoice's `bill_to_email`, an order's `customer_email`) is never a recipient, and a structural test keeps it so. With
no usable contact the notice is held: nothing is sent, and one `notice_held` event names the document and template.
Other customer mail that reads the contact directly (status and currency notices) is refused at entry when the
contact is empty, and writes no hold. **This changes behaviour:** a customer whose documents carried a separate billing
address now gets its notices at its contact email. A per-document delivery address is a separate decision.

### 5. The block stays until the mailbox is proven or an administrator lifts it

A customer save refuses an erased person's address as its contact (`ErasedAddressError`): a field error on the staff
forms, a generic 400 on the portal routes. Confirming a registration or setting a password through an emailed link
proves the person controls the mailbox, and lifts the block. An administrator can lift it from the form that refused
it; other staff see only the field error.
`EmailSuppressionService.lift_erased_block()` is the only way the block goes: it cancels and scrubs undelivered mail
for the address first, keeps a marketing opt-out, and writes an `erased_address_released` event with the acting user
and the reason, and no address.

### 6. Staff can see it

The customer list has a "no contact email" filter (`contact=missing`) and badge. A `notice_held` event is written
once per document and template. Whether a held notice is tried again depends on its workflow: the credit-note sweep
retries communication, so a held credit note goes out once a contact is set; other notices are sent once, at their
event. The filter is the standing signal.

`customer_contact_cleared`, `notice_held` and `erased_address_released` are erasure proof actions.

## Limits

- **L1.** A message already being handed to the provider when the erasure commits can still go out.
- **L2.** A message stored by a sender that raced the erasure is refused and scrubbed at its next dispatch attempt.
  If the block is lifted before that sender commits, the message is sent.
- **L3.** Account mail (login, password reset, invitation, the registration link) goes to an account's own address
  and is outside the block.
- **L4.** A contact written by a save that raced the erasure stays blocked (no mail). The first held notice that
  finds the row free clears it.
- **L5.** Plan-change and currency notices are not re-sent or re-addressed.
- **L6.** The guarantee is prospective; only the account's current address is blocked; the hash is unkeyed.
- **L7.** An existing deadlock shape between a delivery callback and a worker on an expired suppression row can now
  involve an erasure. PostgreSQL ends one side; a failed erasure rolls back whole and is run again.
- **L8.** Stored copies that send nothing are not cleaned here: unsubscribe tokens, a provider callback buffered
  after the erasure's sweep (the sweep deletes those already buffered), queued password-reset tasks, a gift's
  recorded target.

## Not built

A dispatch check that a queued message's recipient is still the customer's current contact (a contact change is not
an erasure matter). A new block model, per-address locks, refusals in `create_user`, changes to membership writers,
and deletion of unsubscribe tokens were considered and left out.

## Consequences

- One normaliser and one block serve the erasure, entry, dispatch, the contact clear and the contact guard.
- Senders no longer choose an address: a new sender that reads a frozen copy fails the structural test.
- Domain note: [Erased addresses and customer mail](../domain/ERASED_ADDRESS_MAIL.md).
