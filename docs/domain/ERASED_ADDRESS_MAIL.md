# Erased Addresses and Customer Mail

How an erased person's email address stops receiving mail, and what staff see afterwards. The decision and its
limits are in [ADR-0079](../ADRs/ADR-0079-an-erased-persons-address-gets-no-mail.md).

## At the erasure

`GDPRDeletionService.process_deletion_request` does, in one transaction:

1. Locks the user row, then every customer the person belongs to or whose contact is the person's address.
2. Blocks the address: an `erased` row in `EmailSuppression`, keyed by the hash of the normalised address, with no
   stored copy.
3. Scrubs stored messages that name the address (`scrub_erased_emails`); undelivered ones are cancelled.
4. After the anonymisation, clears the address where it is still a customer's contact
   (`clear_erased_contact`), one `customer_contact_cleared` event per customer.

A failed erasure rolls all of it back.

## Afterwards

- **Sending.** `EmailSuppressionService.deliverable()` drops the address at entry; `refuse_erased_dispatch()` stops a
  message that got past entry before the provider call.
- **Notices.** Every document and payment notice asks `notice_recipient()` (`apps/customers/recipients.py`) for
  the customer's current contact. A customer with no usable contact gets nothing, and `hold_notice()` writes one
  `notice_held` event per document and template, with no address. Issued documents keep the buyer email they were
  issued with; it is never used to send. Other customer mail that reads the contact directly (status and currency
  notices) is refused at entry when the contact is empty, and writes no hold.
- **Contacts.** A customer save refuses an erased person's address as its contact (`ErasedAddressError`, in
  `apps/customers/erasure_guard.py`). Staff see a field error; portal routes answer a generic 400.

## What staff do

- **Find customers waiting for a contact.** Customers, filter "No contact email" (`?contact=missing`). Rows without
  a contact carry the same badge. There is no other alert: each later document or payment notice writes its own
  hold, once per document and template. The credit-note sweep retries a held credit note, so it goes out once a
  contact is set; other notices are not sent again.
- **Set a new contact.** Edit the customer and save a new contact email. The next notice goes to it.
- **The same person comes back.** Confirming a new registration or setting a password through an emailed link
  lifts the block on their address. An administrator can also lift it from the form that refused it: the offer
  beside the error asks for confirmation, then they save the form again. Other staff see only the field error.

## Records

| Action | Written by | Object | Metadata |
|---|---|---|---|
| `customer_contact_cleared` | `clear_erased_contact` | the customer | none of the address |
| `notice_held` | `hold_notice` | the document (the payment, for payment notices) | `customer_id`, `template_key` |
| `erased_address_released` | `lift_erased_block` | none | `reason`: `staff`, `registration_confirmed` or `password_set` |

All three are erasure proof actions (`ERASURE_PROOF_ACTIONS`).

## Tests

- `tests/audit/test_gdpr_erased_address_acceptance.py`: the walk from erasure to a held notice, the filter, a new
  contact and the next notice.
- Structural guards: no notice is addressed to `bill_to_email` or `customer_email`
  (`tests/billing/test_notice_recipient_sites.py`); only `clear_erased_contact` rewrites contacts in bulk
  (`tests/audit/test_gdpr_contact_clear.py`); only `lift_erased_block` lifts an erased block
  (`tests/notifications/test_lift_erased_block.py`).
- PostgreSQL races: `tests/audit/test_gdpr_contact_clear_postgres.py`, `tests/notifications/test_erased_dispatch_race_postgres.py`.
