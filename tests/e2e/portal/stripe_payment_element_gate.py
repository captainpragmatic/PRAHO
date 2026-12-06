"""Stripe's Payment Element under the enforced strict CSP (#206), opt-in.

Selected explicitly by `make test-e2e-stripe` against a stack started with `make dev-e2e-stripe-bg`,
which takes the operator's exported Stripe TEST keys (PRAHO_E2E_STRIPE=1). The filename is outside
default pytest discovery: the ordinary stack carries no provider credentials.

It records every CSP violation on the page (Stripe's own frames carry their own policy) and fails
listing them, so a needed allowance is named by evidence rather than guessed.
"""

import os
import re

from playwright.sync_api import expect

from tests.e2e.helpers import BASE_URL
from tests.e2e.helpers.csp import ensure_csp_capture, read_csp_violations
from tests.e2e.helpers.orders import add_product

CHECKOUT_URL = f"{BASE_URL}/order/checkout/"
TEST_CARD = "4242 4242 4242 4242"


def test_payment_element_is_ready_and_takes_the_test_card(account_page) -> None:
    assert os.environ.get("PRAHO_E2E_STRIPE") == "1", (
        "Run via `make dev-e2e-stripe-bg` then `make test-e2e-stripe`, with Stripe TEST keys exported."
    )
    page, _ = account_page
    ensure_csp_capture(page)
    add_product(page)
    page.goto(CHECKOUT_URL)
    page.locator('input[name="payment_method"][value="card"]').check()
    page.locator('input[name="agree_terms"]').check()
    page.locator("#checkout-submit").click()
    expect(page).to_have_url(re.compile(r"/order/confirmation/[^/]+/$"))

    # The page enables the pay button on the Payment Element's `ready` event.
    expect(page.locator("#submit")).to_be_enabled(timeout=30_000)
    card = page.frame_locator("#payment-element iframe").first
    card.locator('input[name="number"]').fill(TEST_CARD)
    card.locator('input[name="expiry"]').fill("12 / 34")
    card.locator('input[name="cvc"]').fill("123")
    postal = card.locator('input[name="postalCode"]')
    if postal.count():
        postal.fill("010061")
    page.locator("#submit").click()

    # Stripe accepted the card: the page shows its success panel and no error.
    expect(page.locator("#payment-success")).to_be_visible(timeout=60_000)
    expect(page.locator("#payment-errors")).to_be_hidden()

    violations = read_csp_violations(page)
    assert violations == [], f"CSP violations around the Payment Element: {violations!r}"
