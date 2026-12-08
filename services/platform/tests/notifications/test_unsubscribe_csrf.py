"""An unsubscribe POST from a mail client needs no CSRF token.

#206 moved the page markup into a helper defined above UnsubscribeView; the view's csrf_exempt
decorator must stay on the view, or a one-click unsubscribe POST gets a 403.
"""

import uuid
from unittest.mock import patch

from django.test import Client, TestCase


class UnsubscribePostCSRFTests(TestCase):
    def test_a_token_post_without_csrf_unsubscribes(self) -> None:
        client = Client(enforce_csrf_checks=True)
        with patch(
            "apps.notifications.webhooks.EmailPreferenceService.process_unsubscribe", return_value=True
        ) as process:
            response = client.post(
                f"/notifications/unsubscribe/{uuid.uuid4()}/", data="{}", content_type="application/json"
            )

        self.assertEqual(response.status_code, 200)
        process.assert_called_once()
