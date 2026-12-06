"""The e-mail template preview keeps its inline styles under the strict CSP (#206).

The preview was a sandboxed srcdoc iframe, which inherits the page's nonce-only policy, so a stored
template's style attributes (every seeded template has them) were refused. The preview is now its own
document with a policy of its own: inline styles only, no scripts, framed only by our pages.
"""

from django.test import TestCase
from django.urls import reverse

from apps.notifications.models import EmailTemplate
from apps.users.models import User

BODY = '<p style="color: rgb(0, 128, 0)">Hello</p>'
PREVIEW_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src https: data:; frame-ancestors 'self'; sandbox"


class TemplatePreviewTests(TestCase):
    def setUp(self) -> None:
        self.template = EmailTemplate.objects.create(
            key="preview-csp", locale="en", subject="Preview", body_html=BODY, body_text="Hello", category="system"
        )
        self.admin = User.objects.create_superuser(email="preview-admin@example.test", password="x")
        self.url = reverse("notifications:template_preview", kwargs={"pk": self.template.pk})

    def test_preview_is_its_own_document_with_its_own_policy(self) -> None:
        self.client.force_login(self.admin)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content.decode(), BODY)
        self.assertEqual(response["Content-Security-Policy"], PREVIEW_CSP)

    def test_preview_is_for_administrators_only(self) -> None:
        staff = User.objects.create_user(email="preview-staff@example.test", is_staff=True, staff_role="support")
        self.client.force_login(staff)

        self.assertEqual(self.client.get(self.url).status_code, 403)

    def test_detail_page_frames_the_preview_instead_of_writing_srcdoc(self) -> None:
        self.client.force_login(self.admin)

        response = self.client.get(reverse("notifications:template_detail", kwargs={"pk": self.template.pk}))

        self.assertContains(response, f'data-src="{self.url}"')
        self.assertNotContains(response, "srcdoc")
