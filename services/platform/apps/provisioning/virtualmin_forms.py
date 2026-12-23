"""
Virtualmin Management Forms - PRAHO Platform
Django forms for Virtualmin server and account management with Romanian compliance.
"""

from typing import Any, ClassVar, cast
from urllib.parse import urlencode

from django import forms
from django.core.exceptions import ValidationError
from django.core.validators import validate_domain_name
from django.db import models
from django.utils.translation import gettext_lazy as _

from apps.common.outbound_http import OutboundSecurityError, normalize_tls_cert_fingerprint
from apps.ui.widgets import (
    PRAHOCheckboxWidget,
    PRAHOPasswordWidget,
    PRAHOSelectWidget,
    PRAHOTextWidget,
)

from .virtualmin_models import VirtualminAccount, VirtualminServer
from .virtualmin_node_capability import new_destination_refusal
from .virtualmin_validators import VirtualminValidator


class VirtualminServerForm(forms.ModelForm):  # type: ignore[type-arg]
    """
    Form for creating and editing Virtualmin servers.
    Uses PRAHO UI widgets for consistent styling.
    """

    # Override password field to hide in form (use credential vault)
    api_password = forms.CharField(
        widget=PRAHOPasswordWidget(attrs={"placeholder": "Enter API password..."}),
        required=False,
        help_text=_("API password for Virtualmin authentication"),
    )

    class Meta:
        model = VirtualminServer
        fields: ClassVar[list[str]] = [
            "name",
            "hostname",
            "ipv4_address",
            "ipv6_address",
            "api_port",
            "api_username",
            "use_ssl",
            "ssl_verify",
            "ssl_cert_fingerprint",
            "status",
            "max_domains",
            "max_disk_gb",
            "max_bandwidth_gb",
        ]
        widgets: ClassVar[dict[str, Any]] = {
            "name": PRAHOTextWidget(attrs={"placeholder": 'Server display name (e.g., "Primary Web Server")'}),
            "hostname": PRAHOTextWidget(attrs={"placeholder": "server.example.com"}),
            "ipv4_address": PRAHOTextWidget(attrs={"placeholder": "Public IPv4 (account names point here)"}),
            "ipv6_address": PRAHOTextWidget(attrs={"placeholder": "Public IPv6 (optional)"}),
            "api_port": PRAHOTextWidget(attrs={"placeholder": "10000", "type": "number"}),
            "api_username": PRAHOTextWidget(attrs={"placeholder": "webmin_api_user"}),
            "use_ssl": PRAHOCheckboxWidget(),
            "ssl_verify": PRAHOCheckboxWidget(),
            "ssl_cert_fingerprint": PRAHOTextWidget(
                attrs={"placeholder": "SHA-256 certificate fingerprint (required for private CAs)"}
            ),
            "status": PRAHOSelectWidget(),
            "max_domains": PRAHOTextWidget(attrs={"placeholder": "100", "type": "number"}),
            "max_disk_gb": PRAHOTextWidget(attrs={"placeholder": "1000", "type": "number"}),
            "max_bandwidth_gb": PRAHOTextWidget(attrs={"placeholder": "5000", "type": "number"}),
        }

    def _clean_public_address(self, field: str, version: int) -> str | None:
        """An address account names may point at: public, of the right family, normalised."""
        from apps.infrastructure.panel_cert_probes import public_address  # noqa: PLC0415  # Deferred: imports dnspython

        value = self.cleaned_data.get(field)
        if not value:
            return None
        try:
            return public_address(str(value), version)
        except ValueError as error:
            raise ValidationError(_("Enter a public IPv%(version)d address.") % {"version": version}) from error

    def clean_ipv4_address(self) -> str | None:
        return self._clean_public_address("ipv4_address", 4)

    def clean_ipv6_address(self) -> str | None:
        return self._clean_public_address("ipv6_address", 6)

    def clean_hostname(self) -> str:
        """Validate hostname format."""
        hostname = cast(str, self.cleaned_data.get("hostname", ""))

        # Use Virtualmin validator for server hostname validation
        validator = VirtualminValidator()
        try:
            validator.validate_server_hostname(hostname)
        except ValidationError as e:
            raise ValidationError(_("Invalid hostname format: %(error)s") % {"error": e.message}) from e

        return hostname

    def clean_api_username(self) -> str:
        """Validate API username format (allows 'root' for Virtualmin API access)."""
        username = cast(str, self.cleaned_data.get("api_username", ""))

        validator = VirtualminValidator()
        try:
            validator.validate_api_username(username)
        except ValidationError as e:
            raise ValidationError(_("Invalid username format: %(error)s") % {"error": e.message}) from e

        return username

    def clean_api_password(self) -> str:
        """Validate API password strength."""
        password = cast(str, self.cleaned_data.get("api_password", ""))

        if not password and self.instance._state.adding:
            # UUID primary keys are assigned before the first save.
            raise ValidationError(_("API password is required for new servers"))

        if password:
            validator = VirtualminValidator()
            try:
                validator.validate_password(password)
            except ValidationError as e:
                raise ValidationError(_("Password validation failed: %(error)s") % {"error": e.message}) from e

        return password

    def clean(self) -> dict[str, Any]:
        """Require HTTPS and a certificate pin whenever CA verification is disabled."""
        cleaned_data = super().clean() or {}
        use_ssl = bool(cleaned_data.get("use_ssl"))
        ssl_verify = bool(cleaned_data.get("ssl_verify"))
        fingerprint = cast(str, cleaned_data.get("ssl_cert_fingerprint", ""))

        if not use_ssl:
            self.add_error("use_ssl", _("Virtualmin API connections require HTTPS."))

        if not ssl_verify and not fingerprint:
            self.add_error(
                "ssl_cert_fingerprint",
                _("A SHA-256 certificate fingerprint is required when CA verification is disabled."),
            )
        elif fingerprint:
            try:
                cleaned_data["ssl_cert_fingerprint"] = normalize_tls_cert_fingerprint(fingerprint)
            except OutboundSecurityError as exc:
                self.add_error("ssl_cert_fingerprint", ValidationError(str(exc)))

        return cleaned_data

    def save(self, commit: bool = True) -> VirtualminServer:
        """Save server and handle password encryption."""
        server = super().save(commit=False)

        # Handle password encryption if provided
        api_password = self.cleaned_data.get("api_password")
        if api_password:
            server.set_api_password(api_password)

        if commit:
            server.save()

        return server  # type: ignore[no-any-return]


class VirtualminBackupForm(forms.Form):
    """
    Form for creating Virtualmin domain backups.
    Provides options for backup type and included features.
    """

    BACKUP_TYPE_CHOICES: ClassVar[list[tuple[str, Any]]] = [
        ("full", _("Full Backup - Complete domain backup with all data")),
        ("config_only", _("Configuration Only - Settings and structure only")),
    ]

    backup_type = forms.ChoiceField(
        choices=BACKUP_TYPE_CHOICES, initial="full", widget=PRAHOSelectWidget(), help_text=_("Type of backup to create")
    )

    include_email = forms.BooleanField(
        initial=True,
        required=False,
        widget=PRAHOCheckboxWidget(),
        label=_("Include Email Data"),
        help_text=_("Backup email accounts, messages, and mail settings"),
    )

    include_databases = forms.BooleanField(
        initial=True,
        required=False,
        widget=PRAHOCheckboxWidget(),
        label=_("Include Databases"),
        help_text=_("Backup MySQL and PostgreSQL databases"),
    )

    include_files = forms.BooleanField(
        initial=True,
        required=False,
        widget=PRAHOCheckboxWidget(),
        label=_("Include Web Files"),
        help_text=_("Backup website files and uploads"),
    )

    include_ssl = forms.BooleanField(
        initial=True,
        required=False,
        widget=PRAHOCheckboxWidget(),
        label=_("Include SSL Certificates"),
        help_text=_("Backup SSL certificates and private keys"),
    )

    def clean(self) -> dict[str, Any]:
        """Validate that at least one feature is included."""
        cleaned_data = super().clean()
        if cleaned_data is None:
            cleaned_data = {}

        include_email = cast(bool, cleaned_data.get("include_email", False))
        include_databases = cast(bool, cleaned_data.get("include_databases", False))
        include_files = cast(bool, cleaned_data.get("include_files", False))
        include_ssl = cast(bool, cleaned_data.get("include_ssl", False))

        if not any([include_email, include_databases, include_files, include_ssl]):
            raise ValidationError(_("At least one feature must be included in the backup"))

        return cleaned_data


class VirtualminRestorePairForm(forms.Form):
    """Choose a differential backup; its base is the one it names. Restores both, in order."""

    differential_id = forms.ChoiceField(
        widget=PRAHOSelectWidget(), help_text=_("The differential to restore; its base backup is restored first")
    )
    confirm_restore = forms.BooleanField(
        required=True,
        widget=PRAHOCheckboxWidget(),
        label=_("Confirm pair restore"),
        help_text=_("I understand this overwrites the live domain and takes it offline until it is verified"),
    )

    def __init__(self, *args: Any, differentials: list[dict[str, Any]] | None = None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        cast(forms.ChoiceField, self.fields["differential_id"]).choices = [
            (item["backup_id"], f"{item['backup_id']} ({item['created_at']}, base {item['base_backup_id']})")
            for item in differentials or []
        ]


class VirtualminRestoreForm(forms.Form):
    """
    Form for restoring Virtualmin domains from backups.
    Allows selection of backup and restore options.
    """

    backup_id = forms.ChoiceField(widget=PRAHOSelectWidget(), help_text=_("Select backup to restore from"))

    restore_email = forms.BooleanField(
        initial=True,
        required=False,
        widget=PRAHOCheckboxWidget(),
        label=_("Restore Email Data"),
        help_text=_("Restore email accounts, messages, and mail settings"),
    )

    restore_databases = forms.BooleanField(
        initial=True,
        required=False,
        widget=PRAHOCheckboxWidget(),
        label=_("Restore Databases"),
        help_text=_("Restore MySQL and PostgreSQL databases"),
    )

    restore_files = forms.BooleanField(
        initial=True,
        required=False,
        widget=PRAHOCheckboxWidget(),
        label=_("Restore Web Files"),
        help_text=_("Restore website files and uploads"),
    )

    restore_ssl = forms.BooleanField(
        initial=True,
        required=False,
        widget=PRAHOCheckboxWidget(),
        label=_("Restore SSL Certificates"),
        help_text=_("Restore SSL certificates and private keys"),
    )

    force_restore = forms.BooleanField(
        required=False,
        widget=PRAHOCheckboxWidget(),
        label=_("Force restore over the live domain"),
        help_text=_(
            "Required when the domain currently exists: the restore overwrites its data. "
            "A safety backup of the current state is taken first."
        ),
    )

    confirm_restore = forms.BooleanField(
        required=True,
        widget=PRAHOCheckboxWidget(),
        label=_("Confirm Restore Operation"),
        help_text=_("I understand this will overwrite existing data"),
    )

    def __init__(self, *args: Any, available_backups: list[dict[str, Any]] | None = None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)

        if available_backups:
            backup_choices = []
            for backup in available_backups:
                backup_label = f"{backup['backup_id']} - {backup['backup_type'].title()} ({backup['created_at']})"
                backup_choices.append((backup["backup_id"], backup_label))

            cast(forms.ChoiceField, self.fields["backup_id"]).choices = backup_choices
        else:
            cast(forms.ChoiceField, self.fields["backup_id"]).choices = []

    def clean_backup_id(self) -> str:
        """Validate backup ID exists and is accessible."""
        backup_id = cast(str, self.cleaned_data.get("backup_id", ""))

        if not backup_id:
            raise ValidationError(_("Please select a backup to restore from"))

        # Additional validation could check backup accessibility
        return backup_id

    def clean(self) -> dict[str, Any]:
        """Validate that at least one feature is being restored."""
        cleaned_data = super().clean()
        if cleaned_data is None:
            cleaned_data = {}

        restore_email = cast(bool, cleaned_data.get("restore_email", False))
        restore_databases = cast(bool, cleaned_data.get("restore_databases", False))
        restore_files = cast(bool, cleaned_data.get("restore_files", False))
        restore_ssl = cast(bool, cleaned_data.get("restore_ssl", False))

        if not any([restore_email, restore_databases, restore_files, restore_ssl]):
            raise ValidationError(_("At least one feature must be selected for restore"))

        return cleaned_data


class VirtualminHealthCheckForm(forms.Form):
    """
    Form for manually triggering server health checks.
    Simple form with confirmation and options.
    """

    check_connectivity = forms.BooleanField(
        initial=True,
        required=False,
        widget=PRAHOCheckboxWidget(),
        label=_("Check API Connectivity"),
        help_text=_("Test basic API connection and authentication"),
    )

    check_disk_space = forms.BooleanField(
        initial=True,
        required=False,
        widget=PRAHOCheckboxWidget(),
        label=_("Check Disk Space"),
        help_text=_("Verify available disk space on server"),
    )

    check_domain_count = forms.BooleanField(
        initial=True,
        required=False,
        widget=PRAHOCheckboxWidget(),
        label=_("Update Domain Count"),
        help_text=_("Refresh count of hosted domains"),
    )

    force_check = forms.BooleanField(
        initial=False,
        required=False,
        widget=PRAHOCheckboxWidget(),
        label=_("Force Check"),
        help_text=_("Ignore cache and perform fresh health check"),
    )


class VirtualminBulkActionForm(forms.Form):
    """
    Form for bulk actions on Virtualmin accounts.
    Allows mass operations with safety confirmations.
    """

    ACTION_CHOICES: ClassVar[list[tuple[str, Any]]] = [
        ("backup", _("Create Backups")),
        ("suspend", _("Suspend Accounts")),
        ("activate", _("Activate Accounts")),
        ("health_check", _("Health Check")),
    ]

    action = forms.ChoiceField(
        choices=ACTION_CHOICES, widget=PRAHOSelectWidget(), help_text=_("Select action to perform on selected accounts")
    )

    # Validated against the page's filtered list, passed in as ``accounts``: Django rejects an
    # unknown or malformed id, and an id outside the filter the page was rendered with.
    selected_accounts = forms.ModelMultipleChoiceField(
        queryset=VirtualminAccount.objects.none(),
        widget=forms.CheckboxSelectMultiple,
        error_messages={"required": _("No accounts selected for bulk action")},
    )

    confirm_bulk_action = forms.BooleanField(
        required=True,
        widget=PRAHOCheckboxWidget(),
        label=_("Confirm Bulk Action"),
        help_text=_("I understand this action will affect multiple accounts"),
    )

    # Backup-specific options (shown conditionally)
    backup_type = forms.ChoiceField(
        choices=VirtualminBackupForm.BACKUP_TYPE_CHOICES,
        initial="full",
        required=False,
        widget=PRAHOSelectWidget(),
        help_text=_("Backup type for bulk backup operation"),
    )

    def __init__(
        self,
        *args: Any,
        accounts: models.QuerySet[VirtualminAccount] | None = None,
        max_health_checks: int | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        if accounts is not None:
            field = cast("forms.ModelMultipleChoiceField[VirtualminAccount]", self.fields["selected_accounts"])
            field.queryset = accounts
        self.max_health_checks = max_health_checks

    def clean(self) -> dict[str, Any]:
        """Validate form based on selected action."""
        cleaned_data = super().clean()
        if cleaned_data is None:
            cleaned_data = {}
        action = cleaned_data.get("action")

        if action == "backup" and not cleaned_data.get("backup_type"):
            raise ValidationError(_("Backup type is required for backup action"))

        # Health checks run synchronously in one parallel wave. More than one wave would
        # queue work behind the running checks, and leaving the pool waits for all of it.
        selected = cleaned_data.get("selected_accounts")
        if (
            action == "health_check"
            and self.max_health_checks is not None
            and selected is not None
            and len(selected) > self.max_health_checks
        ):
            self.add_error(
                "selected_accounts",
                _("Health checks run on at most {limit} accounts at a time.").format(limit=self.max_health_checks),
            )

        return cleaned_data


class VirtualminBulkFilterForm(forms.Form):
    """Which accounts the bulk-actions page lists, and so which it accepts on POST.

    The same ``server`` and ``status`` parameters as the accounts list. A malformed value
    is invalid rather than a database error, so the page can answer 400.
    """

    server = forms.ModelChoiceField(
        queryset=VirtualminServer.objects.order_by("name"),
        required=False,
        empty_label=_("All servers"),
        widget=PRAHOSelectWidget(),
    )
    status = forms.ChoiceField(
        choices=[("", _("All statuses")), *VirtualminAccount.STATUS_CHOICES],
        required=False,
        widget=PRAHOSelectWidget(),
    )

    def accounts(self) -> models.QuerySet[VirtualminAccount]:
        """The listed accounts. Call only after ``is_valid()``."""
        accounts = VirtualminAccount.objects.select_related("server", "service").order_by("domain")
        if self.cleaned_data.get("server") is not None:
            accounts = accounts.filter(server=self.cleaned_data["server"])
        if self.cleaned_data.get("status"):
            accounts = accounts.filter(status=self.cleaned_data["status"])
        return accounts

    def query_string(self) -> str:
        """The validated filters as a query string, so a POST keeps the rendered filter."""
        params = {}
        if self.cleaned_data.get("server") is not None:
            params["server"] = str(self.cleaned_data["server"].pk)
        if self.cleaned_data.get("status"):
            params["status"] = self.cleaned_data["status"]
        return urlencode(params)


class VirtualminAccountForm(forms.ModelForm):  # type: ignore[type-arg]
    """
    Form for creating new Virtualmin accounts.
    Includes domain validation and server selection.
    """

    class Meta:
        model = VirtualminAccount
        fields: ClassVar = [
            "domain",
            "server",
            "service",
            "virtualmin_username",
            "disk_quota_mb",
            "bandwidth_quota_mb",
            "status",
        ]
        widgets: ClassVar = {
            "domain": PRAHOTextWidget(attrs={"placeholder": "example.com"}),
            "virtualmin_username": PRAHOTextWidget(attrs={"placeholder": "username"}),
            "disk_quota_mb": PRAHOTextWidget(attrs={"placeholder": "1000", "type": "number"}),
            "bandwidth_quota_mb": PRAHOTextWidget(attrs={"placeholder": "10000", "type": "number"}),
            "server": PRAHOSelectWidget(),
            "service": PRAHOSelectWidget(),
            "status": PRAHOSelectWidget(),
        }

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)

        # Filter servers to only active ones
        cast(
            "forms.ModelChoiceField[VirtualminServer]", self.fields["server"]
        ).queryset = VirtualminServer.objects.filter(
            pk__in=[
                server.pk
                for server in VirtualminServer.objects.filter(status="active")
                if new_destination_refusal(server) is None
            ]
        )

        # Make some fields required
        self.fields["domain"].required = True
        self.fields["server"].required = True
        self.fields["virtualmin_username"].required = True

        # Set default quota values
        self.fields["disk_quota_mb"].initial = 1000
        self.fields["bandwidth_quota_mb"].initial = 10000
        # Unverified until staff or the sync confirm it on the node: the model default, not "active"
        self.fields["status"].initial = "provisioning"

    def clean_domain(self) -> str:
        """Validate domain format and uniqueness."""
        domain = cast(str, self.cleaned_data.get("domain", "")).strip().lower()

        if not domain:
            raise ValidationError(_("Domain is required"))

        # Reuse Virtualmin validation, retaining the form's public-domain/TLD requirement.
        domain = VirtualminValidator.validate_domain_name(domain)
        validate_domain_name(domain)

        # Check uniqueness
        if VirtualminAccount.objects.filter(domain=domain).exists():
            raise ValidationError(_("An account with this domain already exists"))

        return domain


class VirtualminMigrationForm(forms.Form):
    target_server = forms.ModelChoiceField(
        queryset=VirtualminServer.objects.none(),
        widget=PRAHOSelectWidget(),
        label=_("Target server"),
    )
    confirm = forms.BooleanField(
        widget=PRAHOCheckboxWidget(),
        label=_("I understand the downtime, retained-copy, and manual routing/DNS requirements."),
    )

    def __init__(self, *args: Any, account: VirtualminAccount, **kwargs: Any) -> None:
        from .virtualmin_migration_service import VirtualminMigrationService  # noqa: PLC0415

        super().__init__(*args, **kwargs)
        self.managed_routing = VirtualminMigrationService._contract(account) == "cutover"
        if self.managed_routing:
            self.fields["confirm"].label = _("I understand the downtime and automatic routing cutover.")
        targets = VirtualminMigrationService.eligible_targets(account)
        field = cast("forms.ModelChoiceField[VirtualminServer]", self.fields["target_server"])
        # Preserve the placement-policy order in the dropdown — a bare pk__in
        # filter would fall back to arbitrary database order.
        position = models.Case(
            *[models.When(pk=server.pk, then=index) for index, server in enumerate(targets)],
            output_field=models.IntegerField(),
        )
        field.queryset = (
            VirtualminServer.objects.filter(pk__in=[server.pk for server in targets])
            .annotate(_placement_rank=position)
            .order_by("_placement_rank")
        )
