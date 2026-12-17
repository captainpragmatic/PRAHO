"""The one place a node's OS image is chosen (ADR-0076).

Customer hosting nodes (Virtualmin) run Ubuntu 26.04 with the distribution PHP 8.5. Blesta panel hosts are the single
exception: Blesta 6.x supports PHP 8.2-8.4 and needs the ionCube Loader, so they run Ubuntu 24.04 with PHP 8.3. The
in-host assertions in virtualmin.yml and blesta.yml are the backstop; change them together with this table.
"""

from __future__ import annotations

from typing import Final

from django.utils.translation import gettext

from apps.common.types import Err, Ok, Result

# Hetzner image names; automatic node deployment is Hetzner-only (deployment_service._deployment_preflight).
NODE_IMAGES: Final[dict[str, str]] = {
    "virtualmin": "ubuntu-26.04",
    "blesta": "ubuntu-24.04",
}


def node_image_for_panel(panel_type: str) -> Result[str, str]:
    """The qualified image for a panel, or a refusal naming the unknown panel."""
    image = NODE_IMAGES.get(panel_type)
    if image is None:
        return Err(
            gettext(
                "Panel type '%(panel)s' has no qualified node image. "
                "Nodes deploy Virtualmin on Ubuntu 26.04 or Blesta on Ubuntu 24.04 only (ADR-0076)."
            )
            % {"panel": panel_type}
        )
    return Ok(image)
