"""
Reading a Compose file as data, including Compose's own YAML tags.

Shared because the deployment suites all need it and because the tag handling
below is the kind of thing that is wrong in one copy.
"""

from pathlib import Path
from typing import Any

import yaml


class _ComposeLoader(yaml.SafeLoader):
    """
    A loader that understands Compose's own YAML tags.

    `!override` is not standard YAML and PyYAML refuses it. It is load-bearing
    rather than decorative: Compose *appends* sequences when an overlay sets
    one, so `ports: []` alone would leave the development stack's published
    5432 in place, and the production database would stay reachable from the
    host. The tag is what replaces the list instead of extending it.
    """


def _tagged_value(loader: yaml.SafeLoader, node: yaml.Node) -> Any:
    """Return what the tag wraps; the tag itself is Compose's merge instruction."""
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node)
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    raise TypeError(f"unsupported node under {node.tag}")


for _tag in ("!override", "!reset"):
    _ComposeLoader.add_constructor(_tag, _tagged_value)


def load_compose(path: Path) -> dict[str, Any]:
    """
    Parse a Compose file.

    Args:
        path: The file to read.

    Returns:
        Its contents, with Compose's merge tags reduced to the values they
        wrap. Interpolation is *not* performed: `${VAR}` stays as written,
        which is what lets a test assert on the guard syntax itself.
    """
    parsed: dict[str, Any] = yaml.load(  # noqa: S506 - loader is SafeLoader-derived
        path.read_text(encoding="utf-8"), Loader=_ComposeLoader
    )
    return parsed
