"""
Which `ND__*` variable names mean something, and what to say when one does not.

Data Setup:  The config model's own field definitions.
Data Input:  A variable name an operator set.
Data Output: The valid names, and a suggestion for one that is nearly valid.

Why this exists
---------------
An unknown override used to be collected and dropped. `ND__CAPUTRE__INTERFACE`
left the sensor watching the default interface with no error anywhere: the
variable was read, found to name no field, coerced against a `None`
annotation, merged into the config dict, and discarded by Pydantic because the
model does not forbid extra keys. Five steps, each individually reasonable,
adding up to a typo that silently does nothing.

That is the same defect class as `time_window_seconds` and `retention_days`
before it -- a value an operator sets and believes, which nothing reads -- and
it is worse in a container, where the variable is the only way to configure
anything and nobody is watching the first ten seconds of output.
"""

from difflib import get_close_matches

from pydantic import BaseModel

#: How close a typo has to be before it is worth suggesting. Low enough to
#: catch a transposition, high enough not to guess wildly.
_SUGGESTION_CUTOFF = 0.7


def valid_names(model: type[BaseModel], prefix: str, separator: str) -> set[str]:
    """
    Return every environment variable name the config model accepts.

    Args:
        model:     The top-level config model.
        prefix:    Variable prefix, e.g. "ND__".
        separator: Level separator, e.g. "__".

    Returns:
        Upper-case names, both the top-level scalars and SECTION__KEY pairs.
    """
    names: set[str] = set()
    for section, field in model.model_fields.items():
        nested = field.annotation
        if isinstance(nested, type) and issubclass(nested, BaseModel):
            names.update(
                f"{prefix}{section}{separator}{key}".upper() for key in nested.model_fields
            )
        else:
            names.add(f"{prefix}{section}".upper())
    return names


def unknown_name_message(name: str, known: set[str]) -> str:
    """
    Explain that a variable names nothing, and suggest what it nearly names.

    Args:
        name:  The variable an operator set.
        known: Every accepted name, from `valid_names`.

    Returns:
        A message naming the variable and, where one is close, the intended
        spelling. At 3am the suggestion is the whole value of the check.
    """
    close = get_close_matches(name.upper(), sorted(known), n=1, cutoff=_SUGGESTION_CUTOFF)
    suggestion = f" Did you mean {close[0]}?" if close else ""
    return (
        f"Environment variable {name} does not name any configuration field, "
        f"so setting it would have no effect.{suggestion}"
    )
