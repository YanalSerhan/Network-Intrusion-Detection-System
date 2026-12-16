"""
Import the standalone scripts CI runs, so tests can execute them.

`scripts/ci/` is deliberately not a package: these files are entry points
invoked as `python scripts/ci/<name>.py`, not library code the application
imports. That makes them invisible to a normal import, which is how an
assertion in one of them can drift from the payload it reads and stay green
until a deployment job fails. This loads them by path instead.
"""

import importlib.util
import sys
from types import ModuleType

from network_defender.shared.paths import PROJECT_ROOT

#: Where the CI entry points live, relative to the checkout root.
CI_SCRIPT_DIR = PROJECT_ROOT / "scripts" / "ci"


def load_ci_script(name: str) -> ModuleType:
    """
    Load a script from `scripts/ci/` as a module.

    Args:
        name: The script's stem, e.g. "assert_stack_health".

    Returns:
        The imported module.

    Raises:
        FileNotFoundError: If no such script exists, rather than the
            confusing AttributeError a missing module would cause later.
    """
    path = CI_SCRIPT_DIR / f"{name}.py"
    if not path.is_file():
        raise FileNotFoundError(f"no CI script at {path}")

    module_name = f"_ci_script_{name}"
    cached = sys.modules.get(module_name)
    if cached is not None:
        return cached

    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise FileNotFoundError(f"{path} could not be loaded as a module")

    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module
