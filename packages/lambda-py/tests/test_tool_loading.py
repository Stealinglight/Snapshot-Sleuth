import pytest

from conftest import TOOLS


@pytest.mark.parametrize("tool", TOOLS)
def test_entrypoint_can_load_every_tool(container, tool):
    entrypoint = container(tool)

    tool_class = entrypoint.load_tool_class(tool)

    assert tool_class.__name__ == TOOLS[tool][2]


@pytest.mark.parametrize("tool", TOOLS)
def test_tools_share_result_types_with_the_entrypoint(container, tool):
    """Importing a module under two names would create two incompatible Finding classes."""
    entrypoint = container(tool)
    tool_class = entrypoint.load_tool_class(tool)

    tool_module = __import__(tool_class.__module__, fromlist=["NormalizedResult"])

    assert tool_module.NormalizedResult is entrypoint.NormalizedResult
