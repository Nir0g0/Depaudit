"""Output renderers."""

from depaudit.renderers.json_renderer import render_json
from depaudit.renderers.markdown_renderer import render_markdown
from depaudit.renderers.table import render_results

__all__ = ["render_json", "render_markdown", "render_results"]
