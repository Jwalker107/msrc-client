"""msrc-client: a standalone client for the Microsoft Security Response Center (MSRC) APIs.

Covers the CVRF v3.0 REST API (security update summaries, CVRF documents, CSAF
documents, OData metadata), the MSRC CSAF distribution, and the Microsoft Update
Catalog (download packages with direct URLs, sizes, SHA1 and SHA256 hashes).

Runtime dependencies: Python 3.10+ standard library only.
"""

__version__ = "0.1.0"
__all__ = ["__version__"]
