"""Launch the FastAPI web service with uvicorn.

Usage::

    python -m scripts.run_api
"""

from __future__ import annotations

import uvicorn


def main() -> None:
    uvicorn.run(
        "api.server:app",
        host="127.0.0.1",
        port=8000,
        reload=True,
    )


if __name__ == "__main__":
    main()
