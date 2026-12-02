import sys
from pathlib import Path

from fastapi import HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT / "backend"))

from server import app  # noqa: E402

BUILD = ROOT / "frontend" / "build"

if BUILD.exists():
    app.mount("/static", StaticFiles(directory=BUILD / "static"), name="static")

    @app.get("/{path:path}", include_in_schema=False)
    async def spa(path: str):
        if path.startswith("api/"):
            raise HTTPException(404, "Not found")
        file = (BUILD / path).resolve()
        if path and file.is_file() and BUILD.resolve() in file.parents:
            return FileResponse(file)
        return FileResponse(BUILD / "index.html")
