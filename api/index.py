"""Vercel entrypoint.

The same FastAPI application the container runs, exported for Vercel's Python
runtime. Nothing about the app changes: this file exists so a serverless host
can import it.
"""
from app.main import app  # noqa: F401
