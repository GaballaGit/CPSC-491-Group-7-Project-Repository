"""Local development server entry point."""

import os

from . import create_app

DEFAULT_PORT = "5001"


def main():
    create_app().run(
        port=int(os.environ.get("PORT", DEFAULT_PORT)),
        debug=os.environ.get("FLASK_DEBUG") == "1",
    )
