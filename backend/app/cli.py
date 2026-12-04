"""Local development server entry point."""

import os

from . import create_app


def main():
    create_app().run(debug=os.environ.get("FLASK_DEBUG") == "1")
