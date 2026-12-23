"""Optional: rebuild demo_page.html, the saved demo that opens without Python."""
from pathlib import Path

from kelinix_ui.snapshot import build

HERE = Path(__file__).resolve().parent

if __name__ == "__main__":
    build(HERE / "projects.json", HERE / "eval" / "cases.json", HERE / "demo_page.html")
    print("Saved demo_page.html")
