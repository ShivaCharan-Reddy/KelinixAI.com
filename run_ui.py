"""Open this file in VS Code and press Run. Your browser opens the Kelinix screens.

Everything stays on this computer. To stop, use "Stop Kelinix" on the page.
"""
import webbrowser
from pathlib import Path

from kelinix_ui.server import LocalServer
from kelinix_ui.service import Service

HERE = Path(__file__).resolve().parent


def main() -> None:
    service = Service(HERE / "projects.json", HERE / "output" / "ui", HERE / "eval" / "cases.json")
    server = LocalServer(service)
    print("Kelinix is running on this computer only. If no browser opens, copy this address:")
    print(server.url, flush=True)
    webbrowser.open(server.url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    print("Kelinix stopped.")


if __name__ == "__main__":
    main()
