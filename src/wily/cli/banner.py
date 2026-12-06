"""Startup banner, in the spirit of nuclei's:
- always printed to STDERR only, so stdout stays clean for piping
  (e.g. `wily scan target.com -o report.json` or `wily scan target.com | jq .`)
- uses rich.console.Console instead of hand-rolled ANSI escapes so it also
  renders correctly on Windows (older cmd/PowerShell), not just Linux/macOS.
"""

from rich.console import Console

from wily import __version__

_console_err = Console(stderr=True)

_ASCII_LOGO = r"""
 __      __  ______   __       __    __
/\ \  __/\ \/\__  _\ /\ \     /\ \  /\ \
\ \ \/\ \ \ \/_/\ \/ \ \ \    \ `\`\\/'/
 \ \ \ \ \ \ \ \ \ \  \ \ \  __`\ `\ /'
  \ \ \_/ \_\ \ \_\ \__\ \ \L\ \ `\ \ \
   \ `\___x___/ /\_____\\ \____/   \ \_\
    '\/__//__/  \/_____/ \/___/     \/_/
"""

TAGLINE = "Cloud-native"
HOMEPAGE = "https://github.com/mostafaa23/wily"


def print_banner(quiet: bool = False) -> None:
    """Print the banner to stderr. If quiet=True (e.g. --quiet, or inside
    Docker/CI), print nothing at all."""
    if quiet:
        return

    def _mark(text: str) -> None:
        _console_err.print(
            f"[white][[/white][bold #047857]*[/bold #047857][white]][/white] {text}"
        )

    _console_err.print(f"[bold #047857]{_ASCII_LOGO}[/bold #047857]")
    _mark(f"Wily - {TAGLINE}")
    _mark(f"Version {__version__}")
    _mark(f"[dim]{HOMEPAGE}[/dim]\n")
