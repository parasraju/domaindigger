import pyfiglet
from rich.style import Style
from rich.text import Text

from domaindigger.console import console

GREEN = Style(color="#39FF14", bold=True)
CYAN = Style(color="cyan", italic=True)


def show_banner():
    fig = pyfiglet.figlet_format("DOMAIN", font="big")
    fig += pyfiglet.figlet_format("DIGGER", font="big")
    text = Text(fig, style=GREEN)
    text.append("made by Paras", style=CYAN)
    console.print(text)
