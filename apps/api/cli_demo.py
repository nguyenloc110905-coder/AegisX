import asyncio
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich import box
import time

console = Console()

def display_incidents():
    console.print(Panel(Text("AegisX Operator CLI - Incident Dashboard", justify="center", style="bold cyan")))
    
    table = Table(box=box.MINIMAL_DOUBLE_HEAD, show_lines=True)
    table.add_column("ID", style="dim")
    table.add_column("Risk", justify="center")
    table.add_column("Severity", justify="center")
    table.add_column("Incident Details", style="white")
    table.add_column("Recommended Action", style="bold yellow")
    table.add_column("Status", justify="center")

    table.add_row(
        "INC-7819", 
        "[red]95[/red]", 
        "[bold red]CRITICAL[/bold red]", 
        "Suspicious listener opened on port 4444 by unknown process.", 
        "[red]ISOLATE_NETWORK[/red]\n[dim]Requires Approval[/dim]",
        "[bold green]OPEN[/bold green]"
    )
    
    table.add_row(
        "INC-7820", 
        "[yellow]45[/yellow]", 
        "[bold yellow]MEDIUM[/bold yellow]", 
        "SSH brute force detected on endpoint web-prod-01.", 
        "[yellow]BLOCK_IP[/yellow]\n[dim]Auto-Executed[/dim]",
        "[dim]RESOLVED[/dim]"
    )

    console.print(table)
    console.print()
    console.print("[bold cyan]? [/bold cyan]Select incident to manage (or type 'q' to quit):", style="italic")

if __name__ == "__main__":
    display_incidents()
