import argparse
import re
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

from rich.progress import BarColumn, Progress, TextColumn

from domaindigger.banner import show_banner
from domaindigger.console import console
from domaindigger.scanner.bruteforce import brute_force
from domaindigger.scanner.passive import gather_passive
from domaindigger.scanner.ports import TOP_PORTS, scan_batch
from domaindigger.scanner.probe import probe_batch
from domaindigger.utils.output import export_results
from domaindigger.utils.resolver import Resolver
from domaindigger.utils.wordlist import load_wordlist

_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")

DEFAULT_WORDLIST = [
    "www", "mail", "ftp", "admin", "api", "dev", "test", "blog",
    "webmail", "smtp", "vpn", "git", "wiki", "docs", "cdn", "app",
    "portal", "login", "auth", "beta", "demo", "shop", "status",
    "backup", "db", "cache", "monitor", "logs", "jenkins", "search",
    "remote", "download", "uploads", "static", "assets", "images",
    "partner", "sandbox", "qa", "corp", "ns1", "ns2", "mx",
    "owa", "autodiscover", "sip", "helpdesk",
]


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="domaindigger",
        description="Domain reconnaissance made simple",
    )
    p.add_argument("domain", help="Target domain (e.g. example.com)")
    p.add_argument("-d", "--bruteforce", action="store_true", help="Enable DNS brute-force")
    p.add_argument("-w", "--wordlist", help="Custom wordlist for brute-force")
    p.add_argument("-p", "--http-probe", action="store_true", help="Probe HTTP/HTTPS endpoints")
    p.add_argument("-P", "--port-scan", action="store_true", help="Scan open ports on discovered IPs")
    p.add_argument("-t", "--threads", type=int, default=20, help="Threads (default: 20)")
    p.add_argument("-o", "--output", help="Output file path")
    p.add_argument("-f", "--format", choices=["json", "csv", "txt"], help="Output format")
    p.add_argument("--no-banner", action="store_true", help="Skip banner")
    return p.parse_args(argv)


def validate_domain(domain: str) -> str | None:
    d = domain.lower().strip()
    if not _DOMAIN_RE.fullmatch(d):
        return None
    return d


def run(args: argparse.Namespace) -> int:
    domain = validate_domain(args.domain)
    if domain is None:
        console.print("[red]Invalid domain:[/] enter something like example.com")
        return 1

    resolver = Resolver(threads=args.threads, timeout=5)
    known: dict[str, list[str] | None] = {}
    sources: list[str] = []

    console.print("\n[bold cyan][*] Passive reconnaissance...[/]")
    passive = gather_passive(domain)
    for src, (subs, err) in passive.items():
        sources.append(src)
        before = len(known)
        for sub in subs:
            known.setdefault(sub, None)
        count = len(known) - before
        if count:
            icon, style = "[green]+[/]", "cyan"
        elif err:
            icon, style = "[dim]-[/]", "dim"
        else:
            icon, style = "[dim]-[/]", "dim"
        label = f"[{style}]{src}[/]"
        if err:
            label += f" [dim]({err})[/]"
        console.print(f"  {icon} {label}: [cyan]{count}[/]")
    console.print(f"  Total: [cyan]{len(known)}[/]\n")

    if args.bruteforce or args.wordlist:
        wl = load_wordlist(args.wordlist) if args.wordlist else DEFAULT_WORDLIST
        console.print(f"[bold cyan][*] Brute-forcing {len(wl)} subdomains...[/]")
        found = []
        with Progress(TextColumn("[progress.description]{task.description}"), BarColumn(), console=console) as p:
            t = p.add_task("Resolving...", total=len(wl))
            found = brute_force(domain, wl, resolver, on_progress=lambda c: p.update(t, completed=c))
        console.print(f"  [green]+[/] Brute-force: [cyan]{len(found)}[/] resolved\n")
        for f in found:
            known.setdefault(f["subdomain"], f["ips"])
        sources.append("Brute-force")

    if not known:
        console.print("[yellow]No subdomains found.[/]")
        return 0

    to_resolve = [sub for sub, ips in known.items() if ips is None]
    if to_resolve:
        console.print(f"[bold cyan][*] Resolving {len(to_resolve)} subdomains...[/]")
        with Progress(TextColumn("[progress.description]{task.description}"), BarColumn(), console=console) as p:
            t = p.add_task("Resolving...", total=len(to_resolve))
            with ThreadPoolExecutor(max_workers=args.threads) as pool:
                fut = {pool.submit(resolver.resolve_a, sub): sub for sub in to_resolve}
                for f in as_completed(fut):
                    sub = fut[f]
                    try:
                        known[sub] = f.result()
                    except Exception:
                        known[sub] = None
                    p.update(t, advance=1)

    results = [
        {"subdomain": sub, "ips": known[sub], "resolved": True}
        for sub in sorted(known)
        if known[sub]
    ]

    if args.http_probe and results:
        console.print(f"[bold cyan][*] HTTP probing {len(results)} subdomains...[/]")
        subdomains = [r["subdomain"] for r in results]
        probe_results = probe_batch(subdomains, threads=args.threads, timeout=5)
        probe_map = {p["subdomain"]: p for p in probe_results}
        for r in results:
            p = probe_map.get(r["subdomain"], {})
            r["http_status"] = p.get("http_status")
            r["https_status"] = p.get("https_status")

    if args.port_scan and results:
        console.print(f"[bold cyan][*] Port scanning {len(results)} hosts...[/]")
        ips = sorted({ip for r in results for ip in r.get("ips", [])})
        console.print(f"  [dim]Unique IPs: {len(ips)}[/]")
        port_results = {}
        with Progress(TextColumn("[progress.description]{task.description}"), BarColumn(), console=console) as p:
            t = p.add_task("Scanning ports...", total=len(ips) * len(TOP_PORTS))
            port_results = scan_batch(
                ips,
                threads=args.threads,
                timeout=3,
                on_progress=lambda c: p.update(t, completed=c),
            )
        for r in results:
            ports = set()
            for ip in r.get("ips", []):
                ports.update(port_results.get(ip, []))
            r["open_ports"] = sorted(ports)
        with_ports = sum(1 for r in results if r.get("open_ports"))
        console.print(f"  [green]+[/] {with_ports} hosts with open ports\n")

    console.print()
    export_results(results, args.output, args.format)
    console.print(f"\n[bold green]Done.[/] [cyan]{len(results)}[/] subdomains found")
    if sources:
        console.print(f"Sources: {', '.join(sources)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if not args.no_banner:
        show_banner()
    try:
        return run(args)
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted.[/]")
        return 130
    except Exception as e:
        console.print(f"[red]Error: {e}[/]")
        return 1


if __name__ == "__main__":
    sys.exit(main())
