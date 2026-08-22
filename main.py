#!/usr/bin/env python3
import argparse
import sys
from rich.console import Console
from rich.panel import Panel
from rich.prompt import IntPrompt

from scanner.discovery import DiscoveryEngine
from scanner.vuln_db import VulnDatabase
from scanner.matcher import VulnMatcher
from scanner.reporter import Reporter
from scanner.metasploit import MetasploitIntegration
from scanner.validator import ValidationEngine

console = Console()

BANNER = r"""
   ____             _
  / ___|  __ _  ___| | __
  \___ \ / _` |/ __| |/ /
  |___/ \__,_|\___|_|\_\
"""

def main():
    parser = argparse.ArgumentParser(
        description="Network Vulnerability Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s -t 192.168.1.1
  %(prog)s -t scanme.nmap.org --top-ports 100
  %(prog)s -t 10.129.1.1 --msf --validate
        """
    )
    parser.add_argument("-t", "--target", required=True, help="Target IP, CIDR, or hostname")
    parser.add_argument("-p", "--ports", help="Port range (e.g., 22,80,443 or 1-65535)")
    parser.add_argument("--top-ports", type=int, help="Scan top N ports instead of range")
    parser.add_argument("--stealth", action="store_true", help="Use SYN stealth scan (requires sudo)")
    parser.add_argument("--timeout", type=int, default=300, help="Scan timeout in seconds")
    parser.add_argument("--format", choices=["json", "html", "both"], default="both", help="Report format")
    parser.add_argument("--min-cvss", type=float, default=4.0, help="Minimum CVSS score to report")
    parser.add_argument("--msf", action="store_true", help="Search Metasploit modules and launch msfconsole")
    parser.add_argument("--validate", action="store_true", help="Run active vulnerability validation checks")
    
    args = parser.parse_args()
    
    console.print(f"[bold green]{BANNER}[/bold green]")
    
    scan_args = "-Pn -sS -sV" if args.stealth else "-Pn -sT -sV"
    
    if args.top_ports:
        scan_args += f" --top-ports {args.top_ports}"
        ports = None
    elif args.ports:
        ports = args.ports
    else:
        scan_args += " --top-ports 1000"
        ports = None
    
    discovery = DiscoveryEngine(timeout=args.timeout)
    db = VulnDatabase()
    matcher = VulnMatcher(db)
    reporter = Reporter()
    
    services = discovery.scan(args.target, ports=ports, arguments=scan_args)
    
    if not services:
        console.print("[yellow]No open services found.[/yellow]")
        sys.exit(0)
    
    console.print("\n[bold blue]Analyzing vulnerabilities...[/bold blue]")
    findings = matcher.analyze(services)
    
    validations = []
    if args.validate:
        console.print("\n[bold blue]🔬 Running vulnerability validation checks...[/bold blue]")
        validator = ValidationEngine()
        validations = validator.validate(services)
        if validations:
            console.print(f"[bold yellow]⚠️  {len(validations)} configuration issue(s) confirmed[/bold yellow]")
            for v in validations:
                color = "red" if v.severity in ("CRITICAL", "HIGH") else "yellow"
                console.print(f"   [{color}]• {v.name}: {v.details}[/]")
        else:
            console.print("[green]✅ No validation issues found[/green]")
    
    console.print("\n[bold blue]Generating reports...[/bold blue]")
    
    if args.format in ("json", "both"):
        reporter.generate_json(findings, args.target, validations)
    if args.format in ("html", "both"):
        reporter.generate_html(findings, args.target, validations)
    
    total_issues = len(findings) + len(validations)
    console.print(Panel.fit(
        f"[bold]Scan Complete[/bold]\n"
        f"Services found: {len(services)}\n"
        f"CVEs identified: {len(findings)}\n"
        f"Validated issues: {len(validations)}\n"
        f"Total issues: {total_issues}",
        border_style="green"
    ))
    
    if args.msf and findings:
        msf = MetasploitIntegration()
        
        if not msf.is_available():
            console.print("[bold red]❌ Metasploit not found. Install it first.[/bold red]")
            sys.exit(0)
        
        console.print("\n[bold blue]🔍 Searching Metasploit modules...[/bold blue]")
        
        msf_modules = []
        seen = set()
        
        for finding in findings[:10]:
            target_os = msf._detect_target_os(finding.service)
            product = finding.service.product or finding.service.name
            
            if not product or product in ("tcpwrapped", "unknown"):
                continue
            
            search_kw = product.split()[0].lower()
            mods = msf.search(search_kw, target_os)
            
            for mod in mods:
                key = (mod.path, finding.service.host, finding.service.port)
                if key not in seen:
                    seen.add(key)
                    msf_modules.append((finding, mod))
        
        if not msf_modules:
            console.print("[yellow]No Metasploit modules found.[/yellow]")
            sys.exit(0)
        
        console.print(f"[bold green]Found {len(msf_modules)} potential module(s):[/bold green]\n")
        
        for i, (finding, mod) in enumerate(msf_modules, 1):
            os_hint = f" | OS: {', '.join(mod.platforms)}" if mod.platforms else ""
            console.print(f"  [cyan]{i}.[/cyan] [bold]{mod.path}[/bold]")
            console.print(f"     Rank: {mod.rank} | Type: {mod.module_type} | Score: {mod.relevance_score}{os_hint}")
            console.print(f"     Target: {finding.service.host}:{finding.service.port} ({finding.service.product})")
            console.print(f"     {mod.name}\n")
        
        choice = IntPrompt.ask("Select module to launch (0 to skip)", default=0)
        
        if choice > 0 and choice <= len(msf_modules):
            finding, mod = msf_modules[choice - 1]
            rc = msf.build_rc(finding.service.host, finding.service.port, mod)
            msf.launch(rc)

if __name__ == "__main__":
    main()
