import subprocess
import xml.etree.ElementTree as ET
import tempfile
import os
import re
import time
from dataclasses import dataclass
from typing import List, Optional
from rich.console import Console

console = Console()

@dataclass
class ServiceInfo:
    host: str
    port: int
    protocol: str
    state: str
    name: str
    product: str
    version: str
    extrainfo: str
    banner: Optional[str] = None
    cpe: Optional[str] = None

class DiscoveryEngine:
    def __init__(self, timeout: int = 300):
        self.timeout = timeout
    
    def scan(self, targets: str, ports: Optional[str] = None, arguments: str = "-sS -sV") -> List[ServiceInfo]:
        console.print(f"[bold blue]🔍 Scanning {targets}...[/bold blue]")
        
        port_list = self._fast_port_discovery(targets, ports, arguments)
        
        if not port_list:
            console.print("[yellow]No open ports found.[/yellow]")
            return []
        
        console.print(f"[dim]↪ {len(port_list)} open port(s) found, detecting services...[/dim]")
        
        time.sleep(1)
        
        services = self._service_scan(targets, port_list)
        
        if not services and port_list:
            console.print("[yellow]⚠️  Retrying with TCP connect scan...[/yellow]")
            services = self._service_scan(targets, port_list, use_syn=False)
        
        return services
    
    def _fast_port_discovery(self, targets: str, ports: Optional[str], arguments: str) -> List[int]:
        console.print("[dim]🚀 Phase 1: Fast port discovery...[/dim]")
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.xml', delete=False) as tmp:
            xml_file = tmp.name
        
        cmd = ["nmap", "-oX", xml_file, "-Pn", "-sS", "-T4", "--max-retries", "2", "--max-rtt-timeout", "500ms"]
        
        if ports:
            cmd.extend(["-p", ports])
        else:
            top_ports_match = re.search(r'--top-ports\s+(\d+)', arguments)
            if top_ports_match:
                cmd.extend(["--top-ports", top_ports_match.group(1)])
            else:
                cmd.extend(["--top-ports", "1000"])
        
        cmd.append(targets)
        
        try:
            subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        except subprocess.TimeoutExpired:
            console.print("[bold red]❌ Fast discovery timed out[/bold red]")
            os.unlink(xml_file)
            return []
        except FileNotFoundError:
            console.print("[bold red]❌ nmap not found[/bold red]")
            os.unlink(xml_file)
            return []
        
        open_ports = []
        
        try:
            with open(xml_file, 'r') as f:
                xml_data = f.read()
            os.unlink(xml_file)
            
            root = ET.fromstring(xml_data)
            for host in root.findall("host"):
                status = host.find("status")
                if status is not None and status.get("state") != "up":
                    continue
                
                ports_elem = host.find("ports")
                if ports_elem is None:
                    continue
                
                for port in ports_elem.findall("port"):
                    state_elem = port.find("state")
                    if state_elem is not None and state_elem.get("state") == "open":
                        open_ports.append(int(port.get("portid", 0)))
        except Exception:
            pass
        
        return open_ports
    
    def _service_scan(self, targets: str, ports: List[int], use_syn: bool = True) -> List[ServiceInfo]:
        scan_type = "SYN" if use_syn else "TCP connect"
        console.print(f"[dim]🔬 Phase 2: Service version detection ({scan_type})...[/dim]")
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.xml', delete=False) as tmp:
            xml_file = tmp.name
        
        port_str = ",".join(map(str, ports))
        scan_flag = "-sS" if use_syn else "-sT"
        cmd = ["nmap", "-oX", xml_file, "-Pn", scan_flag, "-sV", "--version-all", "-p", port_str, targets]
        
        try:
            subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        except subprocess.TimeoutExpired:
            console.print("[bold red]❌ Service scan timed out[/bold red]")
            os.unlink(xml_file)
            return []
        
        services = []
        
        try:
            with open(xml_file, 'r') as f:
                xml_data = f.read()
            os.unlink(xml_file)
            
            root = ET.fromstring(xml_data)
            for host in root.findall("host"):
                host_elem = host.find("address")
                if host_elem is None:
                    continue
                
                ip = host_elem.get("addr", "unknown")
                
                status = host.find("status")
                if status is not None and status.get("state") != "up":
                    continue
                
                ports_elem = host.find("ports")
                if ports_elem is None:
                    continue
                
                for port in ports_elem.findall("port"):
                    port_id = port.get("portid", "0")
                    protocol = port.get("protocol", "tcp")
                    
                    state_elem = port.find("state")
                    if state_elem is None:
                        continue
                    
                    state = state_elem.get("state", "unknown")
                    if state not in ("open", "open|filtered"):
                        continue
                    
                    service_elem = port.find("service")
                    if service_elem is not None:
                        name = service_elem.get("name", "")
                        product = service_elem.get("product", "")
                        version = service_elem.get("version", "")
                        extrainfo = service_elem.get("extrainfo", "")
                        cpe = service_elem.get("cpe", "")
                        if not cpe:
                            cpe_child = service_elem.find("cpe")
                            if cpe_child is not None and cpe_child.text:
                                cpe = cpe_child.text
                    else:
                        name = ""
                        product = ""
                        version = ""
                        extrainfo = ""
                        cpe = ""
                    
                    service = ServiceInfo(
                        host=ip,
                        port=int(port_id),
                        protocol=protocol,
                        state=state,
                        name=name,
                        product=product,
                        version=version,
                        extrainfo=extrainfo,
                        cpe=cpe if cpe else None
                    )
                    services.append(service)
                    
                    display = f"{product} {version}".strip() or name or "unknown"
                    console.print(f"  [green]✓[/green] {ip}:{port_id}/{protocol} → {display}")
        except Exception:
            pass
        
        console.print(f"[bold green]✅ Found {len(services)} open services[/bold green]")
        return services
