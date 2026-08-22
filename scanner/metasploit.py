import os
import re
import subprocess
from typing import List, Optional
from dataclasses import dataclass
from rich.console import Console

console = Console()

RANK_ORDER = {
    "excellent": 5, "great": 4, "good": 3,
    "normal": 2, "average": 2, "low": 1,
    "manual": 0, "unknown": 0,
}

@dataclass
class MsfModule:
    path: str
    name: str
    disclosure_date: str
    rank: str
    rank_score: int
    platforms: List[str]
    module_type: str
    relevance_score: int = 0

class MetasploitIntegration:
    def __init__(self):
        self.framework_paths = [
            "/usr/share/metasploit-framework",
            "/opt/metasploit-framework/embedded/framework",
        ]
        self.modules_dir = self._find_modules_dir()
    
    def _find_modules_dir(self) -> Optional[str]:
        for path in self.framework_paths:
            mod_dir = os.path.join(path, "modules")
            if os.path.isdir(mod_dir):
                return mod_dir
        return None
    
    def is_available(self) -> bool:
        return self.modules_dir is not None
    
    def _file_to_module(self, filepath: str) -> str:
        rel = os.path.relpath(filepath, self.modules_dir)
        return rel.replace(os.sep, "/").replace(".rb", "")
    
    def _extract_info(self, filepath: str) -> dict:
        info = {"name": "", "rank": "unknown", "date": "", "platforms": []}
        try:
            with open(filepath, 'r', errors='ignore') as f:
                content = f.read(8000)
            
            m = re.search(r"'Name'\s*=>\s*['\"](.+?)['\"]", content)
            if m:
                info["name"] = m.group(1)
            
            m = re.search(r"'Rank'\s*=>\s*(\w+)", content)
            if m:
                info["rank"] = m.group(1).lower()
            
            m = re.search(r"'DisclosureDate'\s*=>\s*['\"]([\d-]+)['\"]", content)
            if m:
                info["date"] = m.group(1)
            
            m = re.search(r"'Platform'\s*=>\s*(?:'|\[)(.+?)(?:'|\])", content)
            if m:
                raw = m.group(1)
                info["platforms"] = [p.strip().strip("'\"").lower() for p in re.split(r"['\"],\s*['\"]", raw)]
        except:
            pass
        return info
    
    def _detect_target_os(self, service) -> str:
        combined = f"{service.extrainfo} {service.product}".lower()
        if any(x in combined for x in ["ubuntu", "debian", "centos", "red hat", "rhel", "fedora", "suse", "linux"]):
            return "linux"
        if any(x in combined for x in ["windows", "microsoft", "win32", "win64"]):
            return "win"
        return "unknown"
    
    def _score_module(self, mod: MsfModule, target_os: str) -> int:
        score = RANK_ORDER.get(mod.rank, 0) * 10
        
        if mod.module_type == "exploit":
            score += 50
        elif "scanner" in mod.path:
            score += 25
        elif "auxiliary" in mod.path:
            score += 10
        
        plat_str = " ".join(mod.platforms)
        if target_os == "win" and ("win" in plat_str or "windows" in plat_str):
            score += 80
        elif target_os == "linux" and ("linux" in plat_str or "unix" in plat_str):
            score += 80
        
        return score
    
    def _is_relevant(self, mod_path: str, mod_name: str, keyword: str) -> bool:
        combined = f"{mod_path} {mod_name}".lower()
        kw = keyword.lower()
        
        if kw in combined:
            return True
        
        if kw == "openssh" and "ssh" in combined:
            return True
        
        if kw == "nodejs" and any(x in combined for x in ["node", "express", "javascript"]):
            return True
        
        if kw == "apache" and any(x in combined for x in ["apache", "httpd"]):
            return True
        
        if kw == "nginx" and "nginx" in combined:
            return True
        
        return False
    
    def search(self, keyword: str, target_os: str = "unknown") -> List[MsfModule]:
        if not self.modules_dir:
            return []
        
        results = []
        seen = set()
        
        try:
            cmd = ["grep", "-r", "-l", "-i", "-E", keyword, self.modules_dir]
            output = subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout
            
            for filepath in output.strip().split("\n"):
                if not filepath.endswith(".rb"):
                    continue
                
                mod_path = self._file_to_module(filepath)
                if mod_path in seen:
                    continue
                seen.add(mod_path)
                
                info = self._extract_info(filepath)
                
                if not self._is_relevant(mod_path, info["name"], keyword):
                    continue
                
                mod_type = mod_path.split("/")[0] if "/" in mod_path else "unknown"
                
                mod = MsfModule(
                    path=mod_path,
                    name=info["name"],
                    disclosure_date=info["date"],
                    rank=info["rank"],
                    rank_score=RANK_ORDER.get(info["rank"], 0),
                    platforms=info["platforms"],
                    module_type=mod_type,
                )
                mod.relevance_score = self._score_module(mod, target_os)
                results.append(mod)
        except:
            pass
        
        results.sort(key=lambda m: m.relevance_score, reverse=True)
        return results[:10]
    
    def build_rc(self, target: str, port: int, module: MsfModule) -> str:
        lines = [
            f"setg RHOSTS {target}",
            f"setg RHOST {target}",
            f"setg RPORT {port}",
            f"use {module.path}",
            "show options",
        ]
        return "\n".join(lines)
    
    def launch(self, rc_content: str):
        msf_path = None
        for cmd in ["msfconsole", "/usr/bin/msfconsole", "/opt/metasploit-framework/bin/msfconsole"]:
            if os.system(f"which {cmd} > /dev/null 2>&1") == 0:
                msf_path = cmd
                break
        
        if not msf_path:
            console.print("[bold red]❌ msfconsole not found[/bold red]")
            return
        
        import tempfile
        with tempfile.NamedTemporaryFile(mode='w', suffix='.rc', delete=False) as f:
            f.write(rc_content)
            rc_path = f.name
        
        console.print(f"[bold green]🚀 Launching msfconsole...[/bold green]")
        os.system(f"{msf_path} -q -r {rc_path}")
        
        try:
            os.unlink(rc_path)
        except:
            pass
