#!/usr/bin/env python3
"""
CTF-to-Production Pipeline

Extrai TTPs/IOCs de writeups CTF e gera regras Sigma/YARA validadas
para o repositório de produção (ctf-production/).
"""

import re
import json
import yaml
import uuid
from pathlib import Path
from datetime import datetime
from dataclasses import dataclass, asdict
from typing import List, Dict, Optional
import subprocess

@dataclass
class ExtractedIOC:
    value: str
    type: str  # ip, domain, hash, url, port, cve, mitre
    context: str
    confidence: int  # 0-100

@dataclass
class CTFWriteup:
    path: Path
    platform: str  # ms2, vulhub
    service: str
    vulnerability: str
    cve: Optional[str]
    mitre_techniques: List[str]
    iocs: List[ExtractedIOC]
    sigma_rule: Optional[Dict] = None
    yara_rule: Optional[str] = None

class CTFExtractor:
    """Extrai informações estruturadas de writeups markdown"""
    
    # Patterns para extração
    CVE_PATTERN = re.compile(r'CVE-\d{4}-\d{4,}', re.IGNORECASE)
    MITRE_PATTERN = re.compile(r'T\d{4}(?:\.\d{3})?', re.IGNORECASE)
    IP_PATTERN = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
    PORT_PATTERN = re.compile(r'porta\s+(\d{1,5})', re.IGNORECASE)
    BANNER_PATTERN = re.compile(r'banner[:\s]+["\']?([^"\'\n]+)["\']?', re.IGNORECASE)
    PAYLOAD_PATTERN = re.compile(r'payload[:\s]+["\']?([^"\'\n]+)["\']?', re.IGNORECASE)
    HASH_PATTERN = re.compile(r'\b[a-fA-F0-9]{32,64}\b')
    
    def __init__(self, writeups_dir: Path, output_dir: Path):
        self.writeups_dir = writeups_dir
        self.output_dir = output_dir
        self.output_dir.mkdir(parents=True, exist_ok=True)
    
    def extract_from_writeup(self, md_path: Path) -> CTFWriteup:
        """Extrai IOCs e metadados de um writeup"""
        content = md_path.read_text(encoding='utf-8')
        
        # Metadados do arquivo
        platform = self._infer_platform(md_path)
        service = md_path.stem.replace('.md', '')
        
        # Extrair CVEs
        cves = self.CVE_PATTERN.findall(content)
        cve = cves[0] if cves else None
        
        # Extrair MITRE ATT&CK
        mitre = list(set(self.MITRE_PATTERN.findall(content)))
        
        # Extrair IOCs
        iocs = []
        
        # IPs
        for ip in self.IP_PATTERN.findall(content):
            if not self._is_private_ip(ip):
                iocs.append(ExtractedIOC(ip, "ip", f"Found in {md_path.name}", 80))
        
        # Portas
        for port in self.PORT_PATTERN.findall(content):
            iocs.append(ExtractedIOC(port, "port", f"Port mentioned in {md_path.name}", 70))
        
        # Banners
        for banner in self.BANNER_PATTERN.findall(content):
            iocs.append(ExtractedIOC(banner.strip(), "banner", f"Service banner in {md_path.name}", 90))
        
        # Payloads
        for payload in self.PAYLOAD_PATTERN.findall(content):
            iocs.append(ExtractedIOC(payload.strip(), "payload", f"Exploit payload in {md_path.name}", 95))
        
        # Hashes
        for hash_val in self.HASH_PATTERN.findall(content):
            if len(hash_val) in [32, 40, 64]:  # MD5, SHA1, SHA256
                iocs.append(ExtractedIOC(hash_val, "hash", f"File hash in {md_path.name}", 85))
        
        # CVEs como IOCs
        for cve_id in cves:
            iocs.append(ExtractedIOC(cve_id.upper(), "cve", f"CVE referenced in {md_path.name}", 100))
        
        return CTFWriteup(
            path=md_path,
            platform=platform,
            service=service,
            vulnerability=self._extract_vuln_name(content),
            cve=cve,
            mitre_techniques=mitre,
            iocs=iocs
        )
    
    def _infer_platform(self, path: Path) -> str:
        parts = path.parts
        if 'ms2' in parts or 'metasploitable2' in parts:
            return 'ms2'
        elif 'vulhub' in parts:
            return 'vulhub'
        return 'unknown'
    
    def _is_private_ip(self, ip: str) -> bool:
        octets = list(map(int, ip.split('.')))
        return (octets[0] == 10 or
                (octets[0] == 172 and 16 <= octets[1] <= 31) or
                (octets[0] == 192 and octets[1] == 168) or
                octets[0] == 127)
    
    def _extract_vuln_name(self, content: str) -> str:
        # Tentar extrair do primeiro heading
        lines = content.split('\n')
        for line in lines[:10]:
            if line.startswith('# '):
                return line[2:].strip()
        return "Unknown Vulnerability"
    
    def generate_sigma_rule(self, writeup: CTFWriteup) -> Dict:
        """Gera regra Sigma baseada nos IOCs extraídos"""
        rule_id = str(uuid.uuid4())
        
        # Determinar logsource baseado na plataforma/serviço
        logsource = self._determine_logsource(writeup)
        
        # Construir detecção baseada nos IOCs
        detection = self._build_detection(writeup)
        
        rule = {
            'title': f"{writeup.vulnerability} Detection",
            'id': rule_id,
            'status': 'test',
            'description': f"Detects exploitation of {writeup.vulnerability} ({writeup.cve or 'N/A'})",
            'references': [],
            'author': 'Matheus Cordeiro',
            'date': datetime.utcnow().strftime('%Y-%m-%d'),
            'tags': [
                f"attack.{t.lower()}" for t in writeup.mitre_techniques
            ] + [
                f"cve.{writeup.cve.lower().replace('-', '.')}" if writeup.cve else "",
                f"ctf.{writeup.platform}"
            ],
            'logsource': logsource,
            'detection': detection,
            'falsepositives': [
                f"Legitimate {writeup.service} traffic with unusual patterns"
            ],
            'level': 'high'
        }
        
        # Adicionar referências
        if writeup.cve:
            rule['references'].append(f"https://cve.mitre.org/cgi-bin/cvename.cgi?name={writeup.cve}")
        for mitre in writeup.mitre_techniques:
            rule['references'].append(f"https://attack.mitre.org/techniques/{mitre}/")
        ref_path = f"https://github.com/matheuscordeiro-cyber/CTF-LAB-Solutions/blob/main/writeups/{writeup.platform}/{writeup.path.name}"
        rule['references'].append(ref_path)
        
        # Filtrar tags vazias
        rule['tags'] = [t for t in rule['tags'] if t]
        
        return rule
    
    def _determine_logsource(self, writeup: CTFWriteup) -> Dict:
        service_lower = writeup.service.lower()
        
        if any(s in service_lower for s in ['ftp', 'vsftpd']):
            return {'category': 'network', 'product': 'ftp'}
        elif any(s in service_lower for s in ['ssh', 'openssh']):
            return {'category': 'network', 'product': 'ssh'}
        elif any(s in service_lower for s in ['smb', 'samba']):
            return {'category': 'network', 'product': 'smb'}
        elif any(s in service_lower for s in ['http', 'web', 'tomcat', 'dvwa']):
            return {'category': 'webserver', 'product': 'apache'}
        elif any(s in service_lower for s in ['mysql', 'postgresql', 'database']):
            return {'category': 'database', 'product': 'mysql'}
        elif any(s in service_lower for s in ['rmi', 'java']):
            return {'category': 'application', 'product': 'java'}
        elif any(s in service_lower for s in ['distcc']):
            return {'category': 'network', 'product': 'distcc'}
        else:
            return {'category': 'network', 'product': 'generic'}
    
    def _build_detection(self, writeup: CTFWriteup) -> Dict:
        """Constrói lógica de detecção Sigma baseada nos IOCs"""
        selection = {}
        
        for ioc in writeup.iocs:
            if ioc.type == 'port':
                selection['DestinationPort'] = int(ioc.value)
            elif ioc.type == 'banner':
                selection['Banner|contains'] = ioc.value
            elif ioc.type == 'payload':
                selection['Payload|contains'] = ioc.value
            elif ioc.type == 'cve':
                selection['CVE'] = ioc.value
        
        # Se não há IOCs específicos, usar MITRE
        if not selection and writeup.mitre_techniques:
            selection['mitre_technique'] = writeup.mitre_techniques[0]
        
        return {
            'selection': selection,
            'condition': 'selection'
        }
    
    def generate_yara_rule(self, writeup: CTFWriteup) -> str:
        """Gera regra YARA baseada nos IOCs"""
        rule_name = f"rule_{writeup.platform}_{writeup.service}".replace('-', '_')
        
        strings = []
        for i, ioc in enumerate(writeup.iocs):
            if ioc.type in ['payload', 'banner', 'hash']:
                escaped = ioc.value.replace('"', '\\"').replace('\\', '\\\\')
                strings.append(f'    $str{i} = "{escaped}"')
        
        if not strings:
            # Fallback: string genérica baseada no serviço
            strings.append(f'    $service = "{writeup.service}"')
        
        yara = f"""rule {rule_name}
{{
    meta:
        description = "YARA rule for {writeup.vulnerability}"
        author = "Matheus Cordeiro"
        date = "{datetime.utcnow().strftime('%Y-%m-%d')}"
        platform = "{writeup.platform}"
        cve = "{writeup.cve or 'N/A'}"
        mitre = {json.dumps(writeup.mitre_techniques)}
        reference = "https://github.com/matheuscordeiro-cyber/CTF-LAB-Solutions"

    strings:
{chr(10).join(strings)}

    condition:
        any of them
}}
"""
        return yara
    
    def process_all(self) -> List[CTFWriteup]:
        """Processa todos os writeups no diretório"""
        writeups = []
        
        for md_file in self.writeups_dir.rglob("*.md"):
            if md_file.name in ['README.md', 'CHANGELOG.md', 'DUAL_REPO_STRATEGY.md']:
                continue
            
            print(f"Processing: {md_file}")
            writeup = self.extract_from_writeup(md_file)
            
            # Gerar regras
            writeup.sigma_rule = self.generate_sigma_rule(writeup)
            writeup.yara_rule = self.generate_yara_rule(writeup)
            
            writeups.append(writeup)
        
        return writeups
    
    def save_rules(self, writeups: List[CTFWriteup]):
        """Salva regras geradas no diretório de produção"""
        sigma_dir = self.output_dir / "rules" / "sigma"
        yara_dir = self.output_dir / "rules" / "yara"
        
        sigma_dir.mkdir(parents=True, exist_ok=True)
        yara_dir.mkdir(parents=True, exist_ok=True)
        
        for w in writeups:
            # Sigma
            sigma_file = sigma_dir / f"rule_{w.platform}_{w.service}.yml"
            with open(sigma_file, 'w') as f:
                yaml.dump(w.sigma_rule, f, sort_keys=False, allow_unicode=True)
            
            # YARA
            yara_file = yara_dir / f"rule_{w.platform}_{w.service}.yar"
            with open(yara_file, 'w') as f:
                f.write(w.yara_rule)
            
            print(f"  ✅ {sigma_file.name}")
            print(f"  ✅ {yara_file.name}")
        
        # Manifest
        manifest = {
            'generated': datetime.utcnow().isoformat() + 'Z',
            'source': str(self.writeups_dir),
            'total_writeups': len(writeups),
            'rules': [
                {
                    'platform': w.platform,
                    'service': w.service,
                    'cve': w.cve,
                    'mitre': w.mitre_techniques,
                    'sigma': f"rules/sigma/rule_{w.platform}_{w.service}.yml",
                    'yara': f"rules/yara/rule_{w.platform}_{w.service}.yar"
                }
                for w in writeups
            ]
        }
        
        with open(self.output_dir / "manifest.json", 'w') as f:
            json.dump(manifest, f, indent=2)
        
        print(f"\n📦 Manifest saved to {self.output_dir / 'manifest.json'}")


def main():
    import argparse
    
    parser = argparse.ArgumentParser(description="CTF-to-Production Pipeline")
    parser.add_argument('--writeups', type=Path, default=Path('../writeups'), help='Writeups directory')
    parser.add_argument('--output', type=Path, default=Path('../ctf-production'), help='Output directory')
    parser.add_argument('--validate', action='store_true', help='Validate with sigma-cli')
    args = parser.parse_args()
    
    extractor = CTFExtractor(args.writeups, args.output)
    writeups = extractor.process_all()
    extractor.save_rules(writeups)
    
    print(f"\n✅ Processed {len(writeups)} writeups")
    print(f"📁 Output: {args.output}")
    
    # Validar com sigma-cli se solicitado
    if args.validate:
        sigma_cli = subprocess.run(['which', 'sigma'], capture_output=True)
        if sigma_cli.returncode == 0:
            print("\n🔍 Validating Sigma rules...")
            result = subprocess.run([
                'sigma', 'validate', str(args.output / 'rules' / 'sigma')
            ], capture_output=True, text=True)
            print(result.stdout)
            if result.stderr:
                print(result.stderr)
        else:
            print("⚠️ sigma-cli not found, skipping validation")


if __name__ == '__main__':
    main()