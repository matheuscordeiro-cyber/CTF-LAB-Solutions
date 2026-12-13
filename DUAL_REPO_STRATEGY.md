# CTF-LAB-Solutions — Dual Repository Strategy

Este repositório implementa uma estratégia **dual-repo** para separar claramente:

## 📁 Repositório 1: Narrativa & Pesquisa (Este Repositório)
**Público**: Estudantes, pesquisadores, comunidade CTF
**Foco**: Metodologia, writeups detalhados, processo de aprendizado

```
CTF-LAB-Solutions/
├── writeups/
│   ├── ms2/                 # Metasploitable 2 (13 vulnerabilidades)
│   └── vulhub/              # CVE labs via Vulhub
├── methodology/
│   ├── 00-methodology.md    # Metodologia de pentest
│   ├── 01-report-template.md
│   └── 02-finding-template.md
├── forensics/
│   └── investigation-guide.md
├── labs/
│   └── vulhub/              # Docker-compose para CVEs reais
├── docs/
│   ├── validation.md
│   └── web-privesc.md
└── sigma-yara/              # Regras de detecção derivadas dos CTFs
```

## 📁 Repositório 2: Produção & Operacional (ctf-production/)
**Público**: SOC teams, detection engineers, blue teamers
**Foco**: Regras prontas para deploy, playbooks automatizados, queries de hunting

```
ctf-production/
├── rules/
│   ├── sigma/               # Regras Sigma validadas
│   ├── yara/                # Regras YARA assinadas
│   └── snort/               # Regras Suricata/Snort
├── playbooks/
│   ├── ransomware.yml       # Ansible/SOAR playbooks
│   ├── credential-theft.yml
│   └── lateral-movement.yml
├── queries/
│   ├── splunk/              # Hunting queries Splunk
│   ├── kql/                 # KQL (Sentinel/Defender)
│   ├── elastic/             # EQL/KQL (Elastic)
│   └── datadog/             # Datadog queries
├── automation/
│   ├── validate.py          # CI/CD validação
│   ├── deploy.py            # Deploy automatizado
│   └── test-harness.py      # Test harness
└── docs/
    ├── deployment-guide.md
    └── tuning-guide.md
```

## 🔄 Pipeline de Sincronização

```
Writeup CTF → Extração IOC/TTP → Geração Sigma/YARA → Validação CI → Deploy Produção
     │              │                    │                  │              │
  ms2/vsftpd    CVE-2011-2523      rule_vsftpd.yml    GitHub Actions    ctf-production/
  backdoor.md   T1021.002          rule_vsftpd.yar    (sigma-cli)       rules/sigma/
```

### Exemplo: vsftpd-2.3.4-backdoor
1. **Writeup** (`writeups/ms2/vsftpd-2.3.4-backdoor.md`) — Narrativa completa
2. **IOCs extraídos**: IP, porta 21, banner "vsftpd 2.3.4", payload `()) { :; };`
3. **Sigma rule** (`sigma-yara/rule_vsftpd_backdoor.yml`) — Detecção de conexão suspeita FTP
4. **YARA rule** (`sigma-yara/rule_vsftpd_backdoor.yar`) — Assinatura do backdoor
5. **CI valida** → **Deploy** → `ctf-production/rules/sigma/rule_vsftpd_backdoor.yml`

## 🎯 Diferencial Original: "CTF-to-Production Pipeline"

| Tradicional | Nossa Abordagem |
|-------------|-----------------|
| Writeups isolados | Writeup → Regra → Deploy automático |
| Regras manuais | Extração automática de TTPs/IOCs |
| Sem validação | CI/CD com sigma-cli + test events |
| Um repo misto | **Separação clara**: Pesquisa vs Produção |

## 📋 Metasploitable 2 — Writeups Existentes

| Vulnerabilidade | CVE | MITRE | Status Writeup | Status Regra |
|-----------------|-----|-------|----------------|--------------|
| vsftpd 2.3.4 Backdoor | CVE-2011-2523 | T1021.002 | ✅ | 🔄 |
| UnrealIRCd Backdoor | CVE-2010-2075 | T1059 | ✅ | 🔄 |
| distcc Exposed | CVE-2004-2687 | T1021 | ✅ | 🔄 |
| NFS Export Aberto | — | T1021 | ✅ | 🔄 |
| Tomcat Manager Creds | — | T1078 | ✅ | 🔄 |
| Java RMI Exposed | — | T1021 | ✅ | 🔄 |
| Samba usermap_script | CVE-2007-2447 | T1021 | ✅ | 🔄 |
| DVWA SQLi | — | T1190 | ✅ | 🔄 |
| DVWA XSS | — | T1059 | ✅ | 🔄 |
| DVWA Upload Inseguro | — | T1105 | ✅ | 🔄 |
| MySQL Contas Fracas | — | T1078 | ✅ | 🔄 |
| PostgreSQL Senha Fraca | — | T1078 | ✅ | 🔄 |
| Relatório Final | — | — | ✅ | — |

## 🚀 Próximos Passos (Roadmap)

### Fase 1: Estrutura Base (Semana 1-2)
- [x] Estrutura dual-repo criada
- [ ] Migrar writeups existentes para `writeups/`
- [ ] Criar `ctf-production/` com CI/CD
- [ ] Pipeline de extração automática TTP→Sigma

### Fase 2: Vulhub Labs (Semana 3-4)
- [ ] Adicionar 20+ CVEs reais via Vulhub
- [ ] Log4Shell (CVE-2021-44228)
- [ ] ProxyShell (CVE-2021-34473)
- [ ] PrintNightmare (CVE-2021-34527)
- [ ] EternalBlue (CVE-2017-0144)
- [ ] BlueKeep (CVE-2019-0708)

### Fase 3: Produção Ready (Semana 5-8)
- [ ] 50+ regras Sigma validadas em `ctf-production/`
- [ ] Playbooks Ansible/SOAR para top 10 TTPs
- [ ] Hunting queries multi-SIEM
- [ ] Documentação de deploy e tuning

## 🔗 Integração com Outros Projetos

- **homelab-network-defense**: Regras deployadas no SOC lab
- **cybersec-automation-dev**: `detkit` valida regras do ctf-production
- **Defense-in-Depth-Priority**: Camada de detecção baseada em CTF reais
- **Compliance-SEC-Corporation**: Evidências de detecção para controles ISO/NIST

## 📝 Convenções

### Nomenclatura de Regras
```
rule_<plataforma>_<tecnica>_<id>.yml
ex: rule_linux_vsftpd_backdoor_cve20112523.yml
ex: rule_windows_eternalblue_cve20170144.yml
```

### Metadados Obrigatórios (Sigma)
```yaml
title: "vsftpd 2.3.4 Backdoor Detection"
id: uuid-v4
status: test
description: Detects exploitation of vsftpd 2.3.4 backdoor
references:
  - https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2011-2523
author: Matheus Cordeiro
date: 2026-12-05
tags:
  - attack.t1021.002
  - cve.2011.2523
  - ctf.metasploitable2
logsource:
  category: network
  product: ftp
detection:
  selection:
    DestinationPort: 21
    Payload|contains: '()) { :; };'
  condition: selection
falsepositives:
  - Legitimate FTP traffic with unusual payloads
level: high
```

---

**Autor**: Matheus Cordeiro | GitHub: `matheuscordeiro-cyber` | LinkedIn: `matheuscordeiro-cyber`  
**Licença**: MIT