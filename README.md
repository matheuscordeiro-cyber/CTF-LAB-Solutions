# CTF Lab Solutions — Defensive Methodology

[![Blue Team](https://img.shields.io/badge/Blue%20Team-Defensive%20Security-0078D4?style=for-the-badge&logo=shield&logoColor=white)](https://github.com/matheuscordeiro-cyber/CTF-LAB-Solutions)
[![Metasploitable](https://img.shields.io/badge/Metasploitable-2-FF9800?style=for-the-badge)](https://sourceforge.net/projects/metasploitable/)
[![Sigma](https://img.shields.io/badge/Sigma-Spec%202.1.0-0066CC?style=for-the-badge)](https://sigmahq.io)
[![YARA-X](https://img.shields.io/badge/YARA--X-1.25.0-FF6B35?style=for-the-badge)](https://github.com/VirusTotal/yara-x)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-v16-DE2F2F?style=for-the-badge)](https://attack.mitre.org)
[![NIST CSF](https://img.shields.io/badge/NIST%20CSF-2.0-00599C?style=for-the-badge&logo=nist&logoColor=white)](https://nist.gov/cyberframework)
[![License](https://img.shields.io/badge/License-MIT-00C853?style=for-the-badge)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/matheuscordeiro-cyber/CTF-LAB-Solutions/ci.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white)](https://github.com/matheuscordeiro-cyber/CTF-LAB-Solutions/actions)

> **Metodologia defensiva completa** para estudar ambientes intencionalmente vulneráveis (Metasploitable 2/3) com autorização: **escopo → enumeração segura → análise → correção → revalidação → detecção → forense**. Sem comandos de exploração reutilizáveis; foco em detecção, hardening e evidências.

---

## 🎯 Objetivo

Desenvolver um laboratório CTF (Capture The Flag) utilizando Metasploitable 2 como alvo principal, com foco em vulnerabilidades clássicas, exploração de serviços legado e técnicas de pós-exploração. Este projeto tem como objetivo demonstrar técnicas de ataque a sistemas legados, mapeamento de vulnerabilidades usando ferramentas como Nmap e Nessus, e validação de defesas através de logs do Wazuh e alertas do Shuffle SOAR.

**Objetivos específicos:**
- Identificar e catalogar serviços expostos na VM Metasploitable 2
- Explorar vulnerabilidades conhecidas (SMB, SSH, HTTP)
- Documentar evidências de exploração para relatórios de segurança
- Integrar descobertas com o SOC Wazuh + Sysmon + Shuffle para análise forense

## Evidências

Consulte `CHECKLIST-PRINTS.md` — **5 prints** no total:

| ID | Descrição | Arquivo |
|----|-----------|---------|
| 11 | Visão geral: Metasploitable 2 em rede host-only isolada | 3-01-metasploitable2-rede.png |
| 12 | Work principal: Enumeração Nmap (scan de portas e serviços) | 3-02-nmap-enum.png |
| 13 | Work principal: Vsftpd backdoor ANTES (vulnerável) | 3-03-vsftpd-antes.png |
| 14 | Work principal: Vsftpd backdoor DEPOIS (hardening aplicado) | 3-04-vsftpd-depois.png |
| 15 | Resultado/validação: DVWA SQLi bloqueado pelo WAF | 3-05-dvwa-sqli-waf.png |


Demonstrar competência no **ciclo de vida defensivo de vulnerabilidades conhecidas** (NIST 800-61r2 + MITRE ATT&CK Defender):

| Fase | Atividade | Entrega | Framework |
|------|-----------|---------|-----------|
| **1. Preparação** | VMs isoladas, snapshots, escopo escrito, autorização | `metasploitable2/01-preparacao.md` | NIST CSF Identify |
| **2. Enumeração** | Nmap, banner grabbing, enumeração de serviço (somente leitura) | `metasploitable2/02-enumeracao.md` | NIST CSF Detect |
| **3. Análise** | 12 achados MS2 com CVE/CWE/ATT&CK v16 | `metasploitable2/*.md` | NIST CSF Identify |
| **4. Correção** | Hardening, desativação, segmentação, patch, configuração segura | `correcoes/ms2/` | NIST CSF Protect |
| **5. Revalidação** | Scan pós-correção, telemetria limpa, teste de regressão | `metasploitable2/*-depois.md` | NIST CSF Respond |
| **6. Detecção** | Regras Sigma 2.1 / YARA-X para cada achado | `sigma-yara/` | NIST CSF Detect |
| **7. Forense** | Fontes de log, preservação, timeline, chain of custody | `forense/` | NIST CSF Recover |

> ⚠️ **Os guias documentam o **processo** de configuração e execução em laboratório próprio. Evidências de prints são necessárias para validação dos projetos.

---

## 📁 Estrutura do Repositório

```text
CTF-LAB-Solutions/
├── .github/
│   ├── workflows/
│   │   ├── ci.yml                 # CI: Sigma 2.1, YARA-X, docs, structure
│   │   ├── sigma-validation.yml   # Sigma compile + backend test
│   │   └── yara-validation.yml    # YARA-X syntax + test
│   ├── ISSUE_TEMPLATE/
│   └── PULL_REQUEST_TEMPLATE.md
├── correcoes/                     # Controles sugeridos por achado
│   └── ms2/
│       └── mitigacoes.md
├── docs/
│   └── web-e-privesc.md           # SQLi/XSS/upload + privesc (visão defensiva)
├── forense/                       # Fontes de log, preservação, timeline
│   ├── fontes-de-log.md
│   ├── preservacao.md
│   └── timeline.md
├── metasploitable2/
│   ├── 01-preparacao.md           # VM isolada, snapshot, escopo, autorização
│   ├── 02-enumeracao.md           # Enumeração autorizada (read-only)
│   ├── 03-vsftpd-2.3.4-backdoor.md
│   ├── 04-vsftpd-2.3.4-backdoor-depois.md
│   ├── 05-samba-usermap-script.md
│   ├── 06-samba-usermap-script-depois.md
│   ├── 07-unrealircd-backdoor.md
│   ├── 08-unrealircd-backdoor-depois.md
│   ├── 09-distcc-exposto.md
│   ├── 10-distcc-exposto-depois.md
│   ├── 11-tomcat-manager-credenciais.md
│   ├── 12-tomcat-manager-credenciais-depois.md
│   ├── 13-postgresql-senha-fraca.md
│   ├── 14-postgresql-senha-fraca-depois.md
│   ├── 15-mysql-contas-fracas.md
│   ├── 16-mysql-contas-fracas-depois.md
│   ├── 17-nfs-export-aberto.md
│   ├── 18-nfs-export-aberto-depois.md
│   ├── 19-java-rmi-exposto.md
│   ├── 20-java-rmi-exposto-depois.md
│   ├── 21-dvwa-sqli.md
│   ├── 22-dvwa-sqli-depois.md
│   ├── 23-dvwa-xss.md
│   ├── 24-dvwa-xss-depois.md
│   ├── 25-dvwa-upload-inseguro.md
│   └── 26-dvwa-upload-inseguro-depois.md
├── metodologia/
│   ├── pentest-metodologia.md     # PTES/WSTG adaptado para defesa
│   └── relatorio-pentest-template.md
├── sigma-yara/
│   ├── sigma/                     # 12+ regras Sigma 2.1 (Wazuh/Elastic/Splunk)
│   │   ├── network/
│   │   ├── host/
│   │   └── correlation/
│   └── yara/                      # 8+ regras YARA-X
│       ├── malware/
│       └── apt/
├── images/                        # Evidências (prints) — .gitkeep
├── CHECKLIST-PRINTS.md            # 5 prints obrigatórios
├── CONTRIBUTING.md
├── SECURITY.md
├── LICENSE                        # MIT
├── .gitignore
└── README.md
```

---

## 🔍 Achados Cobertos (Metasploitable 2)

| # | Serviço | CVE | CWE | ATT&CK v16 | Status |
|---|---------|-----|-----|------------|--------|
| 1 | vsftpd 2.3.4 Backdoor | CVE-2011-2523 | CWE-506 | T1190 | ✅ Documentado |
| 2 | Samba usermap_script | CVE-2007-2447 | CWE-94 | T1190 | ✅ Documentado |
| 3 | UnrealIRCd 3.2.8.1 | CVE-2010-2075 | CWE-506 | T1190 | ✅ Documentado |
| 4 | distcc exposto | CVE-2004-2687 | CWE-284 | T1190 | ✅ Documentado |
| 5 | Tomcat Manager (default creds) | CVE-2009-3843 | CWE-798 | T1190 | ✅ Documentado |
| 6 | PostgreSQL trust auth | — | CWE-287 | T1190 | ✅ Documentado |
| 7 | MySQL anonymous/weak | — | CWE-287 | T1190 | ✅ Documentado |
| 8 | NFS export aberto | — | CWE-284 | T1190 | ✅ Documentado |
| 9 | Java RMI Registry | CVE-2011-3544 | CWE-94 | T1190 | ✅ Documentado |
| 10 | DVWA SQLi | — | CWE-89 | T1190 | ✅ Documentado |
| 11 | DVWA XSS | — | CWE-79 | T1190 | ✅ Documentado |
| 12 | DVWA Upload Inseguro | — | CWE-434 | T1190 | ✅ Documentado |

---

## 📋 Evidências

Consulte [`CHECKLIST-PRINTS.md`](CHECKLIST-PRINTS.md) — **5 prints** no total:

| # | Descrição | Arquivo |
|---|-----------|---------|
| 1 | Visão geral: Metasploitable 2 em rede 192.168.1.0/24 via pfSense DHCP | ![3-01-metasploitable2-rede](docs/img/3-01-metasploitable2-rede.png) |
| 2 | Work principal: Enumeração Nmap passiva e ativa | ![3-02-nmap-enum](docs/img/3-02-nmap-enum.png) |
| 3 | Work principal: Vsftpd backdoor ANTES (vulnerável) | ![3-03-vsftpd-antes](docs/img/3-03-vsftpd-antes.png) |
| 4 | Work principal: Vsftpd backdoor DEPOIS (hardening aplicado) | ![3-04-vsftpd-depois](docs/img/3-04-vsftpd-depois.png) |
| 5 | Resultado/validação: DVWA SQLi ANTES e DEPOIS (WAF rule) | ![3-05-dvwa-sqli-waf](docs/img/3-05-dvwa-sqli-waf.png) |

> **Importante**: A imagem só aparece quando o arquivo real for salvo (tamanho > 0).  
> Os nomes ficam no CSV e nos links acima. Para marcar como concluído, coloque o print  
> sanitizado (IPs RFC1918, sem credenciais reais) com tamanho maior que zero.  
> Use retângulo preto sólido para ocultar dados sensíveis — **não use blur**.

---

## ⚠️ Limitações e Ética

- **Não há payloads, exploits ou pós-exploração** — apenas enumeração read-only e hardening
- **VMs não executadas** — o proprietário deve rodar em lab próprio e gerar evidências
- **CVE listados são identificadores de referência** — confirme versão, vetor e aplicabilidade no NVD
- **Não declarar conformidade** — guias apoiam controles, não certificam
- **Dados sensíveis**: Nunca commite IPs reais, credenciais, tokens, hostnames de produção
- **Autorização**: Testes de validação apenas em janela autorizada por escrito
- **Snapshots**: Obrigatórios antes de qualquer execução

---

## 🤝 Contribuindo

1. Fork → branch `feat/achado-novo` ou `docs/melhoria` ou `sigma/nova-regra`
2. Commits convencionais (`docs:`, `feat:`, `fix:`, `sigma:`, `yara:`)
3. CI deve passar:
   - Sigma 2.1 compile + unique IDs + MITRE tags + logsource coverage
   - YARA-X syntax + test rules
   - Markdown lint + link check + secrets scan
   - Structure validation (fases 1-7 presentes)
4. PR com descrição do achado, CVE, correção aplicada, regra de detecção

Veja [`CONTRIBUTING.md`](CONTRIBUTING.md).

---

## 🔒 Segurança

- Reporte questões via [`SECURITY.md`](SECURITY.md)
- CI valida: Sigma IDs únicos, datas ISO 8601, YARA syntax, links, secrets (truffleHog)

---

## 📄 Licença

MIT — veja [`LICENSE`](LICENSE).

---

## 👤 Autor

**Matheus Cordeiro** — [GitHub](https://github.com/matheuscordeiro-cyber) | [LinkedIn](https://linkedin.com/in/matheuscordeiro-cyber)

> *"The goal of security is not to prevent all attacks, but to detect and respond to them effectively."*