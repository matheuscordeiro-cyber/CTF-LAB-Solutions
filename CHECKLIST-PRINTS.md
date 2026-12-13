# Checklist de Evidências — Projeto 3: CTF-LAB-Solutions

**Total: 5 prints** | Fonte da verdade: `Solution/TRACKER_PRINTS.csv` (IDs 11-15)

---

|| ID | Descrição | Arquivo Esperado | Status |
|----|-----------|------------------|--------|
| 11 | Visão geral: Metasploitable 2 em rede 192.168.1.0/24 via pfSense DHCP | `CTF-LAB-Solutions/images/3-01-metasploitable2-rede.png` | ✅ concluido |
| 12 | Work principal: Enumeração Nmap (scan de portas e serviços) | `CTF-LAB-Solutions/images/3-02-nmap-enum.png` | ✅ concluido |
| 13 | Work principal: Vsftpd backdoor ANTES (vulnerável) | `CTF-LAB-Solutions/images/3-03-vsftpd-antes.png` | ✅ concluido |
| 14 | Work principal: Vsftpd backdoor DEPOIS (hardening aplicado) | `CTF-LAB-Solutions/images/3-04-vsftpd-depois.png` | ✅ concluido |
| 15 | Resultado/validação: DVWA SQLi bloqueado pelo WAF | `CTF-LAB-Solutions/images/3-05-dvwa-sqli-waf.png` | ✅ concluido |

---

**Regras:**
- **Rede única 192.168.1.0/24**: Metasploitable em VMnet1 (Host-Only) + pfSense DHCP (gateway 192.168.1.1)
- IP alvo = DHCP do pfSense (não IP estático 192.168.200.10)
- Snapshot "clean-state" antes de qualquer mudança
- Escopo assinado: IP alvo (DHCP), janela, responsável
- Sanitize: retângulo preto sólido para IPs, usuários, credenciais
- Metodologia: Preparação → Enumeração → Análise → Correção → Revalidação