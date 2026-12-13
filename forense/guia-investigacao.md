# Investigação defensiva em alvos de treino

## Preservação inicial
Registrar autorização, ativo/IP privado, horário/fuso, operador, snapshot, estado ligado/desligado e hash de exportações. Não reiniciar nem alterar alvo antes de preservar logs quando houver suspeita real.

## Fontes de evidência
- Linux: auth/syslog/journal, logs de serviço/web, auditd quando habilitado, processos/conexões e metadados de arquivos.
- Windows: Security/System, Sysmon Operational, PowerShell Operational, Defender e Windows Firewall.
- Rede: pfSense logs, Suricata `eve.json`, PCAP mínimo com retenção e aprovação.
- Aplicação/DB: access/error/audit log com dados pessoais minimizados.

## Análise por hipótese
| Hipótese | Indicadores a buscar | Limite |
|---|---|---|
| Acesso a serviço | origem, porta, handshake, autenticação, sequência temporal | Um banner não comprova exploração |
| Alteração em host | processo, usuário, arquivo/hash, serviço e horário | Hash isolado não prova autoria |
| Abuso web | rota, status, erro app/DB, WAF, session id mascarado | Não preservar token ativo |
| Movimento lateral | origem/destino entre segmentos, conta, logon/SMB/RDP | Correlação deve ser validada |

## Encerramento
Documentar falso positivo, lacuna de log, correção, revalidação e retenção. Evidências reais pertencem aos prints do usuário; este guia não contém logs simulados.
