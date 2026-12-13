# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| main    | ✅ Sim    |

## Reporting a Vulnerability

**Não abra issue pública** para vulnerabilidades de segurança.

Envie detalhes para: **security@matheuscordeiro.dev** (ou use GitHub Security Advisories)

Inclua:
- Descrição da vulnerabilidade
- Passos para reproduzir (PoC seguro)
- Impacto potencial
- Versão/commit afetado
- Sugestão de mitigação (se houver)

Responderemos em até 5 dias úteis. A divulgação coordenada será feita após correção.

## Escopo

Este repositório contém **documentação, configurações de exemplo e regras de detecção**. Não executa código em produção.

- Configs de exemplo: pfSense, Wazuh, Suricata, Sysmon — revise antes de usar
- Regras Sigma/YARA: testadas em ambiente controlado
- Scripts CI: validam sintaxe, não executam em produção

## Segredos

- **Nunca** commite chaves, tokens, senhas, certificados
- Use `.env.example` como modelo
- CI inclui TruffleHog para detectar vazamentos