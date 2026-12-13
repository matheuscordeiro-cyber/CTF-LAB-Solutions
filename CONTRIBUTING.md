# Contributing to homelab-network-defense

Obrigado por contribuir! Este repositório documenta um laboratório de SOC defensivo.

## Como Contribuir

1. **Fork** o repositório
2. Crie uma branch: `git checkout -b feat/nome-da-melhoria` ou `fix/corrigir-bug`
3. Faça commits pequenos e claros (Conventional Commits):
   - `docs: add Suricata tuning guide`
   - `feat: add Sigma rule for Kerberos delegation`
   - `fix: correct pfSense syslog port in config`
   - `test: add CI validation for YARA syntax`
4. **Rode o CI localmente** antes do push:
   ```bash
   # Validar Sigma (requer sigmatools)
   pipx install sigmatools
   for rule in detections/sigma/*.yml; do sigmac -t wazuh "$rule" --output-format=json; done

   # Validar YARA
   yara -c detections/yara/*.yar /dev/null

   # Checar links markdown
   # (GitHub Action usa gaurav-nelson/github-action-markdown-link-check)
   ```
5. Abra **Pull Request** com:
   - Descrição do que mudou e por quê
   - Referência a issue relacionada (se houver)
   - Evidência de testes (prints em `images/` se aplicável)

## Padrões de Qualidade

- **Regras Sigma**: ID único (UUID v4), data ISO 8601 (YYYY-MM-DD), tags MITRE, compilação para Wazuh/Elastic/Splunk
- **Regras YARA**: Sintaxe válida, sem falsos positivos óbvios
- **Documentação**: Português (BR), direta, sem jargão desnecessário
- **Configs**: Exemplos anotados, sem segredos, IPs RFC1918
- **Prints**: Salvos em `images/`, referenciados no `CHECKLIST-PRINTS.md`

## Code of Conduct

Veja [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Security

Veja [SECURITY.md](SECURITY.md) para reportar vulnerabilidades.

## Dúvidas?

Abra uma [Issue](https://github.com/matheuscordeiro-cyber/homelab-network-defense/issues) com label `question`.