# Finding [ID] — [título]

- Severidade: [informativa/baixa/média/alta/crítica]
- CVSS v3.1: [vetor e score calculado] / v4.0: [vetor e score calculado] — não inventar; registrar metodologia e versão.
- Ativo/versão/ambiente: [preencher]
- CVE: [ID validado no NVD ou “verificar no NVD”]
- CWE: [ID e justificativa]
- ATT&CK: [técnica observada ou “não aplicável”]

## 1. Contexto e serviço afetado
Descrição, exposição e pré-condições verificadas.

## 2. Enumeração
Método não destrutivo, janela, origem/destino e versão observada. Identifique limitações de banner.

## 3. Validação em laboratório
Somente ativo explicitamente autorizado. Utilize treinamento oficial e ferramentas públicas já publicadas conforme guia do fabricante; não reproduza contra outros sistemas. Não registrar payload, comando de shell ou cadeia de exploração neste portfólio.

## 4. Evidência
Anexar captura real com alvo, horário e resultado visíveis; ocultar segredos. Se não executado, manter status “A validar”.

## 5. Detecção
Fonte de log, evento, regra Sigma/IDS e limitações/falsos positivos.

## 6. Correção aplicada
Patch ou configuração exata apropriada à versão; se patch indisponível, serviço desativado/isolado. Registrar backup e aprovador.

## 7. Revalidação
Repetir apenas verificação segura, confirmar serviço inacessível/atualizado e checar logs; rollback descrito.

## 8. Mapeamentos
ATT&CK, CVE/CWE, CIS v8, NIST CSF 2.0, ISO Anexo A quando houver nexo comprovado.
