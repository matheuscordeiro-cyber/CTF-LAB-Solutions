# Java RMI Registry exposto

## 1. Contexto e serviço afetado
Interface RMI acessível sem segmentação/autenticação suficiente pode ampliar risco, conforme versão/configuração.

## 2. Enumeração
Inventarie porta/listener e dependências; confirm apenas a VM.

## 3. Validação de vulnerabilidade em laboratório
Não invocar métodos, carregar classes nem explorar gadget. Use verificação de exposição não intrusiva.

## 4. Evidência
Sem evidência até execução pelo proprietário. Use os marcadores seguintes e registre horário, versão e snapshot. Não fabrique alerta/saída.

> 📸 **PRINT NECESSÁRIO #3-19:** Mostrar evidência real de enumeração/contexto do serviço Java RMI Registry exposto, alvo privado e janela autorizada, antes da correção.
> Salvar como: `docs/img/3-19-java-rmi-exposto-antes.png`
> ![Antes da correção: Java RMI Registry exposto](docs/img/3-19-java-rmi-exposto-antes.png)

## 5. Detecção
Correlacione conexão, logs Java, carregamento de classes e egress inesperado.

## 6. Correção aplicada
Desative RMI se não necessário; limite bind/ACL e firewall, atualize runtime e use controles de autenticação compatíveis.

## 7. Revalidação
Confirme listener restrito e que cliente não autorizado não alcança serviço.

> 📸 **PRINT NECESSÁRIO #3-20:** Mostrar revalidação pós-correção de Java RMI Registry exposto, serviço/controle revisado e resultado real, sem dados sensíveis.
> Salvar como: `docs/img/3-20-java-rmi-exposto-depois.png`
> ![Depois da correção: Java RMI Registry exposto](docs/img/3-20-java-rmi-exposto-depois.png)

## 8. ATT&CK, CVE e CWE
CWE-284/502 apenas se evidenciado; CVE: verificar no NVD para a versão concreta; ATT&CK T1210 se uso lateral comprovado.

Controles relacionados: CIS Controls v8 (inventário, gestão de vulnerabilidades, logs, resposta); NIST CSF 2.0 (Identify/Protect/Detect/Respond); ISO/IEC 27001:2022 Anexo A conforme aplicabilidade. Confirmar referências oficiais antes de publicar avaliação de conformidade.
