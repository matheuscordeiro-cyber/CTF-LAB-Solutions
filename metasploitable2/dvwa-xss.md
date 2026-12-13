# DVWA/Mutillidae — XSS de treino

## 1. Contexto e serviço afetado
Saída sem encoding contextual pode executar script no navegador; CWE-79.

## 2. Enumeração
Apenas fixture e navegador descartável, sem usuário real ou cookie real.

## 3. Validação de vulnerabilidade em laboratório
Use guia oficial da aplicação local sem payload replicável no repo. Não compartilhar URL para vítima.

## 4. Evidência
Sem evidência até execução pelo proprietário. Use os marcadores seguintes e registre horário, versão e snapshot. Não fabrique alerta/saída.

> 📸 **PRINT NECESSÁRIO #3-23:** Mostrar evidência real de enumeração/contexto do serviço DVWA/Mutillidae — XSS de treino, alvo privado e janela autorizada, antes da correção.
> Salvar como: `docs/img/3-23-dvwa-xss-antes.png`
> ![Antes da correção: DVWA/Mutillidae — XSS de treino](docs/img/3-23-dvwa-xss-antes.png)

## 5. Detecção
Logs WAF/web, conteúdo de resposta e console do navegador; proteja sessão.

## 6. Correção aplicada
Output encoding contextual, sanitização adequada, CSP como defesa adicional, cookies HttpOnly/SameSite e remoção da app demo.

## 7. Revalidação
Verifique encoding em contexto, teste unitário seguro e CSP; não use sessão real.

> 📸 **PRINT NECESSÁRIO #3-24:** Mostrar revalidação pós-correção de DVWA/Mutillidae — XSS de treino, serviço/controle revisado e resultado real, sem dados sensíveis.
> Salvar como: `docs/img/3-24-dvwa-xss-depois.png`
> ![Depois da correção: DVWA/Mutillidae — XSS de treino](docs/img/3-24-dvwa-xss-depois.png)

## 8. ATT&CK, CVE e CWE
CWE-79; CVE não presumida; ATT&CK T1189 só se cadeia real confirmada.

Controles relacionados: CIS Controls v8 (inventário, gestão de vulnerabilidades, logs, resposta); NIST CSF 2.0 (Identify/Protect/Detect/Respond); ISO/IEC 27001:2022 Anexo A conforme aplicabilidade. Confirmar referências oficiais antes de publicar avaliação de conformidade.
