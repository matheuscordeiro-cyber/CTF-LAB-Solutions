# DVWA/Mutillidae — SQL injection de treino

## 1. Contexto e serviço afetado
Aplicação deliberadamente vulnerável para aprendizado; CWE-89. Não deve conter dados reais.

## 2. Enumeração
Confirme nível/versão e modo de treino; use dataset descartável.

## 3. Validação de vulnerabilidade em laboratório
Siga laboratório oficial em localhost/VM própria, sem comandos de exploração neste repositório e sem consultar dados fora do fixture.

## 4. Evidência
Sem evidência até execução pelo proprietário. Use os marcadores seguintes e registre horário, versão e snapshot. Não fabrique alerta/saída.

> 📸 **PRINT NECESSÁRIO #3-21:** Mostrar evidência real de enumeração/contexto do serviço DVWA/Mutillidae — SQL injection de treino, alvo privado e janela autorizada, antes da correção.
> Salvar como: `docs/img/3-21-dvwa-sqli-antes.png`
> ![Antes da correção: DVWA/Mutillidae — SQL injection de treino](docs/img/3-21-dvwa-sqli-antes.png)

## 5. Detecção
Logs web/app/DB, erros de consulta, WAF e trilha de auditoria; preservar requisição com segredo removido.

## 6. Correção aplicada
Use prepared statements/ORM parametrizado, validação de entrada, conta DB com menor privilégio e desative app de treino.

## 7. Revalidação
Repetir apenas teste automatizado seguro/validação de código no fixture, confirmar consulta parametrizada e ausência de erro SQL.

> 📸 **PRINT NECESSÁRIO #3-22:** Mostrar revalidação pós-correção de DVWA/Mutillidae — SQL injection de treino, serviço/controle revisado e resultado real, sem dados sensíveis.
> Salvar como: `docs/img/3-22-dvwa-sqli-depois.png`
> ![Depois da correção: DVWA/Mutillidae — SQL injection de treino](docs/img/3-22-dvwa-sqli-depois.png)

## 8. ATT&CK, CVE e CWE
CWE-89; CVE não se aplica automaticamente; ATT&CK T1190 se exploração observada.

Controles relacionados: CIS Controls v8 (inventário, gestão de vulnerabilidades, logs, resposta); NIST CSF 2.0 (Identify/Protect/Detect/Respond); ISO/IEC 27001:2022 Anexo A conforme aplicabilidade. Confirmar referências oficiais antes de publicar avaliação de conformidade.
