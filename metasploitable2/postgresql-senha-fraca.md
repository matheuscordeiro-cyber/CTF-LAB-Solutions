# PostgreSQL com autenticação permissiva

## 1. Contexto e serviço afetado
Banco de dados de treino com credencial ou método de autenticação fraco; exposição depende da configuração.

## 2. Enumeração
Revise listen address, ACL, método pg_hba e conta fictícia. Evite testar senhas em lote.

## 3. Validação de vulnerabilidade em laboratório
Não realizar dump, alteração ou login não autorizado. A validação fica em revisão de configuração e teste de conexão aprovado.

## 4. Evidência
Sem evidência até execução pelo proprietário. Use os marcadores seguintes e registre horário, versão e snapshot. Não fabrique alerta/saída.

> 📸 **PRINT NECESSÁRIO #3-13:** Mostrar evidência real de enumeração/contexto do serviço PostgreSQL com autenticação permissiva, alvo privado e janela autorizada, antes da correção.
> Salvar como: `docs/img/3-13-postgresql-senha-fraca-antes.png`
> ![Antes da correção: PostgreSQL com autenticação permissiva](docs/img/3-13-postgresql-senha-fraca-antes.png)

## 5. Detecção
Analise logs de autenticação, origem, role, consultas administrativas e fluxo de rede.

## 6. Correção aplicada
Atualize PostgreSQL; limite bind e firewall; use SCRAM/TLS conforme suporte e princípio de menor privilégio; rotacione credencial descartável.

## 7. Revalidação
Confirme conexão negada de segmentos indevidos, método forte e logs de auditoria.

> 📸 **PRINT NECESSÁRIO #3-14:** Mostrar revalidação pós-correção de PostgreSQL com autenticação permissiva, serviço/controle revisado e resultado real, sem dados sensíveis.
> Salvar como: `docs/img/3-14-postgresql-senha-fraca-depois.png`
> ![Depois da correção: PostgreSQL com autenticação permissiva](docs/img/3-14-postgresql-senha-fraca-depois.png)

## 8. ATT&CK, CVE e CWE
CWE-521/CWE-284 conforme configuração; CVE não aplicável automaticamente; ATT&CK T1078 se evidenciado.

Controles relacionados: CIS Controls v8 (inventário, gestão de vulnerabilidades, logs, resposta); NIST CSF 2.0 (Identify/Protect/Detect/Respond); ISO/IEC 27001:2022 Anexo A conforme aplicabilidade. Confirmar referências oficiais antes de publicar avaliação de conformidade.
