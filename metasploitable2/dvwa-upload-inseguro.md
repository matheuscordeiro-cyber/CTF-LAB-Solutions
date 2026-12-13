# DVWA — upload inseguro

## 1. Contexto e serviço afetado
Validação insuficiente de conteúdo/tipo/local pode permitir arquivo indevido; CWE-434.

## 2. Enumeração
Revisar diretório, tipo permitido, execução e ACL; fixture vazia e isolada.

## 3. Validação de vulnerabilidade em laboratório
Não carregar arquivo executável, webshell ou malware. Valide somente controles com arquivo inofensivo de texto.

## 4. Evidência
Sem evidência até execução pelo proprietário. Use os marcadores seguintes e registre horário, versão e snapshot. Não fabrique alerta/saída.

> 📸 **PRINT NECESSÁRIO #3-25:** Mostrar evidência real de enumeração/contexto do serviço DVWA — upload inseguro, alvo privado e janela autorizada, antes da correção.
> Salvar como: `docs/img/3-25-dvwa-upload-inseguro-antes.png`
> ![Antes da correção: DVWA — upload inseguro](docs/img/3-25-dvwa-upload-inseguro-antes.png)

## 5. Detecção
Logs de upload, hash, nome, usuário, processo e acesso ao diretório.

## 6. Correção aplicada
Allowlist de extensão/MIME com detecção de conteúdo, renomeação aleatória, armazenamento fora do webroot, sem execução, limite e AV.

## 7. Revalidação
Upload de arquivo inofensivo aceito/rejeitado conforme política; confirme que o diretório não executa e que download é controlado.

> 📸 **PRINT NECESSÁRIO #3-26:** Mostrar revalidação pós-correção de DVWA — upload inseguro, serviço/controle revisado e resultado real, sem dados sensíveis.
> Salvar como: `docs/img/3-26-dvwa-upload-inseguro-depois.png`
> ![Depois da correção: DVWA — upload inseguro](docs/img/3-26-dvwa-upload-inseguro-depois.png)

## 8. ATT&CK, CVE e CWE
CWE-434; CVE não aplicável automaticamente; ATT&CK T1105 apenas se transferência maliciosa observada.

Controles relacionados: CIS Controls v8 (inventário, gestão de vulnerabilidades, logs, resposta); NIST CSF 2.0 (Identify/Protect/Detect/Respond); ISO/IEC 27001:2022 Anexo A conforme aplicabilidade. Confirmar referências oficiais antes de publicar avaliação de conformidade.
