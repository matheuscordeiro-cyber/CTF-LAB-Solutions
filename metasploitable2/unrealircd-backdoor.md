# UnrealIRCd 3.2.8.1 comprometido

## 1. Contexto e serviço afetado
Distribuição alterada do daemon IRC foi publicada em versões históricas; CVE-2010-2075 é referência conhecida, conferir NVD e artefato exato.

## 2. Enumeração
Verifique hash do pacote, origem de download, serviço e conexões IRC no alvo.

## 3. Validação de vulnerabilidade em laboratório
Somente exercício oficial isolado, sem replicar backdoor ou comando de execução; não obter shell.

## 4. Evidência
Sem evidência até execução pelo proprietário. Use os marcadores seguintes e registre horário, versão e snapshot. Não fabrique alerta/saída.

> 📸 **PRINT NECESSÁRIO #3-7:** Mostrar evidência real de enumeração/contexto do serviço UnrealIRCd 3.2.8.1 comprometido, alvo privado e janela autorizada, antes da correção.
> Salvar como: `docs/img/3-7-unrealircd-backdoor-antes.png`
> ![Antes da correção: UnrealIRCd 3.2.8.1 comprometido](docs/img/3-7-unrealircd-backdoor-antes.png)

## 5. Detecção
Procure processo inesperado, conexões, integridade do binário e logs IDS; preserve imagem antes de alterar.

## 6. Correção aplicada
Desligue IRC. Reinstale pacote confiável, valide assinatura/hash, rode atualização completa e rotacione credenciais descartáveis se expostas.

## 7. Revalidação
Compare hash com fonte confiável, confirme serviço desativado/substituído e faça checagem segura da porta.

> 📸 **PRINT NECESSÁRIO #3-8:** Mostrar revalidação pós-correção de UnrealIRCd 3.2.8.1 comprometido, serviço/controle revisado e resultado real, sem dados sensíveis.
> Salvar como: `docs/img/3-8-unrealircd-backdoor-depois.png`
> ![Depois da correção: UnrealIRCd 3.2.8.1 comprometido](docs/img/3-8-unrealircd-backdoor-depois.png)

## 8. ATT&CK, CVE e CWE
CVE-2010-2075; CWE-506 como hipótese; validar NVD; ATT&CK T1190 se confirmado.

Controles relacionados: CIS Controls v8 (inventário, gestão de vulnerabilidades, logs, resposta); NIST CSF 2.0 (Identify/Protect/Detect/Respond); ISO/IEC 27001:2022 Anexo A conforme aplicabilidade. Confirmar referências oficiais antes de publicar avaliação de conformidade.
