# vsftpd 2.3.4 com backdoor publicado

## 1. Contexto e serviço afetado
FTP legado no alvo de treino; CVE-2011-2523 é associado à distribuição trojanizada conhecida. Confirme hash/build exato no NVD e fontes oficiais.

## 2. Enumeração
FTP/21 exposto; banner pode ser falsificado. Confirme pacote e hash da imagem sem assumir que toda instalação 2.3.4 é igual.

## 3. Validação de vulnerabilidade em laboratório
Use somente o exercício oficial em VM isolada; validação controlada não deve incluir comando, payload ou acesso pós-exploração neste portfólio.

## 4. Evidência
Sem evidência até execução pelo proprietário. Use os marcadores seguintes e registre horário, versão e snapshot. Não fabrique alerta/saída.

> 📸 **PRINT NECESSÁRIO #3-3:** Mostrar evidência real de enumeração/contexto do serviço vsftpd 2.3.4 com backdoor publicado, alvo privado e janela autorizada, antes da correção.
> Salvar como: `docs/img/3-3-vsftpd-2.3.4-backdoor-antes.png`
> ![Antes da correção: vsftpd 2.3.4 com backdoor publicado](docs/img/3-3-vsftpd-2.3.4-backdoor-antes.png)

## 5. Detecção
Correlacione conexão/alerta IDS, logs FTP e alterações de processo; Suricata pode alertar por assinatura, mas falso negativo não prova segurança.

## 6. Correção aplicada
Desligue FTP se desnecessário. Caso necessário, substitua por versão suportada e canal seguro, restrinja por firewall e remova build comprometido. Imagem sem suporte: reconstruir.

## 7. Revalidação
Após correção, confirmar que serviço legado não responde na interface não autorizada, versão/hash corrigidos e telemetria limpa.

> 📸 **PRINT NECESSÁRIO #3-4:** Mostrar revalidação pós-correção de vsftpd 2.3.4 com backdoor publicado, serviço/controle revisado e resultado real, sem dados sensíveis.
> Salvar como: `docs/img/3-4-vsftpd-2.3.4-backdoor-depois.png`
> ![Depois da correção: vsftpd 2.3.4 com backdoor publicado](docs/img/3-4-vsftpd-2.3.4-backdoor-depois.png)

## 8. ATT&CK, CVE e CWE
CVE-2011-2523; CWE-506 (código malicioso inserido, verificar classificação oficial); ATT&CK T1190 apenas se comportamento observado.

Controles relacionados: CIS Controls v8 (inventário, gestão de vulnerabilidades, logs, resposta); NIST CSF 2.0 (Identify/Protect/Detect/Respond); ISO/IEC 27001:2022 Anexo A conforme aplicabilidade. Confirmar referências oficiais antes de publicar avaliação de conformidade.
