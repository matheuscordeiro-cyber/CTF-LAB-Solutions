# Samba antigo com usermap_script

## 1. Contexto e serviço afetado
Implementação legada de mapeamento de usuários; CVE-2007-2447 associado à opção usermap_script em versões vulneráveis. Confirmar faixa afetada no NVD/advisory.

## 2. Enumeração
Inventariar versão, configuração efetiva, share e escopo de rede. Evite enumerar além da VM.

## 3. Validação de vulnerabilidade em laboratório
A prática é limitada ao material oficial de laboratório com ferramenta pública existente, destino único; conteúdo sem comandos de exploração, shell ou payload.

## 4. Evidência
Sem evidência até execução pelo proprietário. Use os marcadores seguintes e registre horário, versão e snapshot. Não fabrique alerta/saída.

> 📸 **PRINT NECESSÁRIO #3-5:** Mostrar evidência real de enumeração/contexto do serviço Samba antigo com usermap_script, alvo privado e janela autorizada, antes da correção.
> Salvar como: `docs/img/3-5-samba-usermap-script-antes.png`
> ![Antes da correção: Samba antigo com usermap_script](docs/img/3-5-samba-usermap-script-antes.png)

## 5. Detecção
Correlacione acesso SMB e processos/serviços no host; monitore eventos e firewall. Campo exato varia por versão.

## 6. Correção aplicada
Atualize Samba suportado; remova opção vulnerável, desative serviço/share sem necessidade e restrinja SMB entre segmentos.

## 7. Revalidação
Confirme pacote corrigido, configuração efetiva, ACL e que segmentação impede origem não autorizada.

> 📸 **PRINT NECESSÁRIO #3-6:** Mostrar revalidação pós-correção de Samba antigo com usermap_script, serviço/controle revisado e resultado real, sem dados sensíveis.
> Salvar como: `docs/img/3-6-samba-usermap-script-depois.png`
> ![Depois da correção: Samba antigo com usermap_script](docs/img/3-6-samba-usermap-script-depois.png)

## 8. ATT&CK, CVE e CWE
CVE-2007-2447; CWE-78 (injeção em comando, validar no NVD); ATT&CK T1190 conforme evidência.

Controles relacionados: CIS Controls v8 (inventário, gestão de vulnerabilidades, logs, resposta); NIST CSF 2.0 (Identify/Protect/Detect/Respond); ISO/IEC 27001:2022 Anexo A conforme aplicabilidade. Confirmar referências oficiais antes de publicar avaliação de conformidade.
