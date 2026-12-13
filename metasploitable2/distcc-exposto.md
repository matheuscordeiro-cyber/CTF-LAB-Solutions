# distcc exposto sem controle de acesso

## 1. Contexto e serviço afetado
Serviço de compilação distribuída legado; CVE associada depende da versão e configuração — verificar no NVD.

## 2. Enumeração
Identifique processo/porta e se serviço aceita origem não autorizada, apenas na VM.

## 3. Validação de vulnerabilidade em laboratório
Siga atividade oficial de treino sem comandos de exploração ou execução remota no conteúdo do repo.

## 4. Evidência
Sem evidência até execução pelo proprietário. Use os marcadores seguintes e registre horário, versão e snapshot. Não fabrique alerta/saída.

> 📸 **PRINT NECESSÁRIO #3-9:** Mostrar evidência real de enumeração/contexto do serviço distcc exposto sem controle de acesso, alvo privado e janela autorizada, antes da correção.
> Salvar como: `docs/img/3-9-distcc-exposto-antes.png`
> ![Antes da correção: distcc exposto sem controle de acesso](docs/img/3-9-distcc-exposto-antes.png)

## 5. Detecção
Correlacione conexões, logs do serviço, processos compiladores e alertas do IDS.

## 6. Correção aplicada
Desinstale se não necessário; caso necessário, restrinja bind/ACL a rede autorizada e use versão suportada. Segmente host.

## 7. Revalidação
Confirme listener restrito, política de firewall e ausência de tráfego fora do permitido.

> 📸 **PRINT NECESSÁRIO #3-10:** Mostrar revalidação pós-correção de distcc exposto sem controle de acesso, serviço/controle revisado e resultado real, sem dados sensíveis.
> Salvar como: `docs/img/3-10-distcc-exposto-depois.png`
> ![Depois da correção: distcc exposto sem controle de acesso](docs/img/3-10-distcc-exposto-depois.png)

## 8. ATT&CK, CVE e CWE
CVE: verificar no NVD; CWE-306 (autenticação ausente, se aplicável); ATT&CK T1210 somente se comportamento comprovado.

Controles relacionados: CIS Controls v8 (inventário, gestão de vulnerabilidades, logs, resposta); NIST CSF 2.0 (Identify/Protect/Detect/Respond); ISO/IEC 27001:2022 Anexo A conforme aplicabilidade. Confirmar referências oficiais antes de publicar avaliação de conformidade.
