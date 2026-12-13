# NFS exportado sem restrição adequada

## 1. Contexto e serviço afetado
Export amplo ou permissões inadequadas em rede de treino.

## 2. Enumeração
Leia export efetivo e ACL no host; confirme clientes permitidos no inventário.

## 3. Validação de vulnerabilidade em laboratório
Não monte/baixe dados fora do escopo. Use somente diretório vazio de laboratório para validação autorizada.

## 4. Evidência
Sem evidência até execução pelo proprietário. Use os marcadores seguintes e registre horário, versão e snapshot. Não fabrique alerta/saída.

> 📸 **PRINT NECESSÁRIO #3-17:** Mostrar evidência real de enumeração/contexto do serviço NFS exportado sem restrição adequada, alvo privado e janela autorizada, antes da correção.
> Salvar como: `docs/img/3-17-nfs-export-aberto-antes.png`
> ![Antes da correção: NFS exportado sem restrição adequada](docs/img/3-17-nfs-export-aberto-antes.png)

## 5. Detecção
Logs do serviço, firewall, mounts e alterações de arquivo; registre UID/GID e timestamps.

## 6. Correção aplicada
Restringa exports a IP/sub-rede exata, opções seguras e mínimo necessário; desative NFS se não usado; segmentar.

## 7. Revalidação
Valide cliente permitido e negado, permissões e ausência de acesso ao resto da rede.

> 📸 **PRINT NECESSÁRIO #3-18:** Mostrar revalidação pós-correção de NFS exportado sem restrição adequada, serviço/controle revisado e resultado real, sem dados sensíveis.
> Salvar como: `docs/img/3-18-nfs-export-aberto-depois.png`
> ![Depois da correção: NFS exportado sem restrição adequada](docs/img/3-18-nfs-export-aberto-depois.png)

## 8. ATT&CK, CVE e CWE
CWE-732/CWE-284; CVE não presumida; ATT&CK T1021.002 apenas quando uso lateral observado.

Controles relacionados: CIS Controls v8 (inventário, gestão de vulnerabilidades, logs, resposta); NIST CSF 2.0 (Identify/Protect/Detect/Respond); ISO/IEC 27001:2022 Anexo A conforme aplicabilidade. Confirmar referências oficiais antes de publicar avaliação de conformidade.
