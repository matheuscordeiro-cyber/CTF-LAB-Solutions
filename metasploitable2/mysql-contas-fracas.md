# MySQL com conta anônima/fraca ou rede ampla

## 1. Contexto e serviço afetado
Contas sem senha ou privilégios excessivos em imagem de treino. CVE não é presumida.

## 2. Enumeração
Revise users/host/privileges e bind address via console autorizado, sem brute force.

## 3. Validação de vulnerabilidade em laboratório
Exercício de configuração em VM própria; sem exportar tabelas, senha cracking ou payload.

## 4. Evidência
Sem evidência até execução pelo proprietário. Use os marcadores seguintes e registre horário, versão e snapshot. Não fabrique alerta/saída.

> 📸 **PRINT NECESSÁRIO #3-15:** Mostrar evidência real de enumeração/contexto do serviço MySQL com conta anônima/fraca ou rede ampla, alvo privado e janela autorizada, antes da correção.
> Salvar como: `docs/img/3-15-mysql-contas-fracas-antes.png`
> ![Antes da correção: MySQL com conta anônima/fraca ou rede ampla](docs/img/3-15-mysql-contas-fracas-antes.png)

## 5. Detecção
Correlacione log de autenticação, general/audit log conforme configurado e firewall; proteja dados.

## 6. Correção aplicada
Atualize servidor; remova contas anônimas e amostras, restringa bind/firewall, use contas nominativas e menor privilégio.

## 7. Revalidação
Verifique grants, origem permitida e tentativa de conexão controlada com conta inválida descartável.

> 📸 **PRINT NECESSÁRIO #3-16:** Mostrar revalidação pós-correção de MySQL com conta anônima/fraca ou rede ampla, serviço/controle revisado e resultado real, sem dados sensíveis.
> Salvar como: `docs/img/3-16-mysql-contas-fracas-depois.png`
> ![Depois da correção: MySQL com conta anônima/fraca ou rede ampla](docs/img/3-16-mysql-contas-fracas-depois.png)

## 8. ATT&CK, CVE e CWE
CWE-284/CWE-521; CVE: verificar NVD se houver versão afetada; ATT&CK T1078 só com prova.

Controles relacionados: CIS Controls v8 (inventário, gestão de vulnerabilidades, logs, resposta); NIST CSF 2.0 (Identify/Protect/Detect/Respond); ISO/IEC 27001:2022 Anexo A conforme aplicabilidade. Confirmar referências oficiais antes de publicar avaliação de conformidade.
