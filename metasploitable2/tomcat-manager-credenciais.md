# Tomcat Manager com credenciais fracas ou padrão

## 1. Contexto e serviço afetado
Console administrativo de servidor Java exposto em ambiente de treino; fraqueza de configuração, não necessariamente CVE.

## 2. Enumeração
Inventarie versão, endpoint e contas de teste; não faça tentativa automatizada de senha.

## 3. Validação de vulnerabilidade em laboratório
Somente avaliação de configuração no lab; não enviar dicionários, força bruta ou WAR/payload.

## 4. Evidência
Sem evidência até execução pelo proprietário. Use os marcadores seguintes e registre horário, versão e snapshot. Não fabrique alerta/saída.

> 📸 **PRINT NECESSÁRIO #3-11:** Mostrar evidência real de enumeração/contexto do serviço Tomcat Manager com credenciais fracas ou padrão, alvo privado e janela autorizada, antes da correção.
> Salvar como: `docs/img/3-11-tomcat-manager-credenciais-antes.png`
> ![Antes da correção: Tomcat Manager com credenciais fracas ou padrão](docs/img/3-11-tomcat-manager-credenciais-antes.png)

## 5. Detecção
Revisar logs de autenticação e administração, deploys, sessões e auditoria de arquivos.

## 6. Correção aplicada
Atualize Tomcat; desative Manager ou limite por ACL/VPN; remova contas padrão, use segredo exclusivo e MFA/SSO quando suportado.

## 7. Revalidação
Confirme restrição de acesso e teste autenticação com conta de laboratório autorizada; revise logs.

> 📸 **PRINT NECESSÁRIO #3-12:** Mostrar revalidação pós-correção de Tomcat Manager com credenciais fracas ou padrão, serviço/controle revisado e resultado real, sem dados sensíveis.
> Salvar como: `docs/img/3-12-tomcat-manager-credenciais-depois.png`
> ![Depois da correção: Tomcat Manager com credenciais fracas ou padrão](docs/img/3-12-tomcat-manager-credenciais-depois.png)

## 8. ATT&CK, CVE e CWE
CWE-521/CWE-798 conforme causa; CVE não aplicável até prova; ATT&CK T1078 se uso válido observado.

Controles relacionados: CIS Controls v8 (inventário, gestão de vulnerabilidades, logs, resposta); NIST CSF 2.0 (Identify/Protect/Detect/Respond); ISO/IEC 27001:2022 Anexo A conforme aplicabilidade. Confirmar referências oficiais antes de publicar avaliação de conformidade.
