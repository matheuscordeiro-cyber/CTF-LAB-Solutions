# Web e escalonamento local — perspectiva defensiva

## SQL injection (DVWA/Mutillidae)
CWE-89. Use somente instância de treino e banco sem dados pessoais. Detecte erros de consulta, entradas anômalas e acesso incomum; corrija com prepared statements, usuário de banco com mínimo privilégio e testes de regressão. Não inclua payloads/strings de exploração neste portfólio.

## XSS
CWE-79. Controle por encoding contextual na saída, sanitização apropriada e CSP como camada adicional. Não teste contra pessoas, cookies reais ou sites externos; use navegador descartável e fixture.

## Upload inseguro
CWE-434. Não carregar arquivos executáveis/malware. Use allowlist, inspeção de conteúdo, nomes aleatórios, limite de tamanho, armazenamento fora do webroot, sem permissão de execução e logs. Revalide com arquivo inofensivo.

## Escalonamento de privilégio Linux
Revise sudoers, permissões, capabilities, serviços, cron e pacotes; não execute binários SUID ou comandos de escalonamento. Corrija princípio do menor privilégio, propriedade e patch; colete auth/auditd/syslog. Para cada condição, valide o identificador de CVE no NVD.

## Escalonamento de privilégio Windows
Revise serviços, ACLs, privilégios de token, atualizações, grupos e políticas. Não obtenha SYSTEM nem extraia credenciais. Corrija ACL/conta de serviço, baseline Microsoft/CIS e patch; correlacione Security/System/Sysmon. CVEs dependem exatamente do build: verificar NVD.

ATT&CK (p.ex. T1068/T1548) só deve ser atribuído se comportamento for observado. CIS Controls v8, NIST CSF 2.0 e ISO Anexo A são referências, não atestado.
