# Mitigações Metasploitable 2

| Serviço/risco | Medida | Verificação | Reversão/limite |
|---|---|---|---|
| FTP/IRC/distcc e daemon legado | Desabilitar serviço sem necessidade; para alvo vulnerável permanente, reconstruir imagem atualizada | Listener ausente na interface não autorizada; log de serviço | Restore snapshot em VM isolada; nunca reabilitar em rede corporativa |
| Samba/SMB | Remover opção vulnerável, atualizar, restringir ACL e redes | Configuração efetiva + teste de alcance permitido/negado | Restaurar config backup apenas em rede isolada |
| Tomcat Manager | Desativar ou restringir; credencial descartável e privilégio mínimo | Acesso administrativo limitado e logs | Console/snapshot |
| PostgreSQL/MySQL | Atualizar, reduzir grants, bind privado, segredo de treino | Grants, logs e firewall | Snapshot; não restaurar senha fraca |
| NFS/RMI | Desativar ou restringir IP/interface e ACL | Verificar exports/listeners | Reverter apenas regra documentada |
| DVWA/Mutillidae | Remover após laboratório; dados fictícios | App indisponível fora do lab | Recriar imagem de treino, nunca publicar |

Versões/caminhos dependem da imagem; confirme no sistema. Sem suporte, isolamento/retirada é controle preferível.
