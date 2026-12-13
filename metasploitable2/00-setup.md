# Metasploitable 2 — preparação segura

Obtenha pacote de laboratório por canal autorizado e valide integridade conforme fonte oficial. Não conecte à bridge nem à Internet: sistema legado é deliberadamente vulnerável. Crie VMnet interna isolada, estação de teste própria, snapshot e firewall deny by default. Registre hash, nome da VM, IP, janela e responsável.

Antes de prática: valide tabela de rotas, desative adaptadores externos, confirme que apenas ATTACK e DMZ do lab se comunicam e prepare console de rollback. Mantenha serviços de treino desligados quando não usados. Se correção in-place não for possível, descarte e recrie snapshot original.

> 📸 **PRINT NECESSÁRIO #3-1:** Mostrar VM Metasploitable 2 e estação de teste em rede interna/host-only, sem bridge, IP público ou credenciais.
> Salvar como: `docs/img/3-1-setup-ms2-isolado.png`
> ![Setup MS2 isolado](docs/img/3-1-setup-ms2-isolado.png)
