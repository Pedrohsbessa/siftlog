# siftlog — Diretrizes do Repositório (AI-Driven Development + Rust)

Este repositório é um projeto de engenharia em **Rust** voltado para **FinOps de Observabilidade** (análise, redução semântica e proteção contra spikes de custos de logs) construído com **Desenvolvimento Orientado a IA** e **TDD estrito**.

## 1. Arquitetura Hexagonal (Regra de Dependência)

A separação de camadas é imposta pelo compilador via Cargo Workspace:

- `crates/core` (`siftlog-core`): **Domínio puro.**
  - ZERO I/O, ZERO `tokio`, ZERO HTTP, ZERO `serde_json`.
  - Contém entidades, algoritmos (Tokenizer, Drain, FinOps Analyzer, Pricing, Policy) e traits de porta (`ports`).
  - Todas as funções são 100% determinísticas e testáveis em memória (< 10 ms).
- `crates/adapters` (`siftlog-adapters`): **Infraestrutura e adaptadores.**
  - Implementa leitura/escrita (NDJSON streaming, gerador sintético, HTTP/OTLP, Parquet/S3, webhooks).
  - Converte DTOs externos para tipos de domínio do `siftlog-core`.
- `crates/cli` (`siftlog-cli`): **Composition Root e UX.**
  - Parsing de argumentos (`clap`), composição de adaptadores + domínio e formatação de relatórios.
  - Zero regra de negócio no CLI.

## 2. Disciplina de Engenharia

1. **Spec antes do código:** Toda mudança estrutural deve estar alinhada com `docs/architecture.md`.
2. **TDD estrito (Red -> Green -> Refactor):**
   - Escreva primeiro os testes do contrato público e execute `cargo test` confirmando a falha.
   - Implemente o mínimo limpo para passar.
   - Refatore preservando todos os testes no verde.
3. **Qualidade e Idiomaticidade Rust:**
   - Proibido `unwrap()` e `expect()` em código de produção (permitido apenas em `#[cfg(test)]`).
   - Erros de biblioteca com `thiserror`; composição de erros no binário com `anyhow`.
   - Prefira borrowing (`&str`, slices, `Cow<'_, str>`) em hot paths para evitar alocações desnecessárias.
   - Mantenha arquivos focados e coesos (ideal <= 300 linhas).
4. **Invariantes de Segurança e Resiliência:**
   - Estruturas em memória devem ter **limite explícito** (`max_clusters`, `max_children`, `max_line_bytes`) para evitar OOM/DoS com logs de alta cardinalidade ou payloads malformados.
   - Linhas malformadas nunca devem derrubar o stream: contabilize-as e siga processando.
5. **Verificação Obrigatória antes de Commits:**
   - `cargo fmt --all -- --check`
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo test --workspace`
6. **Commits:** Seguir **Conventional Commits 1.0.0** (`feat(core): ...`, `test(adapters): ...`, `docs: ...`).
