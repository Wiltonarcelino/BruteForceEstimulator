# BruteForceEstimulator

![JavaScript](https://img.shields.io/badge/JavaScript-ES6+-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-Concluído-brightgreen?style=for-the-badge)

O **BruteForceEstimulator** é um analisador de entropia efetiva e simulador de quebra de senhas desenvolvido inteiramente com HTML, CSS e JavaScript puro (Zero-Dependencies). Projetado para estudantes e profissionais de segurança da informação, ele avalia a resistência real de credenciais contra ataques de dicionário, mutações *leetspeak*, regras híbridas e força bruta, operando 100% localmente na memória do navegador.

## Demonstração do Projeto

**Acesso online (GitHub Pages):** [https://wiltonarcelino.github.io/BruteForceEstimulator/](https://wiltonarcelino.github.io/BruteForceEstimulator/)

<p align="center">
  <img src="assets/demo.png" alt="Demonstração BruteForceEstimulator" width="400">
</p>

## Arquitetura e Funcionalidades

* **Processamento Client-Side (Zero-Exposure):** Toda a análise e simulação ocorrem localmente na RAM do navegador; nenhuma senha digitada é transmitida pela rede.
* **Indexação Assíncrona de Wordlists Reais:** Carrega e indexa dezenas de milhares de termos em estrutura `Map` (`O(1)` de busca) combinando listas de vazamentos reais (*SecLists Top 100k*) e dicionários em português (PT-BR), com normalização Unicode (`NFD`) para detecção de caracteres acentuados.
* **Pipeline de Ataque em Estágios:**
  1. **Dicionário Direto:** Identifica correspondências exatas e calcula o custo real baseado na posição (`#rank`) da senha na wordlist.
  2. **Regras Leetspeak:** Detecta substituições comuns de caracteres (`@`, `4`, `3`, `1`, `!`, `0`, `$`, `7`).
  3. **Ataque Híbrido (Wordlist + Máscara):** Identifica termos de dicionário combinados com sufixos numéricos, símbolos ou anos recentes (`[Palavra] + [Símbolo] + [Ano]`).
  4. **Força Bruta Pura:** Aplica o espaço completo de caracteres ($E = L \times \log_2(R)$) quando nenhum padrão previsível é identificado.
* **Cenários por Algoritmo de Hash:** Estima o tempo médio de quebra em 5 perfis distintos:
  * **Ataque Online (API / Login Web):** `1.000 tentativas/s`
  * **MD5 / NTLM (Cluster GPU Offline):** `~100 bilhões hashes/s`
  * **SHA-256 (Cluster GPU Offline):** `~10 bilhões hashes/s`
  * **bcrypt (Custo 10–12):** `~100 mil hashes/s`
  * **Argon2id (Padrão OWASP):** `~10 mil hashes/s`
* **Diretrizes NIST SP 800-63B:** Emite alertas sobre comprimento mínimo recomendado, padrões de teclado e repetições consecutivas.

---

## Arquitetura do Projeto

BruteForceEstimulator

* ├── assets --- capturas de tela utilizadas na documentação
* ├── index.html --- estrutura semântica da interface e painéis de métricas
* ├── style.css --- estilização minimalista dark mode e classes de estado
* ├── script.js --- motor de wordlists, normalização Unicode e simulação de ataque
* ├── LICENSE --- termos da licença MIT
* └── README.md --- documentação técnica do projeto

---

## Execução Local

1. Clone o repositório:
   ```bash
   git clone [https://github.com/Wiltonarcelino/BruteForceEstimulator.git](https://github.com/Wiltonarcelino/BruteForceEstimulator.git)

---

## Licença

Este projeto está licenciado sob a [Licença MIT](https://github.com/Wiltonarcelino/BruteForceEstimulator?tab=MIT-1-ov-file).