// 1. Mapeando os elementos do HTML pelo ID
const passwordInput = document.getElementById('password-input');
const toggleBtn = document.getElementById('toggle-visibility');
const strengthBar = document.getElementById('strength-bar');
const strengthLabel = document.getElementById('strength-label');
const entropyValue = document.getElementById('entropy-value');
const rawEntropyValue = document.getElementById('raw-entropy-value');
const combinationsValue = document.getElementById('combinations-value');
const warningsList = document.getElementById('warnings-list');
const wordlistStatus = document.getElementById('wordlist-status');

const attackRates = {
    online: { element: document.getElementById('time-online'), rate: 1e3 }, // 1.000/s
    md5: { element: document.getElementById('time-md5'), rate: 1e11 }, // 100 bilhões/s
    sha256: { element: document.getElementById('time-sha256'), rate: 1e10 }, // 10 bilhões/s
    bcrypt: { element: document.getElementById('time-bcrypt'), rate: 1e5 }, // 100 mil/s
    argon2: { element: document.getElementById('time-argon2'), rate: 1e4 } // 10 mil/s
};

// 2. Motor de Wordlists Reais (armazena Termo -> Posição exata na lista de ataque)
const attackDictionary = new Map();

function normalizeText(str) {
    return str
        .toLowerCase()
        .normalize('NFD')
        .replace(/[\u0300-\u036f]/g, '');
}

async function initRealWordlists() {
    // Seed imediato com top senhas brasileiras antes mesmo do download terminar
    const instantSeed = [
        '123456', '123456789', '12345678', 'senha', 'brasil', '12345', '1234567',
        '1234567890', 'qwerty', 'abc123', 'admin', 'amor', 'flamengo', 'corinthians',
        'palmeiras', 'sport', 'dragao', 'estrela', 'selvagem', 'familia', 'deus', 'jesus'
    ];
    instantSeed.forEach((word, i) => attackDictionary.set(word, i + 1));

    const sources = [{
            name: 'SecLists Top 100k Vazamentos',
            url: 'https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/xato-net-10-million-passwords-100000.txt'
        },
        {
            name: 'Dicionário PT-BR (IME-USP)',
            url: 'https://www.ime.usp.br/~pf/dicios/br-utf8.txt'
        },
        {
            name: 'Wordlist PT-BR (PythonBrasil)',
            url: 'https://raw.githubusercontent.com/pythonbrasil/wiki/master/files/palavras.txt'
        }
    ];

    let loadedSources = 0;

    for (const src of sources) {
        try {
            const res = await fetch(src.url);
            if (!res.ok) continue;

            const text = await res.text();
            const lines = text.split(/\r?\n/);

            for (const line of lines) {
                const raw = line.trim().toLowerCase();
                const norm = normalizeText(raw);

                if (raw.length >= 3 && raw.length <= 24) {
                    if (!attackDictionary.has(raw)) {
                        attackDictionary.set(raw, attackDictionary.size + 1);
                    }
                    if (!attackDictionary.has(norm)) {
                        attackDictionary.set(norm, attackDictionary.size + 1);
                    }
                }
            }
            loadedSources++;
        } catch (e) {
            console.warn(`Fonte indisponível (${src.name}):`, e);
        }
    }

    if (wordlistStatus) {
        if (loadedSources > 0) {
            wordlistStatus.textContent = `Base de ataque ativa: ${attackDictionary.size.toLocaleString('pt-BR')} termos reais carregados (SecLists + PT-BR)`;
            wordlistStatus.classList.add('loaded');
        } else {
            wordlistStatus.textContent = `Modo offline: usando base local reduzida (${attackDictionary.size} termos)`;
        }
    }

    if (passwordInput.value) {
        passwordInput.dispatchEvent(new Event('input'));
    }
}

initRealWordlists();

// 3. Botão de Mostrar / Ocultar senha
toggleBtn.addEventListener('click', () => {
    const isPassword = passwordInput.type === 'password';
    passwordInput.type = isPassword ? 'text' : 'password';
    toggleBtn.textContent = isPassword ? 'Ocultar' : 'Mostrar';
});

// 4. Simulador de Ataque (Estágio 1: Dicionário Direto -> Estágio 2: Regras Hashcat -> Estágio 3: Força Bruta)
function simulateAttack(password) {
    if (!password) {
        return { rawEntropy: 0, effectiveEntropy: 0, effectiveCombinations: 0, attemptsNeeded: 0, warnings: [] };
    }

    // Cálculo da Entropia Bruta (força bruta pura sem dicionário)
    let poolSize = 0;
    if (/[a-z]/.test(password)) poolSize += 26;
    if (/[A-Z]/.test(password)) poolSize += 26;
    if (/[0-9]/.test(password)) poolSize += 10;
    if (/[^a-zA-Z0-9]/.test(password)) poolSize += 32;

    const rawEntropy = password.length * Math.log2(poolSize);
    const bruteForceSpace = Math.pow(2, rawEntropy);
    const warnings = [];

    const decodeLeet = (str) => str
        .replace(/@/g, 'a')
        .replace(/4/g, 'a')
        .replace(/3/g, 'e')
        .replace(/[1!]/g, 'i')
        .replace(/0/g, 'o')
        .replace(/\$/g, 's')
        .replace(/7/g, 't');

    const lower = password.toLowerCase();
    const ascii = normalizeText(password);
    const fullLeetDecoded = decodeLeet(ascii);

    let attemptsNeeded = bruteForceSpace / 2;
    let attackMethod = 'Força Bruta Pura (nenhuma correspondência na wordlist)';

    // ESTÁGIO 1: Ataque de Dicionário Direto (senha inteira está na wordlist)
    const directRank = attackDictionary.get(lower) || attackDictionary.get(ascii);
    if (directRank) {
        const caseMultiplier = password !== lower ? 2 : 1;
        attemptsNeeded = directRank * caseMultiplier;
        attackMethod = `Ataque de Dicionário Direto — encontrada na posição #${directRank.toLocaleString('pt-BR')} da wordlist`;
        warnings.push(`Quebra comprovada: "${password}" está na posição #${directRank.toLocaleString('pt-BR')} das listas reais carregadas.`);
    }
    // ESTÁGIO 2: Leetspeak puro na palavra inteira (ex: "dr@g4o", "s3nh@")
    else if (attackDictionary.has(fullLeetDecoded)) {
        const rank = attackDictionary.get(fullLeetDecoded);
        attemptsNeeded = rank * 15;
        attackMethod = `Ataque com Regras Leetspeak — base "${fullLeetDecoded}" na posição #${rank.toLocaleString('pt-BR')}`;
        warnings.push(`Substituição previsível (leetspeak) da palavra "${fullLeetDecoded}" (rank #${rank.toLocaleString('pt-BR')}).`);
    }
    // ESTÁGIO 3: Ataque Híbrido (Palavra do dicionário + números/símbolos no início ou fim)
    else {
        // Extrai blocos de letras puros (ex: "Brasil123" -> "brasil") E blocos com leet interno (ex: "Br@s1l123" -> "br@s1l")
        const pureAlphaTokens = ascii.match(/[a-z]{4,}/g) || [];
        const mixedLeetTokens = (ascii.match(/[a-z@431!0\$7]{4,}/g) || []).map(t => decodeLeet(t));
        const candidateTokens = [...new Set([...pureAlphaTokens, ...mixedLeetTokens])];

        let bestHybridAttempts = Infinity;
        let matchedWord = '';
        let matchedRank = 0;

        for (const token of candidateTokens) {
            if (attackDictionary.has(token)) {
                const rank = attackDictionary.get(token);
                // Remove o trecho correspondente à palavra para analisar apenas o prefixo/sufixo restante
                const tokenRegex = new RegExp(token.split('').map(c => `[${c}@431!0\\$7]`).join(''));
                const remainder = ascii.replace(tokenRegex, '');

                let maskMultiplier = Math.pow(36, remainder.length);
                if (/^[@!#$_\.-]?(1|12|123|1234|12345|123456|202\d|201\d|200\d|199\d)[@!#$_\.-]?$/.test(remainder)) {
                    // Sufixos triviais crescem proporcionalmente ao tamanho (1 -> 10, 12 -> 20, 123 -> 30)
                    maskMultiplier = remainder.length * 10;
                } else if (/^[0-9]{1,4}[!@#$]?$/.test(remainder)) {
                    // [Palavra] + [1 a 4 dígitos genéricos]
                    maskMultiplier = Math.pow(10, remainder.replace(/\D/g, '').length) * 2;
                } else if (/^[^a-z0-9]{1,2}[0-9]{1,4}$/.test(remainder)) {
                    // [Palavra] + [Símbolo] + [Dígitos]
                    maskMultiplier = Math.pow(10, remainder.replace(/\D/g, '').length) * 10;
                }

                const total = rank * maskMultiplier;
                if (total < bestHybridAttempts) {
                    bestHybridAttempts = total;
                    matchedWord = token;
                    matchedRank = rank;
                }
            }
        }

        if (bestHybridAttempts < attemptsNeeded) {
            attemptsNeeded = bestHybridAttempts;
            attackMethod = `Ataque Híbrido (Wordlist + Máscara) — termo "${matchedWord}" (#${matchedRank.toLocaleString('pt-BR')})`;
            warnings.push(`Ataque híbrido: termo "${matchedWord}" (posição #${matchedRank.toLocaleString('pt-BR')}) combinado com sufixo previsível.`);
        }
    }

    // Sequências e repetições triviais no meio da senha
    if (/(.)\1{2,}/.test(password)) {
        attemptsNeeded = Math.min(attemptsNeeded, 5000);
        warnings.push('Repetição consecutiva de caracteres detectada.');
    }
    if (/1234|2345|3456|4567|5678|6789|qwerty|asdf|zxcv/i.test(password)) {
        attemptsNeeded = Math.min(attemptsNeeded, 10000);
        warnings.push('Sequência numérica ou de teclado detectada.');
    }

    if (password.length < 8) {
        warnings.push('Abaixo do mínimo recomendado de 8 caracteres (NIST SP 800-63B).');
    }

    const effectiveCombinations = Math.max(attemptsNeeded * 2, 2);
    const effectiveEntropy = Math.min(rawEntropy, Math.log2(effectiveCombinations));

    warnings.unshift(`Método vencedor do ataque: ${attackMethod}.`);

    return {
        rawEntropy,
        effectiveEntropy,
        effectiveCombinations,
        attemptsNeeded,
        warnings: [...new Set(warnings)]
    };
}

// 5. Formata números grandes para leitura humana
function formatCombinations(num) {
    if (num === 0) return '0';
    if (num < 1e6) return Math.round(num).toLocaleString('pt-BR');
    const exp = Math.floor(Math.log10(num));
    const mantissa = (num / Math.pow(10, exp)).toFixed(2);
    return `${mantissa} × 10^${exp}`;
}

// 6. Converte segundos em uma unidade de tempo legível com concordância em português
function formatTime(seconds) {
    const pluralize = (value, singular, plural) => {
        const rounded = Math.round(value);
        return `${rounded} ${rounded === 1 ? singular : plural}`;
    };

    if (seconds < 1) return 'Instantâneo';
    if (seconds < 60) return pluralize(seconds, 'segundo', 'segundos');

    const minutes = seconds / 60;
    if (minutes < 60) return pluralize(minutes, 'minuto', 'minutos');

    const hours = minutes / 60;
    if (hours < 24) return pluralize(hours, 'hora', 'horas');

    const days = hours / 24;
    if (days < 365) return pluralize(days, 'dia', 'dias');

    const years = days / 365.25;
    if (years < 1000) return pluralize(years, 'ano', 'anos');
    if (years < 1e6) return `${(years / 1000).toFixed(1)} mil anos`;

    if (years < 1e9) {
        const millions = Number((years / 1e6).toFixed(1));
        return `${millions} ${millions === 1 ? 'milhão de anos' : 'milhões de anos'}`;
    }

    if (years < 1e12) {
        const billions = Number((years / 1e9).toFixed(1));
        return `${billions} ${billions === 1 ? 'bilhão de anos' : 'bilhões de anos'}`;
    }

    return 'Mais que a idade do universo';
}

// 7. Atualiza toda a interface em tempo real
passwordInput.addEventListener('input', () => {
    const password = passwordInput.value;

    if (!password) {
        strengthBar.style.width = '0%';
        strengthBar.className = 'strength-bar';
        strengthLabel.textContent = 'Aguardando entrada...';
        entropyValue.textContent = '0 bits';
        rawEntropyValue.textContent = '0 bits';
        combinationsValue.textContent = '0';
        Object.values(attackRates).forEach(item => {
            item.element.textContent = '-';
            item.element.className = 'scenario-time';
        });
        warningsList.innerHTML = '';
        return;
    }

    const { rawEntropy, effectiveEntropy, effectiveCombinations, attemptsNeeded, warnings } = simulateAttack(password);

    entropyValue.textContent = `${effectiveEntropy.toFixed(1)} bits`;
    rawEntropyValue.textContent = `${rawEntropy.toFixed(1)} bits`;
    combinationsValue.textContent = formatCombinations(effectiveCombinations);

    // Calcula o tempo usando o número REAL de tentativas necessárias para quebrar
    Object.values(attackRates).forEach(({ element, rate }) => {
        const seconds = attemptsNeeded / rate;
        element.textContent = formatTime(seconds);

        let textState = 'text-medium';
        if (seconds < 86400) {
            textState = 'text-weak';
        } else if (seconds > 86400 * 365.25 * 100) {
            textState = 'text-very-strong';
        }
        element.className = `scenario-time ${textState}`;
    });

    // Atualiza barra visual e classificação
    const width = Math.min((effectiveEntropy / 100) * 100, 100);
    let stateClass = 'bg-weak';
    let label = 'Muito fraca';

    if (effectiveEntropy >= 80) {
        stateClass = 'bg-very-strong';
        label = 'Muito forte';
    } else if (effectiveEntropy >= 60) {
        stateClass = 'bg-strong';
        label = 'Forte';
    } else if (effectiveEntropy >= 40) {
        stateClass = 'bg-medium';
        label = 'Razoável';
    }

    strengthBar.style.width = `${width}%`;
    strengthBar.className = `strength-bar ${stateClass}`;
    strengthLabel.textContent = `Classificação: ${label}`;

    warningsList.innerHTML = warnings.map(w => `<li>⚠ ${w}</li>`).join('');
});