// 1. Mapeando os elementos do HTML pelo ID
const passwordInput = document.getElementById('password-input');
const toggleBtn = document.getElementById('toggle-visibility');
const strengthBar = document.getElementById('strength-bar');
const strengthLabel = document.getElementById('strength-label');
const entropyValue = document.getElementById('entropy-value');
const rawEntropyValue = document.getElementById('raw-entropy-value');
const combinationsValue = document.getElementById('combinations-value');
const warningsList = document.getElementById('warnings-list');

const attackRates = {
    online: { element: document.getElementById('time-online'), rate: 1e3 }, // 1.000/s
    md5: { element: document.getElementById('time-md5'), rate: 1e11 }, // 100 bilhões/s
    sha256: { element: document.getElementById('time-sha256'), rate: 1e10 }, // 10 bilhões/s
    bcrypt: { element: document.getElementById('time-bcrypt'), rate: 1e5 }, // 100 mil/s
    argon2: { element: document.getElementById('time-argon2'), rate: 1e4 } // 10 mil/s
};

// 2. Botão de Mostrar / Ocultar senha
toggleBtn.addEventListener('click', () => {
    const isPassword = passwordInput.type === 'password';
    passwordInput.type = isPassword ? 'text' : 'password';
    toggleBtn.textContent = isPassword ? 'Ocultar' : 'Mostrar';
});

// 3. Analisa entropia bruta, penaliza padrões previsíveis e calcula entropia efetiva
function analyzePassword(password) {
    if (!password) {
        return { rawEntropy: 0, effectiveEntropy: 0, effectiveCombinations: 0, warnings: [] };
    }

    // Cálculo da Entropia Bruta (teórica)
    let poolSize = 0;
    if (/[a-z]/.test(password)) poolSize += 26;
    if (/[A-Z]/.test(password)) poolSize += 26;
    if (/[0-9]/.test(password)) poolSize += 10;
    if (/[^a-zA-Z0-9]/.test(password)) poolSize += 32;

    const rawEntropy = password.length * Math.log2(poolSize);
    const warnings = [];

    const dictionary = [
        '123456', '12345678', 'qwerty', 'password', 'admin', 'senha', 'brasil',
        'amor', 'mudar', 'acesso', 'familia', 'deus', 'jesus', 'futebol',
        'recife', 'pernambuco', 'felipe', 'lucas', 'gabriel', 'maria', 'joao',
        'master', 'welcome', 'dragon', 'shadow', 'killer', 'super', 'teste'
    ];

    // Normaliza leetspeak para buscar palavras disfarçadas
    const toLeetNormalized = (str) => str
        .toLowerCase()
        .replace(/@/g, 'a')
        .replace(/4/g, 'a')
        .replace(/3/g, 'e')
        .replace(/[1!]/g, 'i')
        .replace(/0/g, 'o')
        .replace(/\$/g, 's')
        .replace(/7/g, 't');

    let residual = password; // Mantém a string original para não confundir '@' isolado com letra 'a'
    let estimatedEntropy = 0;
    const hasCapitalization = /[A-Z]/.test(password);

    // 1. Extrai palavras de dicionário (testando tanto normal quanto com leetspeak)
    dictionary.forEach(word => {
        const normResidual = toLeetNormalized(residual);
        const idx = normResidual.indexOf(word);

        if (idx !== -1) {
            const matchedSlice = residual.slice(idx, idx + word.length);
            const usedLeet = matchedSlice.toLowerCase() !== word;

            let wordBits = 16; // Top 65k palavras de dicionário
            if (hasCapitalization) wordBits += 1.5;
            if (usedLeet) wordBits += 2.5;

            estimatedEntropy += wordBits;
            // Remove exatamente a fatia original correspondente à palavra encontrada
            residual = residual.slice(0, idx) + residual.slice(idx + word.length);
            warnings.push(`Palavra comum "${matchedSlice}" detectada (~${Math.round(wordBits)} bits em wordlist).`);
        }
    });

    // 2. Extrai anos ou datas (1900-2099)
    const yearMatches = residual.match(/(19\d{2}|20\d{2})/g);
    if (yearMatches) {
        yearMatches.forEach(yr => {
            estimatedEntropy += 7.5;
            residual = residual.replace(yr, '');
            warnings.push(`Ano "${yr}" identificado (máscara previsível de ~7.5 bits).`);
        });
    }

    // 3. Extrai sequências numéricas ou de teclado
    const seqRegex = /(123456789|12345678|1234567|123456|12345|1234|123|2345|3456|4567|5678|6789|7890|qwerty|asdf|zxcv|abcd|abc)/gi;
    const seqMatches = residual.match(seqRegex);
    if (seqMatches) {
        seqMatches.forEach(seq => {
            estimatedEntropy += 5;
            residual = residual.replace(seq, '');
            warnings.push(`Sequência previsível "${seq}" reduz drasticamente o espaço de busca.`);
        });
    }

    // 4. Extrai repetições consecutivas (ex: "aaa", "111")
    const repeatMatches = residual.match(/(.)\1{2,}/g);
    if (repeatMatches) {
        repeatMatches.forEach(rep => {
            estimatedEntropy += 4;
            residual = residual.replace(rep, '');
            warnings.push(`Repetição "${rep}" oferece baixíssima entropia.`);
        });
    }

    // 5. Avalia os caracteres restantes (resíduo)
    if (residual.length > 0) {
        if (/^[^a-zA-Z0-9]{1,2}$/.test(residual)) {
            estimatedEntropy += residual.length * 3.5;
            warnings.push(`Símbolo "${residual}" usado como separador previsível (~3.5 bits).`);
        } else {
            estimatedEntropy += residual.length * Math.log2(Math.max(poolSize, 26));
        }
    }

    let effectiveEntropy = Math.min(rawEntropy, estimatedEntropy);
    effectiveEntropy = Math.max(effectiveEntropy, password.length > 0 ? 1 : 0);

    if (password.length < 8) {
        warnings.push('Abaixo do mínimo recomendado de 8 caracteres (NIST SP 800-63B).');
    }

    const effectiveCombinations = Math.pow(2, effectiveEntropy);

    return { rawEntropy, effectiveEntropy, effectiveCombinations, warnings };
}

// 4. Formata números gigantescos de combinações para leitura humana
function formatCombinations(num) {
    if (num === 0) return '0';
    if (num < 1e6) return Math.round(num).toLocaleString('pt-BR');
    const exp = Math.floor(Math.log10(num));
    const mantissa = (num / Math.pow(10, exp)).toFixed(2);
    return `${mantissa} × 10^${exp}`;
}

// 5. Converte segundos em uma unidade de tempo legível
function formatTime(seconds) {
    if (seconds < 1) return 'Instantâneo';
    if (seconds < 60) return `${Math.round(seconds)} segundos`;

    const minutes = seconds / 60;
    if (minutes < 60) return `${Math.round(minutes)} minutos`;

    const hours = minutes / 60;
    if (hours < 24) return `${Math.round(hours)} horas`;

    const days = hours / 24;
    if (days < 365) return `${Math.round(days)} dias`;

    const years = days / 365.25;
    if (years < 1000) return `${Math.round(years)} anos`;
    if (years < 1e6) return `${(years / 1000).toFixed(1)} mil anos`;
    if (years < 1e9) return `${(years / 1e6).toFixed(1)} milhões de anos`;
    if (years < 1e12) return `${(years / 1e9).toFixed(1)} bilhões de anos`;

    return 'Mais que a idade do universo';
}

// 6. Atualiza toda a interface a cada tecla digitada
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

    const { rawEntropy, effectiveEntropy, effectiveCombinations, warnings } = analyzePassword(password);

    entropyValue.textContent = `${effectiveEntropy.toFixed(1)} bits`;
    rawEntropyValue.textContent = `${rawEntropy.toFixed(1)} bits`;
    combinationsValue.textContent = formatCombinations(effectiveCombinations);

    // Calcula e preenche o tempo médio baseado na ENTROPIA EFETIVA
    const halfSpace = effectiveCombinations / 2;
    Object.values(attackRates).forEach(({ element, rate }) => {
        const seconds = halfSpace / rate;
        element.textContent = formatTime(seconds);

        let textState = 'text-medium';
        if (seconds < 86400) {
            textState = 'text-weak';
        } else if (seconds > 86400 * 365.25 * 100) {
            textState = 'text-very-strong';
        }
        element.className = `scenario-time ${textState}`;
    });

    // Atualiza barra visual e classificação pela entropia efetiva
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

    // Renderiza alertas de penalização
    warningsList.innerHTML = warnings.map(w => `<li>⚠ ${w}</li>`).join('');
});