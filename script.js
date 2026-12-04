// 1. Mapeando os elementos do HTML pelo ID
const passwordInput = document.getElementById('password-input');
const toggleBtn = document.getElementById('toggle-visibility');
const strengthBar = document.getElementById('strength-bar');
const strengthLabel = document.getElementById('strength-label');
const entropyValue = document.getElementById('entropy-value');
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

// 3. Calcula o tamanho do universo de caracteres (R) e a entropia em bits
function calculateEntropy(password) {
    if (!password) return { entropy: 0, combinations: 0, poolSize: 0 };

    let poolSize = 0;

    if (/[a-z]/.test(password)) poolSize += 26; // Minúsculas
    if (/[A-Z]/.test(password)) poolSize += 26; // Maiúsculas
    if (/[0-9]/.test(password)) poolSize += 10; // Números
    if (/[^a-zA-Z0-9]/.test(password)) poolSize += 32; // Símbolos e espaços

    const entropy = password.length * Math.log2(poolSize);
    const combinations = Math.pow(poolSize, password.length);

    return { entropy, combinations, poolSize };
}

// 4. Formata números gigantescos de combinações para leitura humana
function formatCombinations(num) {
    if (num === 0) return '0';
    if (num < 1e6) return num.toLocaleString('pt-BR');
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

// 6. Detecta padrões previsíveis que reduzem a segurança real
function checkWeakPatterns(password) {
    const warnings = [];
    const commonPasswords = ['123456', 'password', '12345678', 'qwerty', 'admin', 'senha123', '123456789'];

    if (commonPasswords.includes(password.toLowerCase())) {
        warnings.push('Senha presente em listas públicas de vazamentos (quebra imediata via dicionário).');
    }
    if (/(.)\1{2,}/.test(password)) {
        warnings.push('Evite repetir o mesmo caractere 3 ou mais vezes seguidas (ex: "aaa", "111").');
    }
    if (/123|234|345|456|567|678|789|abc|bcd|cde|qwe|asd/i.test(password)) {
        warnings.push('Sequências numéricas ou de teclado facilitam ataques baseados em regras.');
    }
    if (password.length > 0 && password.length < 8) {
        warnings.push('Senhas com menos de 8 caracteres são vulneráveis mesmo usando símbolos.');
    }

    return warnings;
}

// 7. Atualiza toda a interface a cada tecla digitada
passwordInput.addEventListener('input', () => {
    const password = passwordInput.value;

    if (!password) {
        strengthBar.style.width = '0%';
        strengthBar.className = 'strength-bar';
        strengthLabel.textContent = 'Aguardando entrada...';
        entropyValue.textContent = '0 bits';
        combinationsValue.textContent = '0';
        Object.values(attackRates).forEach(item => {
            item.element.textContent = '-';
            item.element.className = 'scenario-time';
        });
        warningsList.innerHTML = '';
        return;
    }

    const { entropy, combinations } = calculateEntropy(password);

    entropyValue.textContent = `${entropy.toFixed(1)} bits`;
    combinationsValue.textContent = formatCombinations(combinations);

    // Calcula e preenche o tempo médio para cada cenário de hash
    const halfSpace = combinations / 2;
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

    // Atualiza barra visual e classificação via classes CSS
    const width = Math.min((entropy / 100) * 100, 100);
    let stateClass = 'bg-weak';
    let label = 'Muito fraca';

    if (entropy >= 80) {
        stateClass = 'bg-very-strong';
        label = 'Muito forte';
    } else if (entropy >= 60) {
        stateClass = 'bg-strong';
        label = 'Forte';
    } else if (entropy >= 40) {
        stateClass = 'bg-medium';
        label = 'Razoável';
    }

    strengthBar.style.width = `${width}%`;
    strengthBar.className = `strength-bar ${stateClass}`;
    strengthLabel.textContent = `Classificação: ${label}`;

    // Renderiza alertas de padrões fracos
    const warnings = checkWeakPatterns(password);
    warningsList.innerHTML = warnings.map(w => `<li>⚠ ${w}</li>`).join('');
});