// 1. Mapeando os elementos do HTML pelo ID
const passwordInput = document.getElementById('password-input');
const toggleBtn = document.getElementById('toggle-visibility');
const strengthBar = document.getElementById('strength-bar');
const strengthLabel = document.getElementById('strength-label');
const entropyValue = document.getElementById('entropy-value');
const combinationsValue = document.getElementById('combinations-value');
const onlineTime = document.getElementById('online-time');
const offlineTime = document.getElementById('offline-time');
const warningsList = document.getElementById('warnings-list');

// 2. Botão de Mostrar / Ocultar senha
toggleBtn.addEventListener('click', () => {
    const isPassword = passwordInput.type === 'password';
    passwordInput.type = isPassword ? 'text' : 'password';
    toggleBtn.textContent = isPassword ? 'Ocultar' : 'Mostrar';
}); // 3. Calcula o tamanho do universo de caracteres (R) e a entropia em bits
function calculateEntropy(password) {
    if (!password) return { entropy: 0, combinations: 0, poolSize: 0 };

    let poolSize = 0;

    // Verifica cada conjunto de caracteres via Regex
    if (/[a-z]/.test(password)) poolSize += 26; // Minúsculas
    if (/[A-Z]/.test(password)) poolSize += 26; // Maiúsculas
    if (/[0-9]/.test(password)) poolSize += 10; // Números
    if (/[^a-zA-Z0-9]/.test(password)) poolSize += 32; // Símbolos e espaços

    // E = L * log2(R)
    const entropy = password.length * Math.log2(poolSize);

    // Total de combinações possíveis = R^L
    const combinations = Math.pow(poolSize, password.length);

    return { entropy, combinations, poolSize };
}

// 4. Formata números gigantescos de combinações para leitura humana
function formatCombinations(num) {
    if (num === 0) return '0';
    if (num < 1e6) return num.toLocaleString('pt-BR');
    // Para valores muito altos, usa notação científica legível (ex: 4.52 × 10^18)
    const exp = Math.floor(Math.log10(num));
    const mantissa = (num / Math.pow(10, exp)).toFixed(2);
    return `${mantissa} × 10^${exp}`;
} // 5. Converte segundos em uma unidade de tempo legível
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
        strengthLabel.textContent = 'Aguardando entrada...';
        entropyValue.textContent = '0 bits';
        combinationsValue.textContent = '0';
        onlineTime.textContent = '-';
        offlineTime.textContent = '-';
        warningsList.innerHTML = '';
        return;
    }

    const { entropy, combinations } = calculateEntropy(password);

    // Exibe entropia e combinações
    entropyValue.textContent = `${entropy.toFixed(1)} bits`;
    combinationsValue.textContent = formatCombinations(combinations);

    // Calcula tempo médio de quebra (metade do espaço de busca: combinations / 2)
    const halfSpace = combinations / 2;
    const ONLINE_RATE = 1000; // 1.000 tentativas/s (ataque web sem bloqueio)
    const OFFLINE_GPU_RATE = 1e11; // 100 bilhões tentativas/s (hash rápido vazado em GPU)

    onlineTime.textContent = formatTime(halfSpace / ONLINE_RATE);
    offlineTime.textContent = formatTime(halfSpace / OFFLINE_GPU_RATE);

    // Atualiza barra visual e classificação
    let width = Math.min((entropy / 100) * 100, 100);
    let color = '#f85149'; // Vermelho
    let label = 'Muito fraca';

    if (entropy >= 80) {
        color = '#2ea043'; // Verde
        label = 'Muito forte';
    } else if (entropy >= 60) {
        color = '#58a6ff'; // Azul
        label = 'Forte';
    } else if (entropy >= 40) {
        color = '#d29922'; // Amarelo
        label = 'Razoável';
    }

    strengthBar.style.width = `${width}%`;
    strengthBar.style.backgroundColor = color;
    strengthLabel.textContent = `Classificação: ${label}`;

    // Renderiza alertas de padrões fracos
    const warnings = checkWeakPatterns(password);
    warningsList.innerHTML = warnings.map(w => `<li>⚠ ${w}</li>`).join('');
});