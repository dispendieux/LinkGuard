/*
 * LinkGuard, plugin Vencord
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

// Détection de secrets dans un texte. Aucun accès réseau, rien n'est enregistré.

export interface Secret {
    kind: string;
    start: number;
    end: number;
}

interface Pattern {
    kind: string;
    regex: RegExp;
    /** Numéro du groupe qui contient le secret (0 = tout) */
    group?: number;
    check?(value: string): boolean;
}

function luhn(value: string) {
    const digits = value.replace(/\D/g, "");
    let sum = 0;
    [...digits].reverse().forEach((c, i) => {
        let n = Number(c);
        if (i % 2 && (n *= 2) > 9) n -= 9;
        sum += n;
    });
    return sum % 10 === 0 && !/^(\d)\1+$/.test(digits);
}

function iban(value: string) {
    const s = value.replace(/\s/g, "").toUpperCase();
    if (s.length < 15 || s.length > 34) return false;
    let rest = 0;
    for (const c of s.slice(4) + s.slice(0, 4)) {
        for (const d of String(parseInt(c, 36))) rest = (rest * 10 + Number(d)) % 97;
    }
    return rest === 1;
}

/** La première partie d'un token Discord est l'identifiant du compte en base64. */
function discordToken(value: string) {
    try {
        return /^\d{17,20}$/.test(atob(value.split(".")[0].replace(/-/g, "+").replace(/_/g, "/")));
    } catch {
        return false;
    }
}

const hasDigitOrSymbol = (v: string) => /[\d!-/:-@[-`{-~]/.test(v);

const PATTERNS: Pattern[] = [
    { kind: "Clé privée", regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g },
    { kind: "Token Discord", regex: /\b[\w-]{23,30}\.[\w-]{6}\.[\w-]{27,45}\b/g, check: discordToken },
    { kind: "Token Discord", regex: /\bmfa\.[\w-]{80,}/g },
    { kind: "Webhook Discord", regex: /https:\/\/(?:\w+\.)?discord(?:app)?\.com\/api\/(?:v\d+\/)?webhooks\/\d+\/[\w-]{40,}/gi },
    { kind: "Token GitHub", regex: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})/g },
    { kind: "Token GitLab", regex: /\bglpat-[\w-]{20,}/g },
    { kind: "Token npm", regex: /\bnpm_[A-Za-z0-9]{36}\b/g },
    { kind: "Clé AWS", regex: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g },
    { kind: "Clé Google", regex: /\bAIza[\w-]{35}/g },
    { kind: "Token Slack", regex: /\bxox[abeprs]-[\w-]{10,}/g },
    { kind: "Clé Stripe", regex: /\b[sr]k_live_[A-Za-z0-9]{16,}/g },
    { kind: "Clé d'API d'IA", regex: /\bsk-(?:ant-|proj-)?[\w-]{32,}/g },
    { kind: "Token Telegram", regex: /\b\d{8,10}:AA[\w-]{33}(?![\w-])/g },
    { kind: "Jeton JWT", regex: /\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}/g },
    { kind: "Mot de passe dans une adresse", regex: /\b[a-z][a-z0-9+]*:\/\/[^\s:/@]+:([^\s/@]{3,})@/gi, group: 1 },
    { kind: "Clé d'API", regex: /\b(?:api[_-]?key|secret|access[_-]?token|client[_-]?secret)["']?\s*[:=]\s*["']?([\w\-./+]{16,})/gi, group: 1, check: v => /\d/.test(v) && /[a-z]/i.test(v) },
    { kind: "Carte bancaire", regex: /(?<![\d.-])(?:[3-6]\d{3}([ -]?)\d{4}\1\d{4}\1\d{4}|3[47]\d{2}[ -]?\d{6}[ -]?\d{5})(?![\d-])/g, check: luhn },
    { kind: "IBAN", regex: /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b/g, check: iban },
    { kind: "Mot de passe", regex: /(?<![\p{L}\d])(?:mots? de passe|mdp|password|passwd|pwd)["']?\s*(?::|=|est\b|is\b|c'est\b)\s*["'`]?([^\s"'`]{6,})/giu, group: 1, check: hasDigitOrSymbol }
];

const PASSWORD_WORD = /(?<![\p{L}\d])(?:mots? de passe|mdp|password|passwd|pwd)(?![\p{L}\d])/iu;
const PLACEHOLDER = /example|exemple|x{6,}|\*{4,}|•{3,}|your[_-]|ton[_-]|<[^>]+>|\$\{/i;

/** "essaie ça en mdp : ..." : un mot complexe dans un message qui parle de mot de passe. */
function complexWords(text: string): Secret[] {
    if (!PASSWORD_WORD.test(text)) return [];
    const found: Secret[] = [];
    for (const m of text.matchAll(/\S{8,64}/g)) {
        const word = m[0].replace(/^["'`(|]+|["'`)|]+$/g, "");
        if (/^(?:https?:|<[@#:a]|www\.)/i.test(word) || /^[\w.+-]+@[\w-]+\.[\w.]+$/.test(word)) continue;
        const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^\p{L}\d]/u].filter(r => r.test(word)).length;
        if (classes < 3 || !/\d/.test(word)) continue;
        const start = m.index + m[0].indexOf(word);
        found.push({ kind: "Mot de passe probable", start, end: start + word.length });
    }
    return found;
}

export function findSecrets(text: string): Secret[] {
    const found: Secret[] = [];
    for (const { kind, regex, group = 0, check } of PATTERNS) {
        for (const m of text.matchAll(regex)) {
            const value = m[group];
            if (!value || PLACEHOLDER.test(value) || (check && !check(value))) continue;
            const start = m.index + (group ? m[0].lastIndexOf(value) : 0);
            found.push({ kind, start, end: start + value.length });
        }
    }
    found.push(...complexWords(text).filter(s => !PLACEHOLDER.test(text.slice(s.start, s.end))));

    // Les motifs précis passent en premier : on retire les chevauchements
    const kept: Secret[] = [];
    for (const s of found) if (!kept.some(k => s.start < k.end && k.start < s.end)) kept.push(s);
    return kept.sort((a, b) => a.start - b.start);
}

export function redact(text: string, secrets: Secret[]): string {
    let out = "", last = 0;
    for (const s of secrets) {
        out += text.slice(last, s.start) + "[masqué]";
        last = s.end;
    }
    return out + text.slice(last);
}

/** Aperçu qui permet de reconnaître le secret sans l'afficher. */
export const preview = (text: string, s: Secret) => `${text.slice(s.start, s.start + Math.min(3, Math.floor((s.end - s.start) / 4)))}••••••`;

/** Fichiers qui contiennent presque toujours des secrets. */
export const isSecretFile = (name: string) =>
    /^(?:\.env(?:\..+)?|id_(?:rsa|ed25519|ecdsa|dsa)|\.npmrc|\.netrc|\.pgpass|credentials(?:\.json)?|.+\.(?:pem|key|ppk|p12|pfx|kdbx|ovpn))$/i.test(name)
    && !/\.(?:example|sample|template|dist)$/i.test(name);
