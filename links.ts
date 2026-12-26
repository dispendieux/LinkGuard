/*
 * LinkGuard, plugin Vencord
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

// Analyse des liens et des fichiers. Aucun accès réseau, aucune dépendance à Discord.

import { BAIT, BRANDS, DANGEROUS_EXT, DECOY_EXT, IP_LOGGERS, OFFICIAL, REAL_WORDS, RISKY_EXT, RISKY_TLDS, SHORTENERS, SUFFIXES } from "./data";

export type Level = "safe" | "warn" | "danger";

export interface Finding {
    level: Level;
    /** Ce qui est affiché : domaine ou nom de fichier */
    label: string;
    /** Domaine enregistrable, absent pour un fichier */
    domain?: string;
    reasons: string[];
}

export interface Link {
    url: string;
    /** Texte affiché, pour un lien [texte](url) */
    text?: string;
}

const RANK: Record<Level, number> = { safe: 0, warn: 1, danger: 2 };
export const worst = (a: Level, b: Level): Level => RANK[a] >= RANK[b] ? a : b;

// ---------------------------------------------------------------- Punycode

/** Décode "xn--dscord-..." (RFC 3492). Renvoie l'étiquette telle quelle si elle est invalide. */
export function decodeLabel(label: string): string {
    if (!label.startsWith("xn--")) return label;
    const input = label.slice(4);
    const split = input.lastIndexOf("-");
    const out = split > 0 ? [...input.slice(0, split)] : [];
    let n = 128, i = 0, bias = 72;

    for (let pos = split > 0 ? split + 1 : 0; pos < input.length;) {
        const oldI = i;
        for (let w = 1, k = 36; ; k += 36) {
            if (pos >= input.length) return label;
            const c = input.charCodeAt(pos++);
            const digit = c >= 48 && c <= 57 ? c - 22 : c >= 97 && c <= 122 ? c - 97 : -1;
            if (digit < 0) return label;
            i += digit * w;
            const t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
            if (digit < t) break;
            w *= 36 - t;
        }
        const size = out.length + 1;
        let delta = oldI === 0 ? Math.floor(i / 700) : (i - oldI) >> 1;
        delta += Math.floor(delta / size);
        let k = 0;
        for (; delta > 455; k += 36) delta = Math.floor(delta / 35);
        bias = k + Math.floor(36 * delta / (delta + 38));
        n += Math.floor(i / size);
        i %= size;
        if (n > 0x10ffff) return label;
        out.splice(i++, 0, String.fromCodePoint(n));
    }
    return out.join("");
}

// ------------------------------------------------------- Ressemblance visuelle

const HOMOGLYPHS: Record<string, string> = {
    "а": "a", "в": "b", "с": "c", "ԁ": "d", "е": "e", "һ": "h", "і": "i", "ј": "j", "к": "k", "ӏ": "l", "м": "m", "п": "n", "о": "o", "р": "p",
    "ԛ": "q", "г": "r", "ѕ": "s", "т": "t", "ц": "u", "ѵ": "v", "ԝ": "w", "х": "x", "у": "y",
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x",
    "ı": "i", "ɩ": "i", "ł": "l", "ø": "o", "đ": "d", "ɡ": "g", "ß": "b"
};

/** Réduit un nom à son apparence : "dlsc0rd" et "discord" donnent le même résultat. */
export function skeleton(name: string): string {
    return [...name.toLowerCase().normalize("NFKD")]
        .filter(c => !/\p{M}/u.test(c))
        .map(c => HOMOGLYPHS[c] ?? c)
        .join("")
        .replace(/rn/g, "m").replace(/vv/g, "w").replace(/cl/g, "d")
        .replace(/0/g, "o").replace(/[1i|!]/g, "l").replace(/3/g, "e").replace(/4/g, "a").replace(/5/g, "s").replace(/7/g, "t");
}

/** Distance de Damerau-Levenshtein : nombre de fautes de frappe entre deux mots. */
export function distance(a: string, b: string): number {
    const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
    for (let j = 0; j <= b.length; j++) d[0][j] = j;
    for (let i = 1; i <= a.length; i++) {
        for (let j = 1; j <= b.length; j++) {
            d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
            if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
        }
    }
    return d[a.length][b.length];
}

const BRAND_SKELETONS = Object.keys(BRANDS).map(brand => ({ brand, skel: skeleton(brand) }));

/** Domaine que quelqu'un a réellement acheté : "a.b.exemple.co.uk" -> "exemple.co.uk" */
export function registrable(host: string): string {
    const parts = host.split(".");
    const n = SUFFIXES.has(parts.slice(-2).join(".")) ? 3 : 2;
    return parts.slice(-n).join(".");
}

// ------------------------------------------------------------------ Fichiers

export function analyzeFile(rawName: string): Finding {
    const reasons: string[] = [];
    let level: Level = "safe";
    const add = (l: Level, reason: string) => { level = worst(level, l); reasons.push(reason); };

    const hidden = /[\u202a-\u202e\u2066-\u2069]/.test(rawName);
    const name = rawName.replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u2069]/g, "").trim();
    // Discord remplace les espaces par des _
    const parts = name.toLowerCase().split(".").map(p => p.replace(/^[\s_]+|[\s_]+$/g, ""));
    const ext = parts.length > 1 ? parts.at(-1)! : "";
    const runnable = DANGEROUS_EXT.has(ext) || RISKY_EXT.has(ext);

    if (hidden) add("danger", "Caractères invisibles qui inversent le nom pour cacher la vraie extension");
    if (runnable && parts.length > 2 && DECOY_EXT.has(parts.at(-2)!))
        add("danger", `Double extension : se fait passer pour un .${parts.at(-2)}, mais c'est un .${ext}`);
    else if (DANGEROUS_EXT.has(ext)) add("danger", `Un .${ext} exécute du code dès l'ouverture`);
    else if (RISKY_EXT.has(ext)) add("warn", `Un .${ext} peut exécuter du code : vérifie qui l'envoie`);

    return { level, label: name, reasons };
}

// -------------------------------------------------------------------- Liens

const DOMAIN_IN_TEXT = /(?:https?:\/\/)?((?:[\p{L}\p{N}-]+\.)+\p{L}{2,})/iu;

function safeDecode(s: string) {
    try { return decodeURIComponent(s); } catch { return s; }
}

function checkBrand(host: string, domain: string, add: (l: Level, r: string) => void) {
    const label = domain.split(".")[0];
    const sub = host.slice(0, -domain.length).replace(/\.$/, "");
    const tld = host.split(".").at(-1)!;
    const bait = BAIT.some(w => host.includes(w)) || RISKY_TLDS.has(tld);

    // discord.com.evil.ru
    for (const official of OFFICIAL) {
        if (`.${sub}.`.includes(`.${official}.`)) return add("danger", `Imite ${official}, mais le vrai site est ${domain}`);
    }

    const whole = skeleton(label);
    const tokens = [...label.split("-"), ...sub.split(/[.-]/)].filter(Boolean);

    for (const { brand, skel } of BRAND_SKELETONS) {
        if (whole === skel) {
            // Même nom exact, autre extension : souvent un faux, parfois un domaine régional
            return label === brand && !bait
                ? add("warn", `Porte le nom de ${brand}, mais ce n'est pas un domaine officiel connu`)
                : add("danger", `Imite ${brand}`);
        }
        if (skel.length >= 6 && !REAL_WORDS.has(label)) {
            const typo = distance(whole, skel);
            if (typo === 1 || (typo === 2 && skel.length >= 10))
                return add(bait || skel.length >= 10 ? "danger" : "warn", `Ressemble beaucoup à ${brand}`);
        }
        const inToken = tokens.some(t => {
            const s = skeleton(t);
            return s === skel || (skel.length >= 6 && (s.startsWith(skel) || s.endsWith(skel) || (distance(s, skel) === 1 && !REAL_WORDS.has(t))));
        });
        if (inToken) {
            return add(bait ? "danger" : "warn", bait
                ? `Utilise le nom de ${brand} avec un appât, sur un domaine non officiel`
                : `Mentionne ${brand}, mais n'est pas un domaine officiel connu`);
        }
    }
}

export function analyzeLink({ url, text }: Link, trusted: ReadonlySet<string> = new Set(), depth = 0): Finding {
    let parsed: URL;
    try {
        parsed = new URL(url);
    } catch {
        return { level: "warn", label: url.slice(0, 60), reasons: ["Adresse invalide"] };
    }

    const reasons: string[] = [];
    let level: Level = "safe";
    const add = (l: Level, reason: string) => {
        level = worst(level, l);
        if (!reasons.includes(reason)) reasons.push(reason);
    };

    const asciiHost = parsed.hostname.toLowerCase().replace(/\.$/, "");
    const host = asciiHost.split(".").map(decodeLabel).join(".");
    const isIp = /^\d+(\.\d+){3}$/.test(asciiHost) || asciiHost.startsWith("[");
    const domain = isIp ? host : registrable(host);
    const isTrusted = trusted.has(domain) || trusted.has(host);
    const known = OFFICIAL.has(domain) || isTrusted;

    if (parsed.username) add("danger", `La partie avant @ est un leurre : le vrai site est ${domain}`);

    if (!known) {
        if (IP_LOGGERS.has(domain)) add("danger", "Service connu pour récupérer ton adresse IP");
        else if (SHORTENERS.has(domain)) add("warn", "Lien raccourci : la vraie destination est cachée");

        if (isIp) add("warn", "Adresse IP au lieu d'un nom de site");
        else {
            checkBrand(host, domain, add);
            const scripts = [/\p{Script=Latin}/u, /\p{Script=Cyrillic}/u, /\p{Script=Greek}/u];
            if (host.split(".").some(l => scripts.filter(s => s.test(l)).length > 1))
                add("danger", "Mélange plusieurs alphabets pour tromper l'œil");

            const tld = host.split(".").at(-1)!;
            if (level === "safe" && RISKY_TLDS.has(tld) && BAIT.some(w => host.includes(w)))
                add("warn", `Mot appât sur une extension souvent utilisée pour des arnaques (.${tld})`);
        }
    }

    // [https://discord.com](https://evil.ru)
    const shown = text && DOMAIN_IN_TEXT.exec(text)?.[1];
    if (shown) {
        const shownDomain = registrable(shown.toLowerCase());
        const plausible = /^https?:\/\//i.test(text.trim()) || OFFICIAL.has(shownDomain);
        if (plausible && shownDomain !== domain) add("danger", `Affiche ${shownDomain}, mais ouvre ${domain}`);
    }

    // site-connu.com/redirect?url=https://evil.ru
    if (depth < 3) {
        for (const value of parsed.searchParams.values()) {
            const target = /^https?:\/\//i.test(value) ? value : safeDecode(value);
            if (!/^https?:\/\//i.test(target)) continue;
            const inner = analyzeLink({ url: target }, trusted, depth + 1);
            if (!inner.domain || inner.domain === domain) continue;
            const innerKnown = OFFICIAL.has(inner.domain) || trusted.has(inner.domain);
            if (inner.level === "danger") add("danger", `Redirige vers ${inner.domain} : ${inner.reasons[0]}`);
            else if (!innerKnown) add("warn", `Peut rediriger vers ${inner.domain}`);
        }
    }

    if (domain === "discord.com" && /\/oauth2\/authorize/.test(parsed.pathname)) {
        const scopes = (parsed.searchParams.get("scope") ?? "").split(/[\s+]+/);
        const sensitive = scopes.filter(s => ["guilds.join", "email", "connections", "messages.read", "dm_channels.read"].includes(s));
        if (sensitive.length) add("warn", `Demande un accès à ton compte (${sensitive.join(", ")})`);
    }

    const fileName = safeDecode(parsed.pathname.split("/").pop() ?? "");
    // ".com" est une extension de fichier, mais surtout un domaine : ignoré dans une adresse
    if (/\.[a-z0-9]{2,4}$/i.test(fileName) && !/\.com$/i.test(fileName) && !(isTrusted && !parsed.username)) {
        const file = analyzeFile(fileName);
        if (file.level !== "safe") file.reasons.forEach(r => add(file.level, r));
    }

    return { level, label: host, domain, reasons };
}

// --------------------------------------------------------------- Extraction

/** Liens d'un message, hors blocs de code (qui ne sont pas cliquables). */
export function extractLinks(content: string): Link[] {
    const links: Link[] = [];
    let rest = content.replace(/```[\s\S]*?```|`[^`\n]+`/g, " ");

    rest = rest.replace(/\[([^\]\n]+)\]\(<?(https?:\/\/[^\s>)]+)>?(?:\s+["'][^)]*["'])?\)/gi, (_, text, url) => {
        links.push({ url, text });
        return " ";
    });

    for (const [raw] of rest.matchAll(/https?:\/\/[^\s<>"]+/gi)) {
        let url = raw.replace(/[.,;:!?'*_~|]+$/, "");
        while (url.endsWith(")") && url.split(")").length > url.split("(").length) url = url.slice(0, -1);
        links.push({ url });
    }

    const seen = new Set<string>();
    return links.filter(l => {
        const key = `${l.url}\n${l.text ?? ""}`;
        return !seen.has(key) && seen.add(key);
    });
}
