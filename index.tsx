/*
 * LinkGuard, plugin Vencord
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import "./style.css";

import { ApplicationCommandInputType, ApplicationCommandOptionType, findOption, sendBotMessage } from "@api/Commands";
import { definePluginSettings } from "@api/Settings";
import ErrorBoundary from "@components/ErrorBoundary";
import definePlugin, { OptionType } from "@utils/types";
import type { Message } from "@vencord/discord-types";
import { Alerts, closeAllModals, DraftType, Tooltip, UploadAttachmentStore, useMemo } from "@webpack/common";

import { OFFICIAL } from "./data";
import { analyzeFile, analyzeLink, extractLinks, type Finding, type Level } from "./links";
import { findSecrets, isSecretFile, preview, redact } from "./secrets";

const settings = definePluginSettings({
    showSafe: {
        type: OptionType.BOOLEAN,
        description: "Afficher aussi un badge vert quand rien de suspect n'est repéré",
        default: true
    },
    blockClicks: {
        type: OptionType.SELECT,
        description: "Demander confirmation avant d'ouvrir un lien",
        options: [
            { label: "Rouge seulement", value: "danger", default: true },
            { label: "Orange et rouge", value: "warn" },
            { label: "Jamais", value: "never" }
        ]
    },
    leakGuard: {
        type: OptionType.BOOLEAN,
        description: "Prévenir avant d'envoyer un mot de passe, un token ou une clé",
        default: true
    },
    leakFiles: {
        type: OptionType.BOOLEAN,
        description: "Prévenir aussi pour les fichiers sensibles (.env, clés privées, coffres...)",
        default: true
    },
    trustedDomains: {
        type: OptionType.STRING,
        description: "Domaines de confiance, séparés par des virgules. Ex. : monsite.fr, exemple.com",
        default: ""
    }
});

const parseTrusted = (raw: string) => new Set(raw.toLowerCase().split(/[\s,;]+/).filter(Boolean));
const LEVELS: Level[] = ["safe", "warn", "danger"];
const TITLES: Record<Level, string> = { safe: "Rien de suspect", warn: "À vérifier", danger: "Dangereux" };

// ------------------------------------------------------------ Badges

/** Rassemble le texte et les adresses d'un message, embeds et boutons de bots compris. */
function collect(message: any) {
    const texts: string[] = [];
    const urls: string[] = [];
    const files: string[] = [];

    const visitComponents = (list: any, depth = 0) => {
        if (!Array.isArray(list) || depth > 6) return;
        for (const c of list) {
            if (typeof c?.url === "string") urls.push(c.url);
            if (typeof c?.content === "string") texts.push(c.content);
            visitComponents(c?.components, depth + 1);
            if (c?.accessory) visitComponents([c.accessory], depth + 1);
        }
    };

    for (const m of [message, ...(message.messageSnapshots ?? []).map((s: any) => s.message)]) {
        if (!m) continue;
        if (m.content) texts.push(m.content);
        for (const a of m.attachments ?? []) files.push(a.filename);
        // Les aperçus automatiques répètent un lien déjà analysé : seuls les embeds de bots comptent
        for (const e of m.embeds ?? []) {
            if (e.type !== "rich") continue;
            if (e.url) urls.push(e.url);
            if (typeof e.rawDescription === "string") texts.push(e.rawDescription);
            for (const f of e.fields ?? []) if (typeof f.rawValue === "string") texts.push(f.rawValue);
        }
        visitComponents(m.components);
    }
    return { texts, urls: urls.filter(u => /^https?:/i.test(u)), files };
}

function analyzeMessage(message: any, trusted: Set<string>): Finding[] {
    const { texts, urls, files } = collect(message);
    const links = [...texts.flatMap(extractLinks), ...urls.map(url => ({ url }))];
    const findings = [...links.map(l => analyzeLink(l, trusted)), ...files.map(analyzeFile)];

    // Un seul badge par site et par niveau
    const unique = new Map<string, Finding>();
    for (const f of findings) {
        const key = `${f.level}|${f.domain ?? f.label}`;
        const previous = unique.get(key);
        if (previous) previous.reasons = [...new Set([...previous.reasons, ...f.reasons])];
        else unique.set(key, f);
    }
    return [...unique.values()].sort((a, b) => LEVELS.indexOf(b.level) - LEVELS.indexOf(a.level));
}

function Shield({ level }: { level: Level; }) {
    return (
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
            <path d="M12 2 4 5v6c0 5 3.4 9.3 8 11 4.6-1.7 8-6 8-11V5Z" />
            {level === "safe" ? <path d="m8.5 12 2.5 2.5 4.5-5" /> : <path d="M12 7.5v5M12 16.2v.1" />}
        </svg>
    );
}

function Details({ findings }: { findings: Finding[]; }) {
    return (
        <div className="vc-linkguard-details">
            {findings.map((f, i) => (
                <div key={i}>
                    <strong>{f.label}</strong>
                    <ul>
                        {(f.reasons.length ? f.reasons : [
                            f.domain && OFFICIAL.has(f.domain) ? "Site officiel connu" : "Aucun signe suspect repéré. Ce n'est pas une garantie."
                        ]).map(r => <li key={r}>{r}</li>)}
                    </ul>
                </div>
            ))}
        </div>
    );
}

/** Discord n'affiche plus le bouton secondaire des alertes : on place le nôtre dans le texte. */
function AlertAction({ label, action }: { label: string; action(): void; }) {
    return (
        <button
            type="button"
            className="vc-linkguard-action"
            onClick={() => {
                action();
                closeAllModals();
            }}
        >
            {label}
        </button>
    );
}

function showDetails(findings: Finding[]) {
    const [{ level, domain }] = findings;
    const canTrust = level === "warn" && domain;
    Alerts.show({
        title: TITLES[level],
        body: (
            <div className="vc-linkguard-details">
                <Details findings={findings} />
                {canTrust && (
                    <AlertAction
                        label={`Faire confiance à ${domain}`}
                        action={() => {
                            settings.store.trustedDomains = [...parseTrusted(settings.store.trustedDomains), domain].join(", ");
                        }}
                    />
                )}
            </div>
        ),
        confirmText: "Fermer"
    });
}

function Badge({ level, text, findings }: { level: Level; text: string; findings: Finding[]; }) {
    return (
        <Tooltip text={findings[0].reasons[0] ?? "Aucun signe suspect repéré"}>
            {tooltipProps => (
                <button
                    {...tooltipProps}
                    type="button"
                    className={`vc-linkguard-badge vc-linkguard-${level}`}
                    onClick={() => showDetails(findings)}
                >
                    <Shield level={level} />
                    <span>{text}</span>
                </button>
            )}
        </Tooltip>
    );
}

const Badges = ErrorBoundary.wrap(({ message }: { message: Message; }) => {
    const { showSafe, trustedDomains } = settings.use(["showSafe", "trustedDomains"]);
    const findings = useMemo(() => analyzeMessage(message, parseTrusted(trustedDomains)), [message, trustedDomains]);

    const suspicious = findings.filter(f => f.level !== "safe");
    // Une simple image ou un document sans risque ne mérite pas de badge
    const safe = findings.filter(f => f.level === "safe" && f.domain);
    if (!suspicious.length && !(showSafe && safe.length)) return null;

    return (
        <div className="vc-linkguard-row">
            {suspicious.map((f, i) => <Badge key={i} level={f.level} text={`${TITLES[f.level]} : ${f.label}`} findings={[f]} />)}
            {showSafe && safe.length > 0 && <Badge level="safe" text={TITLES.safe} findings={safe} />}
        </div>
    );
}, { noop: true });

// ------------------------------------------------- Blocage des clics

function onClick(e: MouseEvent) {
    const threshold = settings.store.blockClicks;
    if (threshold === "never" || e.button === 2) return;

    const anchor = (e.target as Element | null)?.closest?.<HTMLAnchorElement>("a[href]");
    if (!anchor || !/^https?:/i.test(anchor.href)) return;
    if (!anchor.closest('[id^="message-content-"], [id^="message-accessories-"]')) return;

    const finding = analyzeLink({ url: anchor.href, text: anchor.textContent ?? undefined }, parseTrusted(settings.store.trustedDomains));
    if (LEVELS.indexOf(finding.level) < LEVELS.indexOf(threshold as Level)) return;

    e.preventDefault();
    e.stopImmediatePropagation();
    const { href } = anchor;
    Alerts.show({
        title: finding.level === "danger" ? "Lien dangereux bloqué" : "Lien à vérifier",
        body: (
            <div className="vc-linkguard-details">
                <Details findings={[finding]} />
                <AlertAction label="Ouvrir quand même" action={() => { VencordNative.native.openExternal(href); }} />
            </div>
        ),
        confirmText: "Ne pas ouvrir"
    });
}

// -------------------------------------------------------- Anti-fuite

/** Renvoie true s'il faut annuler l'envoi. Peut masquer les secrets dans le message. */
function checkLeak(message: { content: string; }, fileNames: string[]): Promise<boolean> | boolean {
    if (!settings.store.leakGuard) return false;

    const text = message.content;
    const secrets = findSecrets(text);
    const files = settings.store.leakFiles ? fileNames.filter(isSecretFile) : [];
    if (!secrets.length && !files.length) return false;

    // Un fichier ne peut pas être masqué : le bouton principal annule alors l'envoi
    const canRedact = !files.length;

    return new Promise(resolve => {
        Alerts.show({
            title: "Attention, tu allais envoyer un secret",
            body: (
                <div className="vc-linkguard-details">
                    <ul>
                        {secrets.map((s, i) => <li key={i}><strong>{s.kind}</strong> : {preview(text, s)}</li>)}
                        {files.map(f => <li key={f}><strong>Fichier sensible</strong> : {f}</li>)}
                    </ul>
                    <div>Une fois envoyé, considère-le comme compromis, même si tu supprimes le message.</div>
                    <AlertAction label="Envoyer quand même" action={() => resolve(false)} />
                </div>
            ),
            confirmText: canRedact ? "Masquer et envoyer" : "Ne pas envoyer",
            cancelText: canRedact ? "Modifier" : undefined,
            onConfirm: () => {
                if (canRedact) message.content = redact(text, secrets);
                resolve(!canRedact);
            },
            onCancel: () => resolve(true),
            // Fermeture avec Échap ou en cliquant à côté : on n'envoie pas
            onCloseCallback: () => setTimeout(() => resolve(true), 0)
        });
    });
}

export default definePlugin({
    name: "LinkGuard",
    description: "Repère les liens et fichiers piégés, et t'empêche d'envoyer un mot de passe ou un token par erreur. Tout est analysé sur ton PC",
    tags: ["Privacy", "Chat"],
    authors: [{ name: "Yusei", id: 0n }],
    settings,

    renderMessageAccessory: ({ message }) => message ? <Badges message={message} /> : null,

    async onBeforeMessageSend(channelId, message) {
        const uploads = UploadAttachmentStore.getUploads(channelId, DraftType.ChannelMessage) ?? [];
        return { cancel: await checkLeak(message, uploads.map(u => u.filename)) };
    },

    async onBeforeMessageEdit(_channelId, _messageId, message) {
        return { cancel: await checkLeak(message, []) };
    },

    commands: [
        {
            name: "linkguard",
            description: "Analyser un lien ou un texte, sans l'envoyer",
            inputType: ApplicationCommandInputType.BUILT_IN,
            options: [{ name: "texte", description: "Lien ou texte à analyser", type: ApplicationCommandOptionType.STRING, required: true }],
            execute: (args, ctx) => {
                const text = findOption(args, "texte", "");
                const icons: Record<Level, string> = { safe: "🟢", warn: "🟠", danger: "🔴" };
                const lines = extractLinks(text).map(l => {
                    const f = analyzeLink(l, parseTrusted(settings.store.trustedDomains));
                    return `${icons[f.level]} \`${f.label}\` : ${f.reasons.join(" ; ") || "aucun signe suspect"}`;
                });
                for (const s of findSecrets(text)) lines.push(`🔑 ${s.kind} repéré`);
                sendBotMessage(ctx.channel.id, { content: lines.join("\n") || "Aucun lien ni secret trouvé. Un lien doit commencer par https://" });
            }
        }
    ],

    start() {
        document.addEventListener("click", onClick, true);
        document.addEventListener("auxclick", onClick, true);
    },

    stop() {
        document.removeEventListener("click", onClick, true);
        document.removeEventListener("auxclick", onClick, true);
    }
});
