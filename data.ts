/*
 * LinkGuard, plugin Vencord
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

// Listes de référence. À compléter librement : la logique est dans links.ts.

/** Marques souvent imitées -> domaines officiels. */
export const BRANDS: Record<string, string[]> = {
    discord: ["discord.com", "discord.gg", "discord.gift", "discord.gifts", "discord.new", "discord.media", "discord.dev", "discord.co", "discordstatus.com", "discordmerch.com", "discord.js.org", "discordjs.dev", "discordjs.guide"],
    discordapp: ["discordapp.com", "discordapp.net"],
    steamcommunity: ["steamcommunity.com"],
    steampowered: ["steampowered.com", "steamstatic.com", "steamusercontent.com"],
    github: ["github.com", "github.blog", "github.dev", "githubusercontent.com", "githubassets.com", "githubstatus.com"],
    google: ["google.com", "google.fr", "google.co.uk", "google.de", "google.es", "google.it", "google.be", "google.ch", "google.ca", "google.dev", "googleapis.com", "googleusercontent.com", "googleblog.com", "googlesource.com"],
    youtube: ["youtube.com", "youtu.be", "youtube-nocookie.com"],
    microsoft: ["microsoft.com", "microsoftonline.com", "live.com", "office.com"],
    paypal: ["paypal.com", "paypal.me", "paypalobjects.com"],
    epicgames: ["epicgames.com", "epicgames.dev", "unrealengine.com"],
    roblox: ["roblox.com", "rbxcdn.com"],
    minecraft: ["minecraft.net", "minecraft.wiki"],
    instagram: ["instagram.com", "cdninstagram.com"],
    facebook: ["facebook.com", "fbcdn.net"],
    whatsapp: ["whatsapp.com", "whatsapp.net"],
    telegram: ["telegram.org", "telegram.me"],
    amazon: ["amazon.com", "amazon.fr", "amazon.co.uk", "amazon.de", "amazon.es", "amazon.it", "amazonaws.com"],
    netflix: ["netflix.com"],
    twitch: ["twitch.tv", "twitchcdn.net"],
    spotify: ["spotify.com", "scdn.co"],
    binance: ["binance.com"],
    coinbase: ["coinbase.com"],
    metamask: ["metamask.io"],
    ameli: ["ameli.fr"],
    laposte: ["laposte.fr", "laposte.net"],
    leboncoin: ["leboncoin.fr"]
};

export const OFFICIAL = new Set(Object.values(BRANDS).flat());

/** Vrais mots à une lettre d'une marque : pas des fautes de frappe. */
export const REAL_WORDS = new Set(["switch", "goggle", "goggles", "amazone"]);

export const SHORTENERS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "v.gd", "ow.ly", "cutt.ly", "rb.gy", "rebrand.ly",
    "shorturl.at", "t.ly", "urlz.fr", "tiny.cc", "s.id", "grabify.link", "iplogger.org", "iplogger.com", "2no.co", "adf.ly"
]);

/** Services dont le seul but est de récupérer l'IP du visiteur. */
export const IP_LOGGERS = new Set(["grabify.link", "iplogger.org", "iplogger.com", "2no.co", "yip.su", "blasze.com"]);

/** Suffixes à deux niveaux, et hébergeurs où chacun peut créer un sous-domaine. */
export const SUFFIXES = new Set([
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.br", "com.au", "co.jp", "co.nz", "co.in", "com.tr", "com.mx", "com.ru", "gouv.fr", "asso.fr",
    "js.org", "github.io", "gitlab.io", "vercel.app", "netlify.app", "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "herokuapp.com",
    "onrender.com", "blogspot.com", "weebly.com", "wixsite.com", "glitch.me", "repl.co", "r2.dev", "trycloudflare.com", "ngrok.io", "ngrok-free.app"
]);

export const BAIT = [
    "nitro", "gift", "free", "gratuit", "cadeau", "promo", "airdrop", "claim", "reward", "giveaway", "bonus", "skin", "robux", "vbucks",
    "login", "signin", "verify", "verif", "secure", "account", "compte", "support", "wallet", "update", "trade", "event"
];

export const RISKY_TLDS = new Set([
    "ru", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "icu", "cam", "cfd", "sbs", "rest", "quest", "monster", "zip", "mov", "gift", "link", "pw", "su"
]);

/** Lancement direct, presque jamais légitime dans une discussion. */
export const DANGEROUS_EXT = new Set(["scr", "pif", "lnk", "hta", "cpl", "vbs", "vbe", "jse", "wsf", "wsh", "com"]);
/** Exécutables ou conteneurs : possiblement légitimes, à vérifier. */
export const RISKY_EXT = new Set([
    "exe", "msi", "msix", "bat", "cmd", "ps1", "jar", "reg", "apk", "appx", "dmg", "pkg", "iso", "img", "vhd", "xll", "docm", "xlsm", "pptm"
]);
/** Extensions rassurantes utilisées comme leurre : facture.pdf.exe */
export const DECOY_EXT = new Set([
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "rtf", "jpg", "jpeg", "png", "gif", "webp", "bmp", "svg", "mp3", "mp4", "mkv", "avi", "mov", "wav", "zip", "rar", "7z"
]);
