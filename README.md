# LinkGuard

Plugin [Vencord](https://github.com/Vendicated/Vencord) qui repère les liens et fichiers piégés, et t'empêche d'envoyer un mot de passe ou un token par erreur.

**Tout est analysé sur ton PC** : aucun lien, fichier ou message n'est envoyé à un service externe, et rien n'est enregistré.

> [!WARNING]
> Les clients modifiés sont contraires aux conditions d'utilisation de Discord. Projet non affilié à Discord ni à Vencord.
> Un badge vert veut dire « aucun signe suspect », pas « sans danger ». LinkGuard n'ouvre pas les pages et n'est pas un antivirus.

## Fonctions

### Liens et fichiers

| Badge | Exemples |
|---|---|
| 🔴 Dangereux | `dlscord.gift` (un **L** à la place du **i** de `discord.gift`), `discord.com.evil.ru`, `discord.com@evil.ru`, lettres cyrilliques, texte qui affiche un site et en ouvre un autre, `facture.pdf.exe`, pièges à IP |
| 🟠 À vérifier | Liens raccourcis, adresses IP, redirections, `.exe`, bots qui demandent l'accès à ton compte |
| 🟢 Rien de suspect | Aucun signe repéré |

- Clic sur un badge : explication détaillée, et possibilité de faire confiance à un domaine.
- Clic sur un lien rouge : bloqué, avec demande de confirmation.
- Messages transférés, embeds et boutons de bots sont aussi analysés.

**Le faux**, `dlscord.gift` avec un **L** :

![Badge rouge « Dangereux » sous un lien dlscord.gift](images/badge-rouge.png)

**Le vrai**, `discord.gift` avec un **i** :

![Badge vert « Rien de suspect » sous un lien discord.gift](images/badge-vert.png)

### Anti-fuite

Avant l'envoi ou la modification d'un message, LinkGuard cherche : mots de passe, tokens (Discord, GitHub, GitLab, npm, Slack, Telegram), clés (AWS, Google, Stripe, IA), webhooks, JWT, clés privées, cartes bancaires et IBAN. Il prévient aussi pour les fichiers comme `.env`, `id_rsa` ou `.kdbx`.

Tu choisis alors : **Masquer et envoyer**, **Modifier** ou **Envoyer quand même**. Échap n'envoie jamais.

![Alerte affichée avant l'envoi d'un mot de passe de test](images/anti-fuite.png)

### Commande

`/linkguard` analyse un lien ou un texte sans l'envoyer.

## Installation

Il faut Vencord compilé depuis les sources ([guide officiel](https://docs.vencord.dev/installing/)). Place ce dossier dans `src/userplugins/linkGuard`, avec `index.tsx` directement dedans, puis depuis le dossier `Vencord` :

```bat
pnpm build
```

Si ce Vencord n'est pas encore installé dans Discord, quitte Discord et lance `pnpm inject`. Redémarre complètement Discord, active **LinkGuard** dans Paramètres > Vencord > Plugins, puis redémarre si Vencord le demande.

## Comment ça marche

| Fichier | Rôle |
|---|---|
| `data.ts` | Listes : marques et domaines officiels, raccourcisseurs, extensions. Le plus simple à enrichir |
| `links.ts` | Analyse des liens et fichiers |
| `secrets.ts` | Détection et masquage des secrets |
| `index.tsx` | Badges, alertes, blocage des clics, réglages |

1. **Extraction** : `extractLinks()` relève les liens du message, y compris `[texte](lien)`, en ignorant les blocs de code.
2. **Domaine réel** : `registrable()` isole le domaine acheté. Dans `discord.com.evil.ru`, c'est `evil.ru`.
3. **Apparence** : `skeleton()` ramène les caractères ressemblants à une même forme (`1`, `l` et `i`, `0` et `o`, lettres cyrilliques). `dlsc0rd` et `discord` deviennent identiques.
4. **Fautes de frappe** : `distance()` compte les lettres à changer pour retrouver une marque connue.
5. **Redirections** : les adresses cachées dans les paramètres sont analysées à leur tour, jusqu'à 3 niveaux.
6. **Secrets** : des motifs précis, avec vérification quand c'est possible (clé de Luhn pour les cartes, modulo 97 pour les IBAN, identifiant encodé pour les tokens Discord), puis une recherche de mots complexes quand le message parle de mot de passe.

## Limites

- Un site piégé avec un nom banal, qui n'imite aucune marque connue, ne sera pas repéré.
- La destination d'un lien raccourci n'est pas résolue : il faudrait contacter le service.
- Un mot de passe simple, envoyé sans le mot « mdp » ou « mot de passe », passe inaperçu.
- Le contenu des fichiers n'est pas lu, seulement leur nom.

## Licence

[GPL-3.0-or-later](LICENSE)
