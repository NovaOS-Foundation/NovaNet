# NovaNet · Extraction 07A

**Décision proposée à la MOE.** Accepter les sources et leur historique sur le périmètre différentiel ci-dessous. La construction système utilise encore NovaOS et six fournisseurs. L’intégrateur conserve ses copies et ses verrous pendant 07A. La migration ne valide aucun échange sur matériel.

[English](README.en.md) · [Reproduction hors ligne](replay.md) · [Empreintes](SHA256SUMS)

## Autorités et provenance

La [base NovaOS](https://github.com/NaviStorm/NovaOS/commit/18148241348f8cff5bb464efe467b39a5eb64349) a pour arbre `7c72a0944730d5439e28d39ea763243e3f61475c`. La projection `ca9b8dbff198fa36f43909d765cb23721d60a3f6` a pour arbre `66937db89e8987caac97486e5c9c59c7c471bd73`. Les commits de livraison ajoutent les outils, les rapports et les preuves. Les liens GitHub privés exigent un accès au dépôt.

Les [71 imports et leurs empreintes](inventory.json) occupent 588 815 octets. Chemins et modes Git 100644 sont conservés. [Le relevé soumis puis approuvé](approved.json) garde son libellé d’audit. Son SHA-256 est `5f4b4f2f476a404d0d06a88caa0a9b559252af694e750a0914c18e622c0e5b37`. La sérialisation est UTF-8 de `json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n"`. La [notice MIT](../novaOS/LICENSE) constitue la 72e entrée de distribution. NovaSDK fournit déjà les mêmes octets dans le système.

Le [graphe](evidence/boundary.json) attribue les 128 fichiers des deux répertoires mixtes et recense 247 indices statiques de lecture, dont 42 candidats de proximité. Ces indices couvrent plusieurs configurations. Les dépendances observées par compilation figurent séparément dans la [comparaison](evidence/comparison.json).

| Propriétaire | Périmètre et relations |
|---|---|
| NovaNet | 41 fichiers sous `novaOS/user/ethernet` pour services, port à crédits, canaux, protocoles, configuration, clients et dialogues privés PCI. 30 sous `novaOS/tests/ethernet_v1` pour le contrat interne, son corpus, les tests hôtes et onze pairs ou relecteurs spécialisés. |
| NovaSDK et NovaShell | Le SDK garde les contrats publics, le runtime, sept pièces de test et quatre entrées utilisateur. Sous `ethernet_config`, son `tcp_app` charge `config_app`, qui lit le parseur Shell et le client SDK. Le profil 82574 de `client` utilise aussi `netctl_command` pour le chemin echo. `config_observer`, `udp_app` et `udp_app_b` restent SDK. |
| NovaDrivers et NovaKernel | `adaptateur.rs`, préparation, VirtIO et pilotes PCI restent Drivers. Ils utilisent notamment backend, canal et les filtres. Les consommateurs privilégiés de `net_trames/v1` et `port_82574` intègrent des modules réseau. Courtier, DMA, IRQ, contrôles et constructeur restent Kernel. |
| NovaOS | 45 fichiers du banc restent intégrateur. Sous `cfg(test)`, `lib.rs` charge `retrait_dma.rs`, qui lit Kernel. `pair_tcp.expected_retained` requiert `cycle_vie.pages_retenues`. `pair_auto`, `config_console`, politiques, captures et campagnes restent NovaOS. Aucun transfert de NovaAuth ni de stockage. |

Ces lectures croisées imposent une composition avant compilation. Elles ne requièrent pas de construire un fournisseur pour découvrir la révision du suivant. Les [33 pages d’architecture](https://github.com/NaviStorm/NovaOS/tree/18148241348f8cff5bb464efe467b39a5eb64349/novaOS/docs/architecture-ethernet) restent réparties entre huit projections SDK et 25 pages NovaOS. Le graphe conserve leurs objets distincts. Aucune modification du statut public, des représentations, des capacités ou du format P9.

## Histoire et reprise

La [carte des SHA](history.json) couvre les 653 ancêtres de la base, base comprise. Sur les chemins approuvés, 24 commits sont projetés avec leurs parents pertinents, auteurs, commetteurs, dates, encodages déclarés et messages. 597 conservent un état déjà représenté et 32 précèdent le périmètre. Les signatures originales restent attachées aux objets historiques. [Le contrôle](verify_history.py) compare chaque arbre sélectionné et les liens de parenté.

La [fusion T6](https://github.com/NaviStorm/NovaOS/commit/b9ed8b2a646170c4ba0fe87ce963ebf12e2d37b4) conserve l’état projeté du second parent `8f61b64ca2e6b7bab6d17e9bd62c1ba30866259b`, déjà descendant du premier projeté `1d0debfd29da165911ad27976148364e157afef7`. L’arbre retenu est `dce5e0bb43750f02d579107d11caf1a78d9d96ec`. Aucun parent artificiel ni apport transactionnel extérieur.

La [restauration indépendante préalable](evidence/conservation.json) a reconstitué la chaîne chiffrée, complément de dix commits et 109 objets inclus, dans un magasin distinct sans alternates. Contrôles de 126 références inventoriées, dix états de reprise, 1 141 commits dont 86 privés, 27 892 objets, index et 72 chemins exacts. Git strict réussi. Les références automatiques de session et caches de compilation sont hors inventaire. Les états privés restent hors publication. La preuve de restauration du bundle final et son SHA de livraison sont consignés séparément après commit pour éviter une référence circulaire.

Pour revenir à la base, reprendre l’assemblage historique à sa révision fixe. Aucun retrait dans NovaOS à annuler. Pour restaurer le fournisseur, déchiffrer le bundle vérifié hors dépôt, vérifier son empreinte et le restaurer dans un répertoire neuf, puis appliquer les contrôles de [reproduction](replay.md). Ne jamais écraser un arbre personnel.

## Résultats différentiels

Les chemins absolus, les outils de compilation, les options et les sources sont les mêmes dans les deux passages. Le besoin nouveau vient des modules réseau absents du profil ordinaire ou activés par configuration. [Comparaison nominative](evidence/comparison.json), [registre](evidence/registry.txt), [contre-épreuves](evidence/negative.json) et [export sans les objets historiques](evidence/origin.json).

| Contrôle | Résultat et portée |
|---|---|
| Assemblage | Les 8 180 entrées comparées, modes et SHA-256 compris, concordent. Les 71 blobs historiques manquent réellement dans le dépôt témoin. L’import vient de la projection. Le corpus binaire est conservé. |
| Provenance | 34 refus de bout en bout, quatre refus unitaires de recouvrement, trois témoins positifs. Le simulateur Make vérifie le passage de `-j8` et le refus avant outil. Les contrôles couvrent objets absents ou falsifiés, révision, arbre, chemins, modes, liens, voisins, pièces manquantes ou surnuméraires, destination occupée et reçus. |
| Constructions neuves | 173 paires comparées octet par octet. ARM auto-shell 49, x86 Q35 auto-shell 51, x86 PCI 49, Darwin ARM 13 et Darwin x86 11. Ces nombres comptent les sorties par profil, noyaux, bibliothèques, objets et données compris. Les dépendances noyau relevées couvrent respectivement 7, 7 et 9 modules réseau. Aucun démarrage invité. |
| Témoins de lecture | Quatre couples ELF et bibliothèque SDK reconstruits sur la projection, identiques aux huit empreintes 06B. Les listes de dépendances confirment 51 entrées client et 29 configuration par ISA. Compilation seule. |
| Hôte | Pour chaque arbre et chaque ISA Darwin, sept suites et 82 tests réussis, soit 328 passages. ARM64 natif et x86_64 sous Rosetta. Corpus vérifié, TCP IPv4 et IPv6 sur paires de sockets locales avec relecture. Interopérabilité IPv4 restreinte libslirp 4.9.8 sur ARM seul. Banc de performance Rust/C compilé sans mesure. |
| ABI | Neuf contrôles registre et cinq contrôles des fiches réussis. Index privé de 862 chemins, 48 sélecteurs, 257 fonctions, 17 domaines et 12 paires FR/EN. |
| Preuves réutilisées | 57 produits ordinaires ARM et 59 x86, témoins inclus. Les cartes des dépendances, options du profil inchangé, caches verrouillés, outils, empreintes et chemin de référence justifient cette réutilisation. Aucun de ces 116 résultats ne constitue une nouvelle exécution. |

Deux écarts de méthode ont été résolus. Le premier relevé ARM cherchait à tort des témoins avec suffixe ELF. Les sorties existent en `.bin`. Le collecteur contrôle désormais les noms réellement produits, la signature ELF, la classe, l’ordre des octets et la machine pour ces témoins. Les mêmes sorties ont été relues après l’échec du collecteur. Le premier contrôle de réutilisation a refusé la différence entre Apple Git 2.54.0 et Git 2.56.1. Une exportation supplémentaire avec la version historique produit les mêmes entrées et les mêmes reçus. Le contrôle strict des versions reste appliqué à cette seconde vérification.

## Limites et suite proposée

L’[outil externe](../tools/assemble.py) fixe la base et les [six verrous](source.lock.json). Il exclut les copies dès l’export, insère NovaNet après Kernel et avant Shell puis Drivers, vérifie les [deux répertoires complets](mixed.json) et lie l’[attestation](evidence/overlay.json) au [reçu système](system-receipt.json). Seule la paire validée vaut pour ce montage. Les sommes locales ne sont pas signées. La confiance repose sur une révision revue, les outils locaux et un seul rédacteur dans le répertoire privé. Après interruption, écarter toute destination incomplète. Les appels bruts et anciennes recettes exigent leur contexte propre.

Les empreintes dépendent du chemin. Les deux anciens ELF SDK 0.2.0 restent non reproduits. Les réserves rustfmt 5U, libc++ Homebrew et SIGTRAP hors profil persistent. `documentation_catalogue` échoue historiquement à la compilation avec E0061, tests non exécutés. `vi_memoire` reste compilé seulement. Les sept sondes et `stream_display` restent hors profil ordinaire. Les pairs de campagne, variantes non exercées, débit, confinement réel et matériels restent sans nouvelle qualification. Aucun QEMU, trafic physique, activation A8 ou reprise de R2, des utilitaires, de `33bfa7c6` ou d’EXEC_TICKET.

**07B soumis à revue.** Ajouter un septième verrou dans l’intégrateur, fixé sur le commit livré, son arbre et cette projection. Intégrer le contrôle des répertoires mixtes, du reçu commun, de l’index privé et des entrées avant outil. Maintenir les chemins, la notice SDK et les propriétaires voisins. Recenser les recettes brutes et suspendues avant tout retrait distinct. Garder l’outil 07A réservé à la preuve historique pour éviter un cycle avec la base fixe.
