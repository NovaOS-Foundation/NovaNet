# Reproduire 07A · Replaying 07A

Utiliser des dépôts locaux complets et vérifiés. Comparer le SHA du commit de livraison et celui du manifeste avec le relevé indépendant avant de lancer les outils. Une somme locale ne garantit pas l’origine. Travailler sur des chemins physiques absolus sans lien, dans un répertoire privé neuf sous OS-build. Conserver 30 Gio libres et prévoir la marge de compilation. Les outils de profil exigent 40 Gio libres au départ. Ne pas exécuter Python avec optimisation. Utiliser un seul rédacteur.

Use complete verified local repositories. Check the delivery commit and manifest digest against an independent record before running tools. Local hashes alone cannot authenticate origin. Use absolute physical paths without links and fresh private output under OS-build. Reserve 30 GiB plus build space. Profile tools check for 40 GiB at entry. Use unoptimised Python and a single writer.

**Prérequis / prerequisites.** macOS ARM64, Rosetta, Python 3.15, rustup stable Rust/Cargo 1.99.1, installed targets `aarch64-unknown-none-softfloat`, `x86_64-unknown-none`, `aarch64-apple-darwin`, `x86_64-apple-darwin`, Apple Clang 21, linker and Darwin SDK, GNU Make 3.81, pkg-config, libslirp 4.9.8, local Cargo registry and locked archives. [Versions et entrées / versions and inputs](evidence/comparison.json). No installation step. Run from a clean NovaNet delivery. Set OS to the historical NovaOS checkout at the exact base, REPOS to the parent of the six provider repositories, BUILD to OS-build, PY to the absolute Python executable and OLDGIT to the directory containing Git 2.56.1. Use Bash. The historical canonical build suffix is `OS-build/NovaFS/lot02b/assembly`. If it is occupied, stop. A different prefix can change binary hashes. Compare both passes at the same path. Do not overwrite any existing result.

## Contrôle hors compilation / checks without compilation

```bash
set -euo pipefail
umask 077
: "${OS:?}" "${REPOS:?}" "${BUILD:?}" "${PY:?}" "${OLDGIT:?}"
base=18148241348f8cff5bb464efe467b39a5eb64349
test "$(git -C "$OS" rev-parse HEAD)" = "$base"
df -k "$BUILD"
git fsck --full --strict
shasum -a 256 -c migration/SHA256SUMS
"$PY" -IB migration/verify.py "$OS"
```

[verify.py](verify.py) contrôle la livraison suivie, les chemins projetés, les deux historiques et la cohérence des preuves enregistrées. Il ne rejoue aucune suite. For history alone, `migration/verify_history.py` accepts a complete bare NovaOS store. To reproduce the projection separately, run `python3 -IB migration/project.py "$OS" "$fresh" "$map"` with two absent private paths outside all repositories. Compare the resulting tip, tree and map with [history.json](history.json). Do not publish this scratch repository.

## Rejeu différentiel ciblé / optional differential replay

Rejeu uniquement si les entrées le justifient. Garder les deux passages séquentiels, les mêmes outils et les mêmes options. Les recettes brutes sont précédées du contrôle de l’assemblage. Le dépôt NovaOS doit fournir les outils de la base, y compris les modules importés par les scripts Python. Do not substitute tools from a moving branch. Keep all logs if a check fails. No guest or hardware test is part of this recipe.

```bash
git -C "$OS" diff --exit-code "$base" -- components
test -z "$(git -C "$OS" ls-files --others --exclude-standard -- components)" || exit 1
D=$(mktemp -d "$BUILD/novanet-replay.XXXXXXXX")
A="$BUILD/NovaFS/lot02b/assembly"
test ! -e "$A" && test ! -L "$A" || exit 1
mkdir -p "$(dirname "$A")"
export TMPDIR="$D/" NOVAOS_TMPDIR="$D" PYTHONDONTWRITEBYTECODE=1
export RUSTUP_TOOLCHAIN=stable RUSTUP_AUTO_INSTALL=0 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
export GIT_ALLOW_PROTOCOL='' GIT_NO_REPLACE_OBJECTS=1 GIT_NO_LAZY_FETCH=1 GIT_OPTIONAL_LOCKS=0
unset MAKEFLAGS MAKEFILES GNUMAKEFLAGS PYTHONOPTIMIZE
export PATH="$(dirname "$PY"):/usr/bin:$PATH"
U="$REPOS/NovaCoreUtils"
F="$REPOS/NovaFS"
S="$REPOS/NovaSDK"
K="$REPOS/NovaKernel"
H="$REPOS/NovaShell"
V="$REPOS/NovaDrivers"
deps=(--utils "$U" --fs "$F" --sdk "$S" --kernel "$K" --shell "$H" --drivers "$V")
run_profiles() {
  local prefix=$1
  shift
  for p in arm q35 pci; do
    "$PY" -IB tools/profiles.py "$A" "$p" "$@" >"$D/$prefix-$p.log"
  done
  for p in aarch64 x86_64; do
    "$PY" -IB tools/host.py "$A" "$p" "$@" >"$D/$prefix-$p.log"
  done
}
"$PY" -B "$OS/components/novacoreutils.py" assemble "$U" "$A" --revision "$base" \
  --novafs-repo "$F" --novasdk-repo "$S" --novakernel-repo "$K" \
  --novashell-repo "$H" --novadrivers-repo "$V"
run_profiles ref --reference
mv "$A" "$D/reference"
"$PY" -IB tools/assemble.py assemble "$A" --os "$OS" "${deps[@]}"
"$PY" -IB tools/assemble.py check "$A" --os "$OS"
"$PY" -IB tools/without_copies.py "$OS" "$D/partial" "$D/blind" "${deps[@]}" >"$D/origin.json"
"$PY" -IB tools/test_assembly.py --work "$D" --os "$OS" "${deps[@]}" >"$D/negative.json"
run_profiles new
"$PY" -IB tools/assemble.py check "$A" --os "$OS"
"$PY" -B "$A/components/raccordement/novashell/readers.py" "$A" >"$D/readers.log"
"$PY" -IB tools/assemble.py check "$A" --os "$OS"
"$PY" -B "$A/components/check_sdk_registry.py" "$OS"
export PATH="$(dirname "$PY"):$OLDGIT:/usr/bin:$PATH"
test "$(git --version)" = 'git version 2.56.1'
"$PY" -IB tools/assemble.py assemble "$D/historical-git" --os "$OS" "${deps[@]}"
"$PY" -IB tools/compare.py "$OS" "$H" "$D/reference" "$A" "$D" "$D/historical-git" >"$D/comparison.json"
cmp migration/evidence/comparison.json "$D/comparison.json"
```

Les [profils](../tools/profiles.py) et [essais Darwin](../tools/host.py) donnent les arguments exacts. La comparaison relit les sorties des deux passages et conserve une seule empreinte par paire égale. La vérification des témoins Shell compare les nouvelles sorties au relevé 06B. Les fichiers de ce relevé contiennent 160 occurrences de dépendances, sur quatre listes qui se recoupent. Le registre est lancé sur l’assemblage réel avec index privé. Les temps d’exécution des tests varient. Un écart exige une analyse avant réutilisation.

The scripts above specify exact compiler options. The comparator rereads both sets of outputs and stores one hash per equal pair. Shell witnesses compare new products against 06B. The four overlapping lists contain 160 dependency occurrences. The registry uses a private index on the actual assembly. Test durations vary. Investigate any difference before reusing evidence.

Après vérification, conserver uniquement les preuves nécessaires. Vérifier les consommateurs et l’origine de chaque temporaire avant son retrait. Never remove an existing assembly or any unrelated temporary.
