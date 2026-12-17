<p align="center">
  <a href="https://cannux.ca/">
    <img src="https://cannux.ca/images/Tuque.svg" alt="Tuque, the Cannux mascot" width="96">
  </a>
</p>

<h1 align="center">cannux-ledger</h1>

<p align="center">
  Tool that hashes source packages, tracks review status against the audit ledger, and flags changes.<br>
  <a href="https://cannux.ca/">cannux.ca</a> ·
  <a href="https://github.com/cannux/cannux">Main repository</a> ·
  <a href="https://cannux.ca/fr/">Français</a>
</p>

> **Status: version 0.2, early.** Hashing, signing, verification, status reporting, delta reviews, scanners and release-versus-upstream comparison work, following [SPEC.md 0.1](https://github.com/cannux/cannux-audit/blob/main/SPEC.md).

## What it is

A command-line tool for reviewers and maintainers. Point it at a Debian source package and it will:

- hash every file and compare it against the [audit ledger](https://github.com/cannux/cannux-audit)
- list what is unreviewed, or changed since the last review
- show only the diff since the last reviewed version (delta review)
- scan for hardcoded URLs, domains and IP addresses, binary blobs and high-entropy strings
- compare release tarballs against upstream git and flag any difference

## Using it

Requirements: Python 3.10 or later and the OpenSSH client (`ssh-keygen`, OpenSSH 8.2 or later). The tool has no other dependencies, and it does no cryptography of its own: every signature is made and checked by `ssh-keygen`, exactly as [SPEC.md](https://github.com/cannux/cannux-audit/blob/main/SPEC.md) describes, so every step can be repeated by hand.

```sh
pip install .            # or run without installing: python -m cannux_ledger ...
```

Run the commands from a checkout of [`cannux-audit`](https://github.com/cannux/cannux-audit), or point to it with `--ledger`.

| Command | What it does |
| --- | --- |
| `cannux-ledger hash <tree>` | SHA-256 of every file in an unpacked source package (`dpkg-source -x`) |
| `cannux-ledger new ...` | Hash one file, write a ledger entry for your review and sign it with your SSH key |
| `cannux-ledger verify` | Check every entry against SPEC.md and verify its signature (used by CI) |
| `cannux-ledger status --tree <tree> --package <name>` | Review status of a package: fail, concern, reviewed, scanned or unreviewed |
| `cannux-ledger delta --base-tree <old> --tree <new> --package <name>` | What changed since a reviewed version: which files keep their review, which need a delta review, which need a full one. `--diff` shows the changes |
| `cannux-ledger scan <tree>` | Flags URLs (grouped by host), IP addresses, binary files (executables and compressed data first) and long random-looking strings |
| `cannux-ledger compare <release> <upstream>` | Compares an unpacked release tarball with the upstream repository at the same tag, and lists files that exist or differ only in the release |

Example: record a full review of one file.

```sh
cannux-ledger new --tree hello-2.10 --package hello --version 2.10-3 \
  --path src/hello.c --tier tier-2 --verdict pass --scope full \
  --reviewer yourname --key ~/.ssh/id_ed25519 --notes-file notes.txt
```

This writes `ledger/hello/2.10-3/<sha256>-yourname.entry`, signed with your key, and checks it against `reviewers/allowed_signers`. Commit it with a signed commit and open a pull request, as the [reviewer guide](https://github.com/cannux/cannux-audit/blob/main/REVIEWER-GUIDE.md) explains. To use a key held in your SSH agent or on a hardware token, pass the `.pub` file to `--key`.

### Reviewing a new version

When a new version of a reviewed package arrives, `delta` keeps the work small:

```sh
cannux-ledger delta --base-tree hello-2.10 --tree hello-2.12 --package hello --diff
```

Unchanged files keep their review. For each changed file whose earlier version was reviewed, it prints the diff and the `base-sha256` to use. Record the review with `new --scope delta --base-tree hello-2.10`, which fills in `base-sha256` for you.

### Scanners and release checks

`scan` and `compare` point reviewers at what deserves a closer look. Their findings are leads, not verdicts: most URLs are documentation links, and most binary files are images or test data. Use `--min-severity notice` to hide routine findings, and `--json` for other tools.

`compare` covers the way the 2024 xz backdoor was hidden: in a build file (`m4/build-to-host.m4`) that existed only in the release tarball, not in the public repository, together with binary "test" files. Files that exist only in the release, or differ from upstream, should be reviewed first.

Run the tests with `python -m unittest discover -s tests -t .`. They create throwaway SSH keys and sign real entries.

## Contributing

Contributions are welcome. Please read the [contributing guide](https://github.com/cannux/.github/blob/main/CONTRIBUTING.md) and the [security policy](https://github.com/cannux/.github/blob/main/SECURITY.md) and follow the [code of conduct](https://github.com/cannux/.github/blob/main/CODE_OF_CONDUCT.md). All commits must be signed.

## Licence

[GNU General Public License v3.0](LICENCE)

---

<details>
<summary><strong>Français</strong></summary>

<br>

**cannux-ledger** : Outil qui calcule l'empreinte des paquets sources, suit l'état des examens dans le registre d'audit et signale les changements.

> **État : version 0.2, débuts.** Le calcul des empreintes, la signature, la vérification, l'état des examens, les examens différentiels, les outils d'analyse et la comparaison entre une version publiée et le dépôt en amont fonctionnent, selon [SPEC.md 0.1](https://github.com/cannux/cannux-audit/blob/main/SPEC.md).

#### Description

Un outil en ligne de commande pour les examinateurs et les responsables. Indiquez-lui un paquet source Debian et il pourra :

- calculer l'empreinte de chaque fichier et la comparer au [registre d'audit](https://github.com/cannux/cannux-audit)
- énumérer ce qui n'a pas été examiné, ou a changé depuis le dernier examen
- n'afficher que les différences depuis la dernière version examinée (examen différentiel)
- repérer les URL, domaines et adresses IP codés en dur, les blobs binaires et les chaînes à forte entropie
- comparer les archives publiées au dépôt git en amont et signaler toute différence

#### Utilisation

Exigences : Python 3.10 ou plus récent et le client OpenSSH (`ssh-keygen`, OpenSSH 8.2 ou plus récent). L'outil n'a aucune autre dépendance et ne fait aucune opération cryptographique lui-même : chaque signature est créée et vérifiée par `ssh-keygen`, exactement comme le décrit [SPEC.md](https://github.com/cannux/cannux-audit/blob/main/SPEC.md), de sorte que chaque étape peut être refaite à la main.

```sh
pip install .            # ou sans installation : python -m cannux_ledger ...
```

Lancez les commandes depuis une copie de [`cannux-audit`](https://github.com/cannux/cannux-audit), ou indiquez-la avec `--ledger`.

| Commande | Ce qu'elle fait |
| --- | --- |
| `cannux-ledger hash <arbre>` | Empreinte SHA-256 de chaque fichier d'un paquet source décompressé (`dpkg-source -x`) |
| `cannux-ledger new ...` | Calcule l'empreinte d'un fichier, rédige l'entrée du registre pour votre examen et la signe avec votre clé SSH |
| `cannux-ledger verify` | Vérifie chaque entrée selon SPEC.md, ainsi que sa signature (utilisé par l'intégration continue) |
| `cannux-ledger status --tree <arbre> --package <nom>` | État des examens d'un paquet : échec, préoccupation, examiné, analysé ou non examiné |
| `cannux-ledger delta --base-tree <ancien> --tree <nouveau> --package <nom>` | Ce qui a changé depuis une version examinée : quels fichiers conservent leur examen, lesquels exigent un examen différentiel, lesquels un examen complet. `--diff` affiche les changements |
| `cannux-ledger scan <arbre>` | Signale les URL (regroupées par hôte), les adresses IP, les fichiers binaires (exécutables et données compressées en premier) et les longues chaînes d'apparence aléatoire |
| `cannux-ledger compare <publiée> <amont>` | Compare une archive publiée décompressée avec le dépôt en amont à la même étiquette, et énumère les fichiers présents ou différents seulement dans la version publiée |

Pour utiliser une clé conservée dans votre agent SSH ou sur un jeton matériel, passez le fichier `.pub` à `--key`.

Pour une nouvelle version d'un paquet déjà examiné, `delta` limite le travail : les fichiers inchangés conservent leur examen, et pour chaque fichier modifié dont la version précédente a été examinée, la commande affiche les différences et la valeur `base-sha256` à utiliser. Consignez l'examen avec `new --scope delta --base-tree <ancien>`, qui remplit `base-sha256` pour vous.

Les constatations de `scan` et de `compare` sont des pistes, pas des verdicts. `compare` vise la façon dont la porte dérobée de xz a été cachée en 2024 : dans un fichier de compilation (`m4/build-to-host.m4`) présent seulement dans l'archive publiée, et non dans le dépôt public, ainsi que dans des fichiers binaires de « test ». Les fichiers présents seulement dans la version publiée, ou différents de ceux en amont, devraient être examinés en premier.

Lancez les tests avec `python -m unittest discover -s tests -t .`.

#### Contribuer

Les contributions sont les bienvenues. Veuillez lire le [guide de contribution](https://github.com/cannux/.github/blob/main/CONTRIBUTING.md) et la [politique de sécurité](https://github.com/cannux/.github/blob/main/SECURITY.md) et respecter le [code de conduite](https://github.com/cannux/.github/blob/main/CODE_OF_CONDUCT.md). Toutes les validations (commits) doivent être signées.

#### Licence

[Licence publique générale GNU v3.0](LICENCE)

</details>

<p align="center"><sub>Part of <a href="https://cannux.ca/">Cannux</a>, a community-run sovereign Canadian Linux distribution · Not affiliated with the Government of Canada</sub></p>
