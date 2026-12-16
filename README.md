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

> **Status: version 0.1, early.** Hashing, signing, verification and status reporting work, following [SPEC.md 0.1](https://github.com/cannux/cannux-audit/blob/main/SPEC.md). Delta diffs and the scanners are still to come.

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

Example: record a full review of one file.

```sh
cannux-ledger new --tree hello-2.10 --package hello --version 2.10-3 \
  --path src/hello.c --tier tier-2 --verdict pass --scope full \
  --reviewer yourname --key ~/.ssh/id_ed25519 --notes-file notes.txt
```

This writes `ledger/hello/2.10-3/<sha256>-yourname.entry`, signed with your key, and checks it against `reviewers/allowed_signers`. Commit it with a signed commit and open a pull request, as the [reviewer guide](https://github.com/cannux/cannux-audit/blob/main/REVIEWER-GUIDE.md) explains. To use a key held in your SSH agent or on a hardware token, pass the `.pub` file to `--key`.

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

> **État : version 0.1, débuts.** Le calcul des empreintes, la signature, la vérification et l'état des examens fonctionnent, selon [SPEC.md 0.1](https://github.com/cannux/cannux-audit/blob/main/SPEC.md). L'affichage des différences et les outils d'analyse restent à venir.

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

Pour utiliser une clé conservée dans votre agent SSH ou sur un jeton matériel, passez le fichier `.pub` à `--key`. Lancez les tests avec `python -m unittest discover -s tests -t .`.

#### Contribuer

Les contributions sont les bienvenues. Veuillez lire le [guide de contribution](https://github.com/cannux/.github/blob/main/CONTRIBUTING.md) et la [politique de sécurité](https://github.com/cannux/.github/blob/main/SECURITY.md) et respecter le [code de conduite](https://github.com/cannux/.github/blob/main/CODE_OF_CONDUCT.md). Toutes les validations (commits) doivent être signées.

#### Licence

[Licence publique générale GNU v3.0](LICENCE)

</details>

<p align="center"><sub>Part of <a href="https://cannux.ca/">Cannux</a>, a community-run sovereign Canadian Linux distribution · Not affiliated with the Government of Canada</sub></p>
