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

> **Status: not started.** This repository is part of the [Cannux launch plan](https://github.com/cannux/cannux). Nothing here is ready to use yet.

## What it is

A command-line tool for reviewers and maintainers. Point it at a Debian source package and it will:

- hash every file and compare it against the [audit ledger](https://github.com/cannux/cannux-audit)
- list what is unreviewed, or changed since the last review
- show only the diff since the last reviewed version (delta review)
- scan for hardcoded URLs, domains and IP addresses, binary blobs and high-entropy strings
- compare release tarballs against upstream git and flag any difference

## Using it

Planned for Phase 5. Written in Python.

## Contributing

Contributions are welcome. Please read the [contributing guide](https://github.com/cannux/.github/blob/main/CONTRIBUTING.md) and the [security policy](https://github.com/cannux/.github/blob/main/SECURITY.md) and follow the [code of conduct](https://github.com/cannux/.github/blob/main/CODE_OF_CONDUCT.md). All commits must be signed.

## Licence

[GNU General Public License v3.0](LICENCE)

---

<details>
<summary><strong>Français</strong></summary>

<br>

**cannux-ledger** : Outil qui calcule l'empreinte des paquets sources, suit l'état des examens dans le registre d'audit et signale les changements.

> **État : pas encore commencé.** Ce dépôt fait partie du [plan de lancement de Cannux](https://github.com/cannux/cannux). Rien n'est encore prêt à utiliser.

#### Description

Un outil en ligne de commande pour les examinateurs et les responsables. Indiquez-lui un paquet source Debian et il pourra :

- calculer l'empreinte de chaque fichier et la comparer au [registre d'audit](https://github.com/cannux/cannux-audit)
- énumérer ce qui n'a pas été examiné, ou a changé depuis le dernier examen
- n'afficher que les différences depuis la dernière version examinée (examen différentiel)
- repérer les URL, domaines et adresses IP codés en dur, les blobs binaires et les chaînes à forte entropie
- comparer les archives publiées au dépôt git en amont et signaler toute différence

#### Utilisation

Prévu à la phase 5. Écrit en Python.

#### Contribuer

Les contributions sont les bienvenues. Veuillez lire le [guide de contribution](https://github.com/cannux/.github/blob/main/CONTRIBUTING.md) et la [politique de sécurité](https://github.com/cannux/.github/blob/main/SECURITY.md) et respecter le [code de conduite](https://github.com/cannux/.github/blob/main/CODE_OF_CONDUCT.md). Toutes les validations (commits) doivent être signées.

#### Licence

[Licence publique générale GNU v3.0](LICENCE)

</details>

<p align="center"><sub>Part of <a href="https://cannux.ca/">Cannux</a>, a community-run sovereign Canadian Linux distribution · Not affiliated with the Government of Canada</sub></p>
