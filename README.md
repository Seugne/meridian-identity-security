# Meridian | Identity Security

Étude de cas réalisée dans un laboratoire académique isolé à ECE Paris. Comment suivre un droit depuis son attribution dans l’annuaire jusqu’à sa révocation vérifiée après incident ?

**Alain Beaudry Seugne Kamdem** · M2 Cybersécurité

![Interface de démonstration](docs/preview.png)

## Démo en 90 secondes

1. **Annuaire** — comparer deux chemins d’accès fictifs et expliquer le risque lié aux groupes imbriqués.
2. **Gouvernance** — comparer les deux passages de la synchronisation RH. Le second laisse l’état inchangé.
3. **Détection** — lire la chronologie, puis comparer le journal initial et l’état final. Une entrée de journal ne prouve pas qu’une révocation a réussi.

La série de six horodatages relatifs provient d’une même alerte Wazuh du laboratoire. Les 578,729 ms séparent le premier et le dernier événement. La règle regroupe par poste. Elle ne mesure pas directement le nombre de comptes distincts. Les scénarios indiqués comme fictifs illustrent des décisions de contrôle. Aucun annuaire actif n’est requis.

## Architecture fonctionnelle

Samba AD porte les identités internes. Keycloak fédère les applications et les identités partenaires. OpenBao gère les secrets privilégiés. Le rapprochement RH alimente la revue des droits. Wazuh centralise les événements collectés.

## Études de cas

1. [Audit des identités Active Directory](docs/directory-audit.md) — Samba AD · inventaire LDAP
2. [Authentification des applications](docs/application-sso.md) — Keycloak · OpenID Connect · SAML
3. [Fédération avec un partenaire](docs/partner-federation.md) — Keycloak · OIDC · MFA
4. [Gestion des accès privilégiés](docs/privileged-access.md) — OpenBao · PostgreSQL
5. [Gouvernance du cycle de vie](docs/identity-governance.md) — Python · rapprochement RH · séparation des tâches
6. [Détection et réponse à incident](docs/security-monitoring.md) — Wazuh · Samba · journalisation

## Consulter la présentation

Ouvrir index.html ou exécuter les commandes suivantes depuis la racine du dépôt.

```bash
docker build -t meridian-identity-security:2.0 .
docker run --rm -p 127.0.0.1:8088:8080 meridian-identity-security:2.0
```

[Ouvrir la présentation locale](http://127.0.0.1:8088)

Cette image sert uniquement la présentation statique. Les environnements, les preuves brutes, les supports de cours et les secrets restent conservés séparément.

## Reproduction et contrôle qualité

Depuis la racine, Python 3 suffit pour générer la page et tester les données.

```bash
python3 build.py
python3 -m unittest discover -s tests -v
```

Le workflow GitHub Actions relance les tests, construit le conteneur et compare la page servie à la version suivie dans Git. L’image ne contient que la page et son environnement d’exécution. Ce serveur de démonstration est prévu pour une utilisation locale.

Les données sont dans cases.json. Après une modification, synchroniser les fiches docs, régénérer index.html et revoir manuellement les fichiers avant publication. Les tests de minimisation ne remplacent pas une revue des secrets.

## Technical Validation & Evidence

| Security Control | Observed Result |
|---|---|
| Automated portfolio tests | 7/7 passed |
| OpenBao ERP policy blocks | 2 → 1 |
| Identity lifecycle functions | 14 |
| Modified Python functions | 2 |
| Individual authentication failures detected | 8/8 |
| Correlation alerts before tuning | 0 |
| Correlation alerts after tuning | 1 |
| Privileged group change detection | Confirmed |
| Account deactivation | Verified |

[View detailed technical evidence][validation]

[validation]: docs/local-validation.md

## Technology Stack

- Active Directory / Samba
- Keycloak / OpenID Connect / SAML
- OpenBao / PostgreSQL
- Python / Bash
- Wazuh SIEM
- Docker / Docker Compose
- GitHub Actions
