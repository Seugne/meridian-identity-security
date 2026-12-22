# Meridian | Identity Security

Étude de cas réalisée dans un laboratoire académique isolé à ECE Paris. Comment suivre un droit depuis son attribution dans l’annuaire jusqu’à sa révocation vérifiée après incident ?

**Alain Beaudry Seugne Kamdem** · M2 Cybersécurité

**Résultat du laboratoire.** Wazuh a enregistré huit échecs individuels sans déclencher de corrélation lors du premier essai. Après réglage, une alerte a regroupé six événements. Le journal de réponse a ensuite annoncé une désactivation alors que le compte était encore actif. La vérification finale a porté sur l’état du compte dans l’annuaire.

[Résultats et limites](#résultats-et-limites) · [Lancer la démo](#lancer-la-démo) · [Exécutions GitHub Actions](../../actions)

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

## Résultats et limites

Les trois premières fiches présentent les constats et les objectifs de contrôle de l’annuaire, du SSO et de la fédération. Les mesures ci-dessous proviennent des fichiers conservés pour les trois autres études.

| Contrôle | Observation | Interprétation |
|---|---|---|
| Politique ERP dans OpenBao | 2 blocs de chemin avant correction, 1 après | Il reste à comparer les chemins et les capacités pour établir les droits effectifs. |
| Synchronisation RH | Le second passage sur les mêmes données n’a ajouté aucune action. | Ce résultat documente l’idempotence sur le scénario testé. |
| Corrélation Wazuh, premier essai | 8 alertes individuelles pour 8 comptes distincts, aucune corrélation | Le seuil de 10 événements en 120 s dépassait la taille de la série. |
| Corrélation Wazuh, second essai | 1 alerte après passage à 6 événements en 120 s | La règle regroupe les événements par poste. Les 578,729 ms mesurent la durée de la série, pas le délai de détection. |
| Groupe privilégié | 1 alerte de changement | Le délai entre la modification et l’alerte reste à mesurer. |
| Réponse à incident | Le dernier relevé montre le bit de désactivation actif. | La lecture de l’annuaire confirme l’état final du compte. |

La couverture des demandes de tickets Kerberos reste à confirmer. [Consulter la synthèse des contrôles locaux][validation] et [les données de la démonstration](cases.json).

[validation]: docs/local-validation.md

## Lancer la démo

Ouvrir `index.html` dans un navigateur ou utiliser l’image Linux AMD64 publiée sur Docker Hub. Si le dépôt est privé, se connecter avec `docker login` depuis un compte autorisé.

```bash
image=seugne/meridian-identity-security@sha256:9544b4b4cc6ffd851769fc7f0b84d57d098703ddd6e62da201d198f80d333ab4
docker pull "$image"
docker run --rm -p 127.0.0.1:8088:8080 "$image"
```

[Ouvrir la présentation locale](http://127.0.0.1:8088) puis arrêter le serveur avec Ctrl+C. L’empreinte ci-dessus correspond à la version `2.0`.

L’image sert uniquement la page statique. Le dépôt contient les six études, les données de démonstration, la synthèse et les tests. Les services du laboratoire, leurs volumes, les journaux bruts et les secrets restent hors du dépôt et de l’image.

## Reproduire les contrôles du dépôt

Depuis la racine du dépôt, régénérer la page, exécuter les tests et construire l’image locale.

```bash
python3 build.py
python3 -m unittest discover -s tests -v
docker build -t meridian-identity-security:local .
```

Les sept tests vérifient la génération de la page, les six fiches, leurs liens avec les données, la chronologie, le fonctionnement hors ligne, la minimisation des données et le contenu du Dockerfile. GitHub Actions compare aussi la page servie par le conteneur au fichier suivi dans Git. Ces contrôles s’exécutent sans connexion aux services IAM.

Après une modification de `cases.json`, mettre à jour les fiches concernées, régénérer `index.html` et relire les fichiers avant publication.
