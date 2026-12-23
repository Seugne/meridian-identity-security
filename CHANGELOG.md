# Meridian Identity Security — v2.0.0

## Parcours de lecture

Le README s’ouvre sur une carte des flux entre le référentiel RH, Samba AD, le partenaire Catalex, Keycloak, les applications, OpenBao et Wazuh. L’export SVG et les éléments modifiables au format draw.io se trouvent dans `docs/architecture/`.

## Périmètre livré

- Six études de cas, de l’inventaire des identités à la vérification d’une révocation.
- Sept fichiers techniques comprenant trois politiques OpenBao, deux modules Python et deux configurations Wazuh.
- Une synthèse des preuves avec les limites des vérifications par domaine.
- Onze tests hors ligne et une vérification de la page servie par Docker dans GitHub Actions.

## Compatibilité

Le vérificateur de gouvernance s’appelle désormais `sources/governance/verify_lifecycle.py`. Le vérificateur utilise un fichier JSON local d’attentes à la place des comptes codés en dur. L’importateur conserve ce vérificateur générique.

L’image Docker Hub `seugne/meridian-identity-security:2.0` sert uniquement la démonstration HTML. Sa page est inchangée. Le dépôt contient les sources documentées et les tests. Les services IAM, les volumes, les secrets et les preuves nominatives restent à gérer séparément.

## Limites

La restauration testée couvre le clonage, la reconstruction de la page et sa comparaison avec la copie Docker. Elle ne rétablit pas un annuaire ou une base de données. Le délai de détection des changements de groupe et la couverture Kerberos restent à confirmer.
