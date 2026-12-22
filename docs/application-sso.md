# Authentification des applications

Keycloak · OpenID Connect · SAML

## Constat

Les traces de configuration de l’ERP indiquaient une réponse OIDC de type token. Celles de la finance montraient une demande SAML non signée. Les deux applications demandaient des contrôles différents.

## Contrôle à retenir

Distinguer les paramètres déclarés du comportement observé. Vérifier séparément le flux de connexion, la validation des messages et le refus des accès hors périmètre.

[Retour au projet](../README.md)
