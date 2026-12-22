# Gestion des accès privilégiés

OpenBao · PostgreSQL

## Constat

Le coffre centralise la distribution et la rotation des identifiants privilégiés. La rotation ne retire aucune appartenance de groupe déjà inscrite dans l’annuaire.

## Contrôle à retenir

Traiter les habilitations excessives dans la revue des droits et contrôler le cycle de vie des secrets dans le coffre.

[Retour au projet](../README.md)
