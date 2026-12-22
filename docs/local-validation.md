# Contrôles locaux de sécurité des identités

Synthèse calculée sur les fichiers du laboratoire. Aucun service en cours d’exécution n’a été interrogé. Les contrôles portent sur les fichiers conservés.

## Accès privilégiés

| Politique | Blocs de chemin déclarés |
|---|---:|
| ERP initiale | 2 |
| ERP corrigée | 1 |
| Finance | 1 |

Le nombre de blocs ne mesure pas à lui seul les droits effectifs. La portée des chemins et les capacités accordées restent à examiner.

## Gouvernance des identités

Le module courant contient 14 fonctions de premier niveau. Par rapport à la référence, 0 sont nouvelles par leur nom et 2 ont une structure modifiée à nom égal. Le module de vérification contient 1 fonctions de premier niveau.

La comparaison utilise les arbres syntaxiques Python. Elle ignore les commentaires et la mise en forme. Elle ne démontre ni l’auteur des modifications ni leur efficacité.

## Détection et réponse

- Décodeur samba-json présent dans le fichier : oui.
- Série initiale : 8 alertes individuelles, 8 comptes distincts identifiés et 0 alerte(s) de corrélation.
- Règle 100102 : seuil initial de 10 sur 120 s, puis de 6 sur 120 s.
- Second export : 1 alerte(s) de corrélation.
- Surveillance du groupe privilégié : 1 alerte(s) de changement.
- Bit de désactivation dans le dernier relevé du compte : actif.

Le délai exact de détection du changement de groupe et la couverture Kerberos après la demande réussie restent à confirmer.
