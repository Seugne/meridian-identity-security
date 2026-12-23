# Contrôles locaux de sécurité des identités

Cette synthèse distingue les résultats recalculés, les paramètres visibles dans les captures et les conclusions du rapport de laboratoire. Aucun service en cours d’exécution n’a été interrogé lors de cette revue. Les pièces nominatives restent hors du dépôt.

## Annuaire et droits hérités

L’inventaire CSV contient 29 objets hors en-tête. Les totaux ci-dessous résultent du regroupement par type et par état.

| Type | Actifs | Désactivés | Total |
|---|---:|---:|---:|
| Comptes | 26 | 2 | 28 |
| Ordinateurs | 1 | 0 | 1 |

Deux comptes ont un mot de passe sans expiration. L’un est désactivé. L’autre est actif et porte aussi l’indicateur de désactivation de la préauthentification Kerberos. Ce cumul concerne donc un seul compte actif. La colonne des groupes directs ne suffit pas à reconstituer les droits hérités.

## Authentification des applications

| Pièce examinée | Paramètre relevé | Limite de la preuve |
|---|---|---|
| Capture du code ERP, lignes 38 à 43 | OIDC avec `response_type=token` | La capture documente la construction de la requête. Le flux effectivement accepté par le fournisseur reste à vérifier. |
| Capture de la configuration Finance, ligne 65 | SAML avec `authnRequestsSigned=False` | Ce réglage concerne la signature des demandes. Il ne renseigne pas sur la validation des réponses et des assertions. |

## Fédération partenaire

Le rapport de novembre 2026 consigne sept vérifications. Le tableau reprend leurs conclusions et les limites signalées lors de la remise.

| Contrôle | Résultat consigné | Vérification encore nécessaire |
|---|---|---|
| Connexion fédérée | Connexion via le partenaire réussie | Documenter le refus de connexion directe. |
| Rôle externe | Attribution du rôle métier vérifiée | Démontrer le refus d’une fonctionnalité hors périmètre. |
| Collision de comptes | Blocage au premier rattachement observé | Le résultat porte sur le cas testé. |
| Synchronisation RH | Lecture seule vérifiée pour le client technique | Le constat concerne ce client. |
| Rotation | Anciens secrets testés invalidés | L’absence de secrets dans tout l’historique Git du laboratoire reste à établir. |
| MFA | OTP conditionnel confirmé dans le rapport | La capture de l’étape OTP manque. |
| Paramètres clients | Vérification réalisée sur l’ERP | Étendre la vérification des dérogations à tous les clients. |

## Accès privilégiés

| Politique | Blocs de chemin déclarés |
|---|---:|
| ERP initiale | 2 |
| ERP corrigée | 1 |
| Finance | 1 |

Le nombre de blocs ne mesure pas à lui seul les droits effectifs. La portée des chemins et les capacités accordées restent à examiner.

## Gouvernance des identités

Le module courant contient 14 fonctions de premier niveau. Par rapport à la référence, 0 sont nouvelles par leur nom et 2 ont une structure modifiée à nom égal. Le module de vérification contient une fonction de premier niveau.

La comparaison utilise les arbres syntaxiques Python. Elle ignore les commentaires et la mise en forme. Elle ne démontre ni l’auteur des modifications ni leur efficacité.

## Détection et réponse

- Décodeur samba-json présent dans le fichier : oui.
- Série initiale : 8 alertes individuelles, 8 comptes distincts identifiés et 0 alerte(s) de corrélation.
- Règle 100102 : seuil initial de 10 sur 120 s, puis de 6 sur 120 s.
- Second export : 1 alerte(s) de corrélation.
- Surveillance du groupe privilégié : 1 alerte(s) de changement.
- Bit de désactivation dans le dernier relevé du compte : actif.

Le délai exact de détection du changement de groupe et la couverture Kerberos après la demande réussie restent à confirmer.
