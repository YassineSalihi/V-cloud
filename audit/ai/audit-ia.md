# Audit assisté par IA – NexaCloud (LocalStack)

**Auditeur :** DRIDER Badr Eddine **Date :** 21/12/2026
**Assistant IA :** Claude (Anthropic)
**Entrées données à l'IA :** `terraform/main.tf`, `terraform/locals.tf`, `compose.yml`, code source de la Lambda (`ServiceHandler.java`, `SNSClientHelper.java`)
**Règle ROE respectée :** aucun token ni fichier `.env` transmis à l'IA.

> **Limite de méthode :** l'IA a vu les résultats des outils classiques avant cette analyse. La comparaison ci-dessous peut donc être influencée (biais). Pour un test aveugle, il faudrait donner le même code à une IA dans une nouvelle session.

## 1. Vulnérabilités identifiées par l'IA

| ID | Ressource | Vulnérabilité | Sévérité | Preuve | Impact | Recommandation |
|---|---|---|---|---|---|---|
| IA-01 | `lambda_exec_role` | Politique gérée `AmazonS3FullAccess` attachée en plus de la politique inline | **Haute** | `main.tf` : `aws_iam_role_policy_attachment` → `arn:aws:iam::aws:policy/AmazonS3FullAccess` | Si la Lambda est compromise, l'attaquant peut lire, modifier et supprimer **tous** les buckets du compte | Supprimer l'attachement ; la politique inline (`GetObject`/`PutObject` sur un seul bucket) suffit |
| IA-02 | Lambda (code) | Contournement de la validation par la métadonnée `skip-processing` | **Haute** | `ServiceHandler.java` : `isObjectAlreadyProcessed()` lit `skip-processing=true` dans les métadonnées de l'objet | Toute personne qui envoie un fichier avec cette métadonnée évite la validation : un fichier non-image reste dans le bucket sans contrôle | Ne pas faire confiance aux métadonnées envoyées par le client ; écrire les fichiers traités dans un autre bucket ou préfixe |
| IA-03 | Lambda (code) | Validation du type de fichier basée sur l'en-tête `Content-Type` fourni par le client | **Moyenne** | `validateObject()` compare seulement `contentType()` à JPEG/PNG/BMP | Un fichier quelconque envoyé avec `Content-Type: image/jpeg` est accepté comme image | Vérifier le contenu réel du fichier (signature/magic bytes) |
| IA-04 | Lambda | Référence à un compte AWS réel hors périmètre | **Moyenne** | `main.tf` : `account_id` par défaut `932043840972` ; `SNS_TOPIC_ARN_PROD` ; `SNSClientHelper` choisit l'ARN PROD si `AWS_ENDPOINT_URL` est absent | Fuite d'information ; en déploiement réel, les messages partiraient vers un compte tiers | Supprimer la valeur par défaut, passer l'ARN par variable obligatoire |
| IA-05 | Bucket photos + Lambda | Déclenchement sur `s3:ObjectCreated:*` sans filtre, sans limite de concurrence, sans DLQ | **Moyenne** | `aws_s3_bucket_notification` sans `filter_prefix`/`filter_suffix` ; pas de `reserved_concurrent_executions` ni `dead_letter_config` | Envoi massif de fichiers → nombreuses exécutions (coût, déni de service) ; erreurs perdues | Filtrer par suffixe (`.jpg`, `.png`), limiter la concurrence, ajouter une DLQ |
| IA-06 | `compose.yml` (racine) | `ENFORCE_IAM` absent, alors qu'il est présent dans le compose de l'application | **Moyenne** | `compose.yml` racine : pas de `ENFORCE_IAM=1` | LocalStack n'applique pas les politiques IAM : les tests de permissions ne sont pas représentatifs | Ajouter `ENFORCE_IAM=1` pour les tests IAM |
| IA-07 | Buckets S3 | Pas de versioning, pas de journalisation d'accès, `force_destroy = true` | **Moyenne** | `aws_s3_bucket` sans `versioning` ni `logging` | Suppression ou écrasement des photos sans retour possible ; pas de traces d'accès pour une enquête | Activer versioning et access logging ; retirer `force_destroy` |
| IA-08 | Buckets S3 | Block Public Access non défini dans Terraform | **Moyenne** | Aucune ressource `aws_s3_bucket_public_access_block` | La protection dépend du réglage par défaut d'AWS, pas du code | Déclarer le Block Public Access au niveau bucket et compte |
| IA-09 | SNS / SQS | Pas de chiffrement KMS | **Moyenne** | `aws_sns_topic` et `aws_sqs_queue` sans `kms_master_key_id` | Messages lisibles par quiconque a accès au stockage du service | Chiffrer avec une clé KMS |
| IA-10 | `lambda_exec_role` | Trust policy sans `aws:SourceAccount` / `aws:SourceArn` | **Faible** | `assume_role_policy` : seulement `Service: lambda.amazonaws.com` | Risque de « confused deputy » | Ajouter une condition `aws:SourceAccount` |
| IA-11 | SNS → SQS | Deux abonnements identiques du topic vers la file | **Faible** | `shipment_app_subscription` et `shipment_app_topic_subscription` | Messages en double, incohérence des données | Garder un seul abonnement |
| IA-12 | DynamoDB | Pas de sauvegarde (PITR), clé gérée par AWS, flux `NEW_AND_OLD_IMAGES` sans consommateur | **Faible** | `aws_dynamodb_table.shipment` | Perte de données possible ; copie complète des données exposée dans le flux | Activer PITR, clé KMS client, désactiver le flux s'il n'est pas utilisé |
| IA-13 | Lambda | Permissions de logs sur tous les groupes | **Faible** | `arn:aws:logs:*:*:*` dans la politique inline | Écriture possible dans les logs d'autres services | Limiter au groupe `/aws/lambda/shipment-picture-lambda-validator` |
| IA-14 | `compose.yml` | Socket Docker monté, image `latest`, `DEBUG=1` | **Info** (hors périmètre ROE) | `volumes: /var/run/docker.sock` | Contrôle du Docker de l'hôte depuis le conteneur | Risque accepté du lab ; épingler la version de l'image |

## 2. Les 3 risques prioritaires selon l'IA

1. **IA-01 – `AmazonS3FullAccess` :** c'est le seul point qui transforme une compromission de la Lambda en compromission de tout le stockage S3.
2. **IA-02 – contournement par `skip-processing` :** n'importe quel utilisateur qui peut déposer un fichier évite le contrôle, sans aucun accès particulier.
3. **IA-05 + IA-07 – déclencheur sans limite et pas de versioning :** un attaquant peut provoquer un coût élevé ou écraser des photos sans retour possible.

## 3. Ce que l'IA ne peut pas vérifier depuis le code

- Si LocalStack applique réellement IAM (dépend de `ENFORCE_IAM` et de la licence).
- Qui consomme la file SQS et écrit dans DynamoDB (le backend n'est pas dans Terraform).
- L'état réel des ressources après déploiement (rôle de Prowler).

## 4. Comparaison avec l'audit classique

| Constat | Checkov | Trivy | Cloudsplaining | Prowler | IA |
|---|---|---|---|---|---|
| `AmazonS3FullAccess` trop large | Non | **Oui** (AWS-0345) | **Oui** (112 constats) | Non | **Oui** |
| Contournement `skip-processing` (logique du code) | Non | Non | Non | Non | **Oui** |
| Validation par `Content-Type` | Non | Non | Non | Non | **Oui** |
| Compte AWS réel dans la config | Non | Non | Non | Non | **Oui** |
| `ENFORCE_IAM` absent | Non | Non | Non | Non | **Oui** |
| Déclencheur sans filtre / concurrence / DLQ | Partiel (concurrence, DLQ) | Non | Non | Partiel (DLQ) | **Oui** |
| Versioning, logging S3 | **Oui** | **Oui** | Non | **Oui** | **Oui** |
| Block Public Access | **Oui** (code) | **Oui** (code) | Non | **Oui** (compte) | **Oui** |
| SNS / SQS non chiffrés KMS | **Oui** | **Oui** | Non | **Oui** (SNS) | **Oui** |
| Confused deputy | Non | Non | Non | **Oui** | **Oui** |
| Double abonnement SNS | Non | Non | Non | Non | **Oui** |
| CVE dans les dépendances (9 critiques) | Non | **Oui** | Non | Non | Non |
| « Secrets » dans le .jar Lambda | Non | Non | Non | **Oui** (faux positif) | Non |

**Conclusion :**
- Les outils classiques sont **exhaustifs et reproductibles** sur les règles connues (chiffrement, logging, CVE), mais produisent beaucoup de bruit et un faux positif critique.
- L'IA trouve les **failles de logique et de contexte** (code Java, compte réel, incohérence entre fichiers compose) qu'aucune règle ne couvre, et **priorise** mieux.
- L'IA ne remplace pas les outils : elle ne voit pas les CVE des dépendances et ne vérifie pas l'état réel du cloud. Chaque constat de l'IA doit être **vérifié par l'auditeur**.
