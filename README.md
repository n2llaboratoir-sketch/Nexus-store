# Nexus Store

Plateforme indépendante de distribution Windows et Android, par N2L Laboratoir.

## Démarrage
Le site statique se trouve dans `docs/`. Pour le publier, ouvrir Settings → Pages → Deploy from a branch → main → /docs. Pour tester localement : `python -m http.server 8000 --directory docs`.

## Publication
Le catalogue `docs/catalog.json` est initialement vide. Chaque application devra disposer d'un identifiant, d'une description, d'une plateforme et d'un rapport de sécurité réel. Aucun fichier ne doit être publié comme vérifié sans contrôles effectifs.

## Feuille de route
1. Catalogue web, recherche, fiches individuelles et thèmes.
2. Nexus Shield : analyse antivirus, signatures, empreintes et validation de publication.
3. Client Windows, mises à jour différentielles selon le format.
4. Client Android Kotlin, installation et mises à jour via PackageInstaller.

Ne jamais committer de clés privées, jetons ou keystores. Les clients natifs et le pipeline antivirus ne sont pas encore implémentés.
