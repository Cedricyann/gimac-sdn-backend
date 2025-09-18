# Fichier: .flaskenv

# Indique à Flask comment importer votre application depuis le fichier run.py
FLASK_APP=run:app

# Active le mode développement (rechargement automatique, débogueur)
FLASK_ENV=development

# L'URL de votre base de données pointant vers le service Docker 'db'
DATABASE_URL="mysql+pymysql://user:password@db/gimac_db"

# URL du contrôleur SDN, pour la cohérence entre les environnements
FLOODLIGHT_URL="http://192.168.80.140:8080"

# Remplacez cette clé par une longue chaîne de caractères aléatoires !
JWT_SECRET_KEY="remplacer-par-un-vrai-secret-complexe-et-aleatoire"