# Utiliser une image Python officielle
FROM python:3.10-slim

# Définir le répertoire de travail dans le conteneur
WORKDIR /app

# Copier le fichier des dépendances et les installer
COPY requirements.txt requirements.txt
RUN pip install -r requirements.txt

# Copier le reste du code de l'application
COPY . .

# Exposer le port que l'application utilise
EXPOSE 5000

# La commande pour lancer l'application
CMD ["flask", "run", "--host=0.0.0.0"]