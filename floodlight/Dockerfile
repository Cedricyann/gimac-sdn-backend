# Utiliser une image Java légère
FROM openjdk:8-jre-slim

# Définir la version de Floodlight
ENV FLOODLIGHT_VERSION 1.2

# Utiliser l'instruction ADD pour télécharger le fichier directement.
# C'est une méthode plus robuste que d'exécuter curl.
ADD https://github.com/floodlight/floodlight/releases/download/v${FLOODLIGHT_VERSION}/floodlight.jar /floodlight.jar

# Exposer les ports
EXPOSE 8080 6653

# Commande pour lancer le contrôleur
CMD ["java", "-jar", "/floodlight.jar"]