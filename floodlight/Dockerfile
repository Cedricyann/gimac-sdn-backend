# Utiliser une image Java légère
FROM openjdk:8-jre-slim

# Définir la version de Floodlight
ENV FLOODLIGHT_VERSION 1.2

# L'URL correcte du fichier .jar de la version 1.2
ADD https://github.com/floodlight/floodlight/releases/download/v${FLOODLIGHT_VERSION}/floodlight-v1.2.jar /floodlight.jar

# Exposer les ports
EXPOSE 8080 6653

# Commande pour lancer le contrôleur
CMD ["java", "-jar", "/floodlight.jar"]