# Utiliser une image Java légère, car nous n'avons plus besoin de compiler
FROM openjdk:8-jre-slim

# L'URL correcte et vérifiée du fichier .jar de la version 1.2
ADD https://github.com/floodlight/floodlight/releases/download/v1.2/floodlight-v1.2.jar /floodlight.jar

# Exposer les ports nécessaires (API REST et OpenFlow)
EXPOSE 8080 6653

# Commande pour lancer le contrôleur
CMD ["java", "-jar", "/floodlight.jar"]