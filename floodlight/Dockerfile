# Utiliser une image Java légère (JRE), car nous n'avons plus besoin de compiler (JDK)
FROM openjdk:8-jre-slim

# Installer curl, un outil pour télécharger des fichiers
RUN apt-get update && apt-get install -y curl

# Définir la version de Floodlight que nous voulons
ENV FLOODLIGHT_VERSION 1.2
# Construire l'URL de téléchargement
ENV FLOODLIGHT_URL https://github.com/floodlight/floodlight/releases/download/v${FLOODLIGHT_VERSION}/floodlight.jar

# Télécharger le fichier .jar pré-compilé et le nommer floodlight.jar
RUN curl -L ${FLOODLIGHT_URL} -o /floodlight.jar

# Exposer les ports nécessaires (API REST et OpenFlow)
EXPOSE 8080 6653

# Commande pour lancer le contrôleur
CMD ["java", "-jar", "/floodlight.jar"]