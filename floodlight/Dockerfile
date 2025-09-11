# Étape 1: Utiliser une image de base avec Java et les outils de build
FROM openjdk:8-jdk as builder

# Installer les dépendances pour compiler Floodlight
RUN apt-get update && apt-get install -y git ant

# Cloner le code source de Floodlight
RUN git clone https://github.com/floodlight/floodlight.git

# Se placer dans le dossier et compiler le projet
WORKDIR /floodlight
RUN git submodule init && git submodule update 

RUN ant

# Étape 2: Créer l'image finale légère à partir d'un JRE
FROM openjdk:8-jre-slim

# Copier uniquement le fichier .jar compilé depuis l'étape de build
COPY --from=builder /floodlight/target/floodlight.jar /floodlight.jar

# Exposer les ports nécessaires (API REST et OpenFlow)
EXPOSE 8080 6653

# Commande pour lancer le contrôleur au démarrage du conteneur
CMD ["java", "-jar", "/floodlight.jar"]